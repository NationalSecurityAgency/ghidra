/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.opinion;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Structural packet walk of execution streams, starting after each stream's initial hard/soft
 * sequence pair. Adjacent boundaries in cmd01/notepad01 support the common packet forms;
 * expCreateThreadExit01 is the shipped fixture, not coverage of every family. Synthetic read/write
 * forms were observed in the private ls01 recording and have generated tests. See
 * ttd/packet-layouts.md for layout evidence. File offsets are not replay positions. Unknown types
 * fail closed.
 */
enum TtdExecutionPacketReader {
	;
	static final int TYPE_SEQUENCE = 0x04;
	static final int SEQUENCE_SOFT = 1;
	static final int SEQUENCE_HARD = 2;
	static final int TYPE_0E = 0x0e;
	static final int TYPE_MEMORY_CAPTURE = 0x11;
	static final int TYPE_12 = 0x12;
	static final int TYPE_DATA_CACHE = 0x14;
	static final int TYPE_CODE_CACHE = 0x15;
	static final int TYPE_REGISTER_DATA = 0x23;
	static final int TYPE_SYNTHETIC_READ = 0x26;
	static final int TYPE_SYNTHETIC_WRITE = 0x27;
	static final int TYPE_CUSTOM_EVENT = 0x2b;
	static final int TYPE_EXIT = 0x2d;
	static final int TYPE_2E = 0x2e;
	static final int TYPE_2F = 0x2f;
	static final int TYPE_TIMESTAMP = 0x33;
	static final int TYPE_34 = 0x34;
	static final int CACHE_LINE_SIZE = 32;
	static final int CACHE_PACKET_SIZE = 44;
	static final int CACHE_ADDRESS_OFFSET = 4;
	static final int CACHE_BYTES_OFFSET = 12;
	static final int REGISTER_DATA_PREFIX_SIZE = 6;
	static final int PACKET_PARAMETER_OFFSET = 2;
	static final int PACKET_ALIGNMENT = 4;
	// Query budgets and candidate-scan bounds, not format limits.
	private static final int INITIAL_SEQUENCE_SCAN_LIMIT = 0x3000;
	private static final int MAX_CUSTOM_EVENT_CHARACTERS = 512;
	private static final int MAX_INTERVAL_PACKETS = 32768;
	private static final int MAX_INTERVAL_BYTES = 16 * 1024 * 1024;

	/** A walked register packet with nearby sequence markers, not an applied register update. */
	record RegisterPacket(long fileOffset, int streamId, long precedingMajor,
			long immediatelyFollowingMajor, TtdPageFileReader.RegisterDataCandidate data) {}

	/** Exact walked boundary with copied packet bytes; no replay position is implied. */
	private record WalkedPacket(long precedingMajor, long immediatelyFollowingMajor,
			int type, byte[] bytes) {}

	/** A walked data/code line whose preceding marker is not a capture timestamp. */
	record UntimedCachePacket(int streamId, long precedingMajor, int type, CacheLine line) {}

	/** A cache line observed in a walked packet, without a decoded replay position. */
	record CacheLine(long fileOffset, long address, byte[] bytes) {}

	/** First matching code and stack lines within the requested major of an execution stream. */
	record EntryCache(CacheLine code, CacheLine stack) {}

	/** Initial soft marker and an optional, exact 2d 05 / 04 01 entry prelude. */
	record EntryStart(long initialMarkerOffset, Long preludeOffset,
			Long followingMarkerOffset, Long followingMajor) {}

	/** An exact packet boundary in one major; raw bytes do not have a decoded minor. */
	record MajorPacket(long fileOffset, int type, int subType, int parameter,
			Long guestAddress, byte[] bytes) {}

	/** A packet-ordered interval within one thread stream, never a per-instruction timeline. */
	record MajorInterval(int streamId, long major, long markerOffset, Long nextMarkerOffset,
			Long nextMajor, List<MajorPacket> packets) {
		MajorPacket packetAt(long offset) {
			return packets.stream()
					.filter(p -> p.fileOffset() == offset)
					.findFirst()
					.orElse(null);
		}
	}

	/** A walked per-stream major marker, not proof of global thread ownership. */
	record SequenceMarker(long fileOffset, int streamId, long major, long rawAuxiliary) {}

	@FunctionalInterface
	interface IntervalConsumer {
		void accept(MajorInterval interval) throws IOException, CancelledException;
	}

	/**
	 * Walk all execution streams once and deliver bounded intervals selected by exact marker
	 * offset. Consumers must discard imported results if any later packet fails validation.
	 */
	static void forEachMajorInterval(File run, Set<Long> markerOffsets, IntervalConsumer consumer,
			TaskMonitor monitor) throws IOException, CancelledException {
		try (TtdPageFileReader pages = new TtdPageFileReader(run);
				RandomAccessFile file = new RandomAccessFile(run, "r")) {
			for (var stream : pages.readStreams()) {
				if (stream.id() == 1) {
					continue;
				}
				var collector = new SelectedIntervals(stream.id(), markerOffsets, consumer);
				walkStream(pages, file, stream, collector::accept, monitor);
				collector.finish(null, null);
			}
		}
	}

	private static final class IntervalPackets {
		private final List<MajorPacket> packets = new ArrayList<>();
		private int byteCount;

		void add(PacketView packet) throws IOException {
			if (packets.size() >= MAX_INTERVAL_PACKETS ||
				byteCount > MAX_INTERVAL_BYTES - packet.size()) {
				throw new IOException("TTD major interval exceeds bounded packet budget");
			}
			packets.add(packet.toMajorPacket());
			byteCount += packet.size();
		}
	}

	private static final class SelectedIntervals {
		private final int streamId;
		private final Set<Long> markerOffsets;
		private final IntervalConsumer consumer;
		private IntervalPackets selected;
		private long major = -1;
		private long marker = -1;

		SelectedIntervals(int streamId, Set<Long> markerOffsets, IntervalConsumer consumer) {
			this.streamId = streamId;
			this.markerOffsets = markerOffsets;
			this.consumer = consumer;
		}

		void accept(PacketView packet) throws IOException, CancelledException {
			if (packet.isSoftMarker()) {
				long next = packet.longAt(4);
				finish(packet.fileOffset(), next);
				major = next;
				marker = packet.fileOffset();
				selected = markerOffsets.contains(marker) ? new IntervalPackets() : null;
			}
			if (selected != null) {
				selected.add(packet);
			}
		}

		void finish(Long nextOffset, Long nextMajor) throws IOException, CancelledException {
			if (selected != null) {
				consumer.accept(new MajorInterval(streamId, major, marker, nextOffset, nextMajor,
					List.copyOf(selected.packets)));
			}
		}
	}

	/**
	 * Walk the entire requested stream by packet boundaries, including across pages. Return only
	 * the requested major's packets and its adjacent next marker. Unknown/truncated packets fail
	 * closed, even after the selected interval; repeated non-contiguous majors are ambiguous.
	 */
	static MajorInterval readMajorInterval(File run, int streamId, long major, TaskMonitor monitor)
			throws IOException, CancelledException {
		try (TtdPageFileReader pages = new TtdPageFileReader(run);
				RandomAccessFile file = new RandomAccessFile(run, "r")) {
			TtdPageFileReader.Stream stream = pages.readStreams()
					.stream()
					.filter(s -> s.id() == streamId)
					.findFirst()
					.orElse(null);
			if (stream == null || streamId == 1) {
				return null;
			}
			var collector = new SingleInterval(streamId, major);
			walkStream(pages, file, stream, collector::accept, monitor);
			return collector.getInterval();
		}
	}

	private static final class SingleInterval {
		private final int streamId;
		private final long major;
		private final IntervalPackets selected = new IntervalPackets();
		private long markerOffset = -1;
		private Long nextMarkerOffset;
		private Long nextMajor;
		private boolean collecting;
		private boolean ended;

		SingleInterval(int streamId, long major) {
			this.streamId = streamId;
			this.major = major;
		}

		void accept(PacketView packet) throws IOException {
			if (packet.isSoftMarker()) {
				selectMarker(packet);
			}
			if (collecting) {
				selected.add(packet);
			}
		}

		private void selectMarker(PacketView packet) throws IOException {
			long current = packet.longAt(4);
			if (current == major) {
				if (ended) {
					throw new IOException("Non-contiguous repeated TTD major 0x" +
						Long.toHexString(major) + " in stream " + streamId);
				}
				collecting = true;
				if (markerOffset < 0) {
					markerOffset = packet.fileOffset();
				}
			}
			else if (collecting) {
				collecting = false;
				ended = true;
				nextMarkerOffset = packet.fileOffset();
				nextMajor = current;
			}
		}

		MajorInterval getInterval() {
			return markerOffset < 0 ? null
					: new MajorInterval(streamId, major, markerOffset,
						nextMarkerOffset, nextMajor, List.copyOf(selected.packets));
		}
	}

	/**
	 * Inspect only complete packets immediately following the initial hard/soft pair. The
	 * following major is a candidate, not a position, and is never chosen without matching
	 * entry code and stack lines in that major.
	 */
	static EntryStart readEntryStart(File run, int streamId, long initialMajor,
			TaskMonitor monitor) throws IOException, CancelledException {
		try (TtdPageFileReader pages = new TtdPageFileReader(run);
				RandomAccessFile file = new RandomAccessFile(run, "r")) {
			TtdPageFileReader.Stream stream = pages.readStreams()
					.stream()
					.filter(s -> s.id() == streamId)
					.findFirst()
					.orElse(null);
			if (stream == null || streamId == 1) {
				throw new IOException("TTD entry stream is missing: " + streamId);
			}
			monitor.checkCancelled();
			TtdPageFileReader.Page page = stream.pages().get(0);
			byte[] bytes = new byte[(int) pages.pageSize()];
			long base = page.indexInFile() * pages.pageSize();
			file.seek(base);
			file.readFully(bytes);
			ByteBuffer data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
			int end = Math.toIntExact(TtdPageFileReader.PAGE_USED_BYTES_ORIGIN + page.usedBytes());
			if (end > bytes.length) {
				throw new IOException("TTD used-byte count exceeds entry page boundary");
			}
			int marker = findStart(data, end);
			if (packetSize(data, marker) != 20 || data.getLong(marker + 4) != initialMajor) {
				throw new IOException("TTD entry marker disagrees with recorded context");
			}
			int exit = marker + 20;
			if (exit + 24 > end || bytes[exit] != TYPE_EXIT ||
				bytes[exit + 1] != TtdMinorCounter.EXIT_SUBTYPE_05 ||
				bytes[exit + 2] != 0 || bytes[exit + 3] != 0) {
				return new EntryStart(base + marker, null, null, null);
			}
			int following = exit + 4;
			if (bytes[following] != TYPE_SEQUENCE || bytes[following + 1] != SEQUENCE_SOFT ||
				bytes[following + 2] != 0 || bytes[following + 3] != 0 ||
				packetSize(data, following) != 20) {
				return new EntryStart(base + marker, null, null, null);
			}
			long major = data.getLong(following + 4);
			if (Long.compareUnsigned(major, initialMajor) <= 0) {
				return new EntryStart(base + marker, null, null, null);
			}
			return new EntryStart(base + marker, base + exit, base + following, major);
		}
	}

	/**
	 * Require an actual 0x23 boundary in the specified thread stream. The following major is
	 * reported only when a complete 04 01 marker is immediately adjacent on the same page;
	 * neither marker identifies the packet's application minor.
	 */
	static RegisterPacket readRegisterPacketAt(File run, int streamId, long fileOffset,
			TaskMonitor monitor) throws IOException, CancelledException {
		WalkedPacket packet = readWalkedPacketAt(run, streamId, fileOffset, monitor);
		if (packet == null || packet.type() != TYPE_REGISTER_DATA) {
			return null;
		}
		try (TtdPageFileReader pages = new TtdPageFileReader(run)) {
			var data = pages.readRegisterDataCandidate(fileOffset);
			if (data == null || data.streamId() != streamId) {
				throw new IOException("Invalid walked TTD RegisterData packet at 0x" +
					Long.toHexString(fileOffset));
			}
			return new RegisterPacket(fileOffset, streamId, packet.precedingMajor(),
				packet.immediatelyFollowingMajor(), data);
		}
	}

	static UntimedCachePacket readCachePacketAt(File run, int streamId, long fileOffset,
			TaskMonitor monitor) throws IOException, CancelledException {
		WalkedPacket packet = readWalkedPacketAt(run, streamId, fileOffset, monitor);
		if (packet == null ||
			(packet.type() != TYPE_DATA_CACHE && packet.type() != TYPE_CODE_CACHE)) {
			return null;
		}
		byte[] bytes = packet.bytes();
		ByteBuffer data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		return new UntimedCachePacket(streamId, packet.precedingMajor(), packet.type(),
			new CacheLine(fileOffset, data.getLong(CACHE_ADDRESS_OFFSET),
				Arrays.copyOfRange(bytes, CACHE_BYTES_OFFSET, CACHE_PACKET_SIZE)));
	}

	private static WalkedPacket readWalkedPacketAt(File run, int streamId, long fileOffset,
			TaskMonitor monitor) throws IOException, CancelledException {
		try (TtdPageFileReader pages = new TtdPageFileReader(run);
				RandomAccessFile file = new RandomAccessFile(run, "r")) {
			TtdPageFileReader.Stream stream = pages.readStreams()
					.stream()
					.filter(s -> s.id() == streamId)
					.findFirst()
					.orElse(null);
			if (stream == null || streamId == 1) {
				return null;
			}
			var search = new PacketSearch(fileOffset);
			ByteBuffer data =
				ByteBuffer.allocate((int) pages.pageSize()).order(ByteOrder.LITTLE_ENDIAN);
			for (TtdPageFileReader.Page page : stream.pages()) {
				monitor.checkCancelled();
				long base = page.indexInFile() * pages.pageSize();
				var view = PacketPage.read(file, page, pages.pageSize(), data);
				WalkedPacket packet = search.findOnPage(view, monitor);
				if (packet != null) {
					return packet;
				}
				if (fileOffset >= base && fileOffset < base + pages.pageSize()) {
					return null; // Inside the page, but not on a walked packet boundary.
				}
			}
			return null;
		}
	}

	private static final class PacketSearch {
		private final long fileOffset;
		private long precedingMajor = -1;

		PacketSearch(long fileOffset) {
			this.fileOffset = fileOffset;
		}

		WalkedPacket findOnPage(PacketPage page, TaskMonitor monitor)
				throws IOException, CancelledException {
			for (int offset = page.start(); offset < page.end();) {
				monitor.checkCancelled();
				var packet = page.packetAt(offset);
				if (packet.fileOffset() == fileOffset) {
					return new WalkedPacket(precedingMajor, followingMajor(packet), packet.type(),
						packet.copyBytes(0, packet.size()));
				}
				if (packet.isSoftMarker()) {
					precedingMajor = packet.longAt(4);
				}
				offset += packet.size();
			}
			return null;
		}

		private long followingMajor(PacketView packet) {
			int next = packet.offset() + packet.size();
			byte[] bytes = packet.page().bytes();
			ByteBuffer data = packet.page().data();
			return next + 20 <= packet.page().end() && bytes[next] == TYPE_SEQUENCE &&
				bytes[next + 1] == SEQUENCE_SOFT &&
				packetSize(data, next) == 20 ? data.getLong(next + 4) : -1;
		}
	}

	/** Stream verified markers without imposing the bounded query's 4096-result limit. */
	static void forEachWalkedMarker(File run, Consumer<SequenceMarker> consumer,
			TaskMonitor monitor) throws IOException, CancelledException {
		read(run, monitor, consumer, null);
	}

	/**
	 * Enumerate 0x23 packets immediately preceding a soft marker in logical stream order,
	 * including across page boundaries. Consumers must discard their results if the walk fails.
	 * Adjacency establishes provenance, not an application time for the register values.
	 */
	static void forEachRegisterBoundary(File run,
			BiConsumer<SequenceMarker, RegisterPacket> consumer, TaskMonitor monitor)
			throws IOException, CancelledException {
		read(run, monitor, null, consumer);
	}

	/** Enumerate bounded candidate majors across streams without ordering them by file offset. */
	static List<SequenceMarker> readMarkerCandidates(File run, long minMajor, long maxMajor,
			TaskMonitor monitor) throws IOException, CancelledException {
		if (Long.compareUnsigned(minMajor, maxMajor) > 0) {
			throw new IllegalArgumentException("Reversed TTD major range");
		}
		List<SequenceMarker> markers = new ArrayList<>();
		try {
			read(run, monitor, marker -> {
				if (Long.compareUnsigned(marker.major(), minMajor) >= 0 &&
					Long.compareUnsigned(marker.major(), maxMajor) <= 0) {
					if (markers.size() >= 4096) {
						throw new UncheckedIOException(new IOException(
							"TTD major-marker candidate range exceeds bounded result budget"));
					}
					markers.add(marker);
				}
			}, null);
		}
		catch (UncheckedIOException e) {
			throw e.getCause();
		}
		return List.copyOf(markers);
	}

	private static void read(File run, TaskMonitor monitor,
			Consumer<SequenceMarker> markerConsumer,
			BiConsumer<SequenceMarker, RegisterPacket> registerConsumer)
			throws IOException, CancelledException {
		try (TtdPageFileReader pages = new TtdPageFileReader(run);
				RandomAccessFile file = new RandomAccessFile(run, "r")) {
			for (TtdPageFileReader.Stream stream : pages.readStreams()) {
				if (stream.id() == 1) {
					continue;
				}
				var walk = new StreamWalk(stream.id(), markerConsumer, registerConsumer);
				walkStream(pages, file, stream, walk::accept, monitor);
			}
		}
	}

	private static final class StreamWalk {
		private final int streamId;
		private final Consumer<SequenceMarker> markerConsumer;
		private final BiConsumer<SequenceMarker, RegisterPacket> registerConsumer;
		private long precedingMajor = -1;
		private RegisterPacket pendingRegister;

		StreamWalk(int streamId, Consumer<SequenceMarker> markerConsumer,
				BiConsumer<SequenceMarker, RegisterPacket> registerConsumer) {
			this.streamId = streamId;
			this.markerConsumer = markerConsumer;
			this.registerConsumer = registerConsumer;
		}

		void accept(PacketView packet) throws IOException {
			if (packet.isSoftMarker()) {
				acceptMarker(packet);
			}
			pendingRegister = null;
			if (registerConsumer != null && packet.type() == TYPE_REGISTER_DATA) {
				pendingRegister = readRegister(packet);
			}
		}

		private void acceptMarker(PacketView packet) {
			precedingMajor = packet.longAt(4);
			var marker = new SequenceMarker(packet.fileOffset(), streamId, precedingMajor,
				packet.longAt(12));
			if (registerConsumer != null && pendingRegister != null) {
				registerConsumer.accept(marker, new RegisterPacket(pendingRegister.fileOffset(),
					streamId, pendingRegister.precedingMajor(), precedingMajor,
					pendingRegister.data()));
			}
			if (markerConsumer != null) {
				markerConsumer.accept(marker);
			}
		}

		private RegisterPacket readRegister(PacketView packet) throws IOException {
			int length = packet.parameter();
			int zeroed = Byte.toUnsignedInt(packet.page().bytes()[packet.offset() + 4]);
			int nonzero = Byte.toUnsignedInt(packet.page().bytes()[packet.offset() + 5]);
			if (packet.subtype() != 0 || zeroed + nonzero > length) {
				throw new IOException("Invalid walked TTD register packet");
			}
			var data = new TtdPageFileReader.RegisterDataCandidate(packet.fileOffset(), streamId,
				packet.copyBytes(REGISTER_DATA_PREFIX_SIZE, REGISTER_DATA_PREFIX_SIZE + zeroed),
				packet.copyBytes(REGISTER_DATA_PREFIX_SIZE + zeroed,
					REGISTER_DATA_PREFIX_SIZE + zeroed + nonzero),
				packet.copyBytes(REGISTER_DATA_PREFIX_SIZE + zeroed + nonzero,
					REGISTER_DATA_PREFIX_SIZE + length));
			return new RegisterPacket(packet.fileOffset(), streamId, precedingMajor, -1, data);
		}
	}

	/**
	 * Find the first code and stack lines for a recorded entry context. The caller must separately
	 * validate that these captured bytes applied at the entry checkpoint; a cache line has no
	 * per-instruction position in the file. Never use later lines as initial memory by default.
	 *
	 * @return null when either matching line is absent in the first page at the requested major
	 */
	static EntryCache readEntryCache(File run, int streamId, long major, long pc, long rsp,
			TaskMonitor monitor) throws IOException, CancelledException {
		var search = new EntryCacheSearch(pc, rsp);
		forEachFirstMajorPacket(run, streamId, major, search::accept, monitor);
		return search.code == null || search.stack == null ? null
				: new EntryCache(search.code, search.stack);
	}

	private static final class EntryCacheSearch {
		private final long pc;
		private final long rsp;
		private CacheLine code;
		private CacheLine stack;

		EntryCacheSearch(long pc, long rsp) {
			this.pc = pc;
			this.rsp = rsp;
		}

		boolean accept(PacketView packet) {
			if (packet.type() == TYPE_CODE_CACHE && code == null &&
				packet.longAt(CACHE_ADDRESS_OFFSET) == (pc & ~(CACHE_LINE_SIZE - 1L))) {
				code = packet.toCacheLine();
			}
			if (packet.type() == TYPE_DATA_CACHE && stack == null &&
				packet.longAt(CACHE_ADDRESS_OFFSET) == (rsp & ~(CACHE_LINE_SIZE - 1L))) {
				stack = packet.toCacheLine();
			}
			return code != null && stack != null;
		}
	}

	@FunctionalInterface
	private interface EntryPacketConsumer {
		boolean accept(PacketView packet) throws IOException;
	}

	private static void forEachFirstMajorPacket(File run, int streamId, long major,
			EntryPacketConsumer consumer, TaskMonitor monitor)
			throws IOException, CancelledException {
		try (TtdPageFileReader pages = new TtdPageFileReader(run);
				RandomAccessFile file = new RandomAccessFile(run, "r")) {
			TtdPageFileReader.Stream stream = pages.readStreams()
					.stream()
					.filter(s -> s.id() == streamId)
					.findFirst()
					.orElse(null);
			if (stream == null || streamId == 1) {
				return;
			}
			TtdPageFileReader.Page page = stream.pages().get(0);
			ByteBuffer data =
				ByteBuffer.allocate((int) pages.pageSize()).order(ByteOrder.LITTLE_ENDIAN);
			var view = PacketPage.read(file, page, pages.pageSize(), data);
			visitFirstMajor(view, major, consumer, monitor);
		}
	}

	private static void visitFirstMajor(PacketPage page, long major, EntryPacketConsumer consumer,
			TaskMonitor monitor) throws IOException, CancelledException {
		boolean inMajor = false;
		for (int offset = page.start(); offset + 4 <= page.end();) {
			monitor.checkCancelled();
			var packet = page.packetAt(offset);
			if (packet.isSoftMarker()) {
				long currentMajor = packet.longAt(4);
				if (inMajor && currentMajor != major) {
					break;
				}
				inMajor = currentMajor == major;
			}
			if (inMajor && consumer.accept(packet)) {
				return;
			}
			offset += packet.size();
		}
	}

	/**
	 * Collect only walked 0x15 lines in the entry stream's first page and requested major. A line
	 * may have been cached later than the entry instruction; callers must mark its use as
	 * provisional. Refuse inconsistent cache bytes for the same address.
	 */
	static List<CacheLine> readFirstMajorCodeLines(File run, int streamId, long major,
			TaskMonitor monitor) throws IOException, CancelledException {
		return readFirstMajorCacheLines(run, streamId, major, TYPE_CODE_CACHE, monitor);
	}

	/** First-major data lines are structural observations, not timed memory values. */
	static List<CacheLine> readFirstMajorDataLines(File run, int streamId, long major,
			TaskMonitor monitor) throws IOException, CancelledException {
		return readFirstMajorCacheLines(run, streamId, major, TYPE_DATA_CACHE, monitor);
	}

	private static List<CacheLine> readFirstMajorCacheLines(File run, int streamId, long major,
			int expectedType, TaskMonitor monitor) throws IOException, CancelledException {
		Map<Long, CacheLine> lines = new LinkedHashMap<>();
		forEachFirstMajorPacket(run, streamId, major, packet -> {
			if (packet.type() == expectedType) {
				long address = packet.longAt(CACHE_ADDRESS_OFFSET);
				if (address == 0 || (address & (CACHE_LINE_SIZE - 1)) != 0) {
					throw new IOException("Invalid TTD cache address at file offset 0x" +
						Long.toHexString(packet.fileOffset()));
				}
				CacheLine line = packet.toCacheLine();
				CacheLine previous = lines.putIfAbsent(address, line);
				if (previous != null && !Arrays.equals(previous.bytes(), line.bytes())) {
					throw new IOException("Conflicting TTD cache lines at address 0x" +
						Long.toHexString(address));
				}
			}
			return false;
		}, monitor);
		return List.copyOf(lines.values());
	}

	@FunctionalInterface
	private interface PacketConsumer {
		void accept(PacketView packet) throws IOException, CancelledException;
	}

	private static void walkStream(TtdPageFileReader pages, RandomAccessFile file,
			TtdPageFileReader.Stream stream, PacketConsumer consumer, TaskMonitor monitor)
			throws IOException, CancelledException {
		ByteBuffer data =
			ByteBuffer.allocate((int) pages.pageSize()).order(ByteOrder.LITTLE_ENDIAN);
		for (var page : stream.pages()) {
			monitor.checkCancelled();
			var view = PacketPage.read(file, page, pages.pageSize(), data);
			for (int offset = view.start(); offset < view.end();) {
				monitor.checkCancelled();
				var packet = view.packetAt(offset);
				consumer.accept(packet);
				offset += packet.size();
			}
		}
	}

	/** A view's bytes are valid only until the next page read; consumers copy retained data. */
	private record PacketPage(byte[] bytes, ByteBuffer data, long base, int start, int end) {
		static PacketPage read(RandomAccessFile file, TtdPageFileReader.Page page, long pageSize,
				ByteBuffer data) throws IOException {
			byte[] bytes = data.array();
			long base = page.indexInFile() * pageSize;
			file.seek(base);
			file.readFully(bytes);
			int end = Math.toIntExact(TtdPageFileReader.PAGE_USED_BYTES_ORIGIN + page.usedBytes());
			if (end > bytes.length) {
				throw new IOException("TTD used-byte count exceeds execution page boundary");
			}
			int start = page.indexInStream() == 0 ? findStart(data, end)
					: TtdPageFileReader.PAGE_HEADER_SIZE;
			return new PacketPage(bytes, data, base, start, end);
		}

		PacketView packetAt(int offset) throws IOException {
			if (offset + 4 > end) {
				throw new IOException("Truncated TTD packet at file offset 0x" +
					Long.toHexString(base + offset));
			}
			int size = packetSize(data, offset);
			if (size <= 0 || size > end - offset) {
				throw new IOException("Unknown or truncated TTD packet at file offset 0x" +
					Long.toHexString(base + offset));
			}
			return new PacketView(this, offset, size);
		}
	}

	private record PacketView(PacketPage page, int offset, int size) {
		int type() {
			return Byte.toUnsignedInt(page.bytes()[offset]);
		}

		int subtype() {
			return Byte.toUnsignedInt(page.bytes()[offset + 1]);
		}

		int parameter() {
			return Short.toUnsignedInt(page.data().getShort(offset + PACKET_PARAMETER_OFFSET));
		}

		long fileOffset() {
			return page.base() + offset;
		}

		long longAt(int relativeOffset) {
			return page.data().getLong(offset + relativeOffset);
		}

		boolean isSoftMarker() {
			return type() == TYPE_SEQUENCE && subtype() == SEQUENCE_SOFT;
		}

		byte[] copyBytes(int from, int to) {
			return Arrays.copyOfRange(page.bytes(), offset + from, offset + to);
		}

		MajorPacket toMajorPacket() {
			Long address = switch (type()) {
				case TYPE_MEMORY_CAPTURE, TYPE_DATA_CACHE, TYPE_CODE_CACHE, TYPE_SYNTHETIC_READ, TYPE_SYNTHETIC_WRITE -> longAt(
					CACHE_ADDRESS_OFFSET);
				default -> null;
			};
			return new MajorPacket(fileOffset(), type(), subtype(), parameter(), address,
				copyBytes(0, size));
		}

		CacheLine toCacheLine() {
			return new CacheLine(fileOffset(), longAt(CACHE_ADDRESS_OFFSET),
				copyBytes(CACHE_BYTES_OFFSET, CACHE_PACKET_SIZE));
		}
	}

	private static int findStart(ByteBuffer data, int end) throws IOException {
		byte[] bytes = data.array();
		for (int pos = TtdPageFileReader.PAGE_HEADER_SIZE; pos + 36 <= Math.min(end,
			INITIAL_SEQUENCE_SCAN_LIMIT); pos++) {
			if (bytes[pos] == TYPE_SEQUENCE && bytes[pos + 1] == SEQUENCE_HARD &&
				bytes[pos + 2] == 0 && bytes[pos + 3] == 0 &&
				bytes[pos + 24] == TYPE_SEQUENCE && bytes[pos + 25] == SEQUENCE_SOFT &&
				bytes[pos + 26] == 0 && bytes[pos + 27] == 0 &&
				isPacketSuffix(data, pos, end)) {
				return pos + 24;
			}
		}
		throw new IOException("No initial TTD hard/soft sequence pair");
	}

	private static boolean isPacketSuffix(ByteBuffer data, int start, int end) {
		for (int offset = start; offset < end;) {
			if (offset + 4 > end) {
				return false;
			}
			int size = packetSize(data, offset);
			if (size <= 0 || size > end - offset) {
				return false;
			}
			offset += size;
		}
		return true;
	}

	private static int packetSize(ByteBuffer data, int pos) {
		byte[] bytes = data.array();
		int type = Byte.toUnsignedInt(bytes[pos]);
		int subType = Byte.toUnsignedInt(bytes[pos + 1]);
		int length = Short.toUnsignedInt(data.getShort(pos + PACKET_PARAMETER_OFFSET));
		return switch (type) {
			case TYPE_SEQUENCE -> subType == SEQUENCE_SOFT ? 20
					: subType == SEQUENCE_HARD ? 24 : -1;
			case TYPE_0E -> (int) ((4L + 2L * length + PACKET_ALIGNMENT - 1) &
				~(PACKET_ALIGNMENT - 1L));
			case TYPE_MEMORY_CAPTURE -> 12 + length;
			case TYPE_12 -> 20;
			case TYPE_DATA_CACHE, TYPE_CODE_CACHE -> CACHE_PACKET_SIZE;
			case TYPE_REGISTER_DATA -> (REGISTER_DATA_PREFIX_SIZE + length + PACKET_ALIGNMENT - 1) &
				~(PACKET_ALIGNMENT - 1);
			case TYPE_SYNTHETIC_READ -> 16; // Observed in ls01, not the shipped fixture.
			case TYPE_SYNTHETIC_WRITE -> 44;
			case TYPE_CUSTOM_EVENT -> {
				if (pos + 20 > bytes.length) {
					yield -1;
				}
				int characters = Short.toUnsignedInt(data.getShort(pos + 18));
				yield characters > MAX_CUSTOM_EVENT_CHARACTERS ? -1
						: (22 + 2 * characters + PACKET_ALIGNMENT - 1) & ~(PACKET_ALIGNMENT - 1);
			}
			case TYPE_EXIT, TYPE_2E, TYPE_2F -> 4;
			case TYPE_TIMESTAMP -> 4 + 4 * subType;
			case TYPE_34 -> 8;
			default -> -1; // In particular, do not guess 0x1d/0x1e/0x1f lengths.
		};
	}
}
