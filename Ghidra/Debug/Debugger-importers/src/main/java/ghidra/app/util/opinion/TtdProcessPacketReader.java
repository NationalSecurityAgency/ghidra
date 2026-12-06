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

import static ghidra.app.util.opinion.TtdExecutionPacketReader.*;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Consumer;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Walks the process/memory stream from its first verified module load. The initial page's
 * prologue is not decoded. Unknown packets fail closed rather than being inferred from bytes
 * inside captured memory. An unload has a recorded major, not a mapped Ghidra snapshot.
 */
enum TtdProcessPacketReader {
	;
	// Admission heuristics shared by this walk and the module-candidate scan, not format limits.
	private static final int MIN_MODULE_PATH_CHARACTERS = 5;
	private static final int MAX_MODULE_PATH_CHARACTERS = 512;
	private static final int MODULE_PATH_OFFSET = 38;
	private static final int MODULE_PATH_LENGTH_OFFSET = 36;
	private static final int TYPE_MODULE_LOAD = 0x0c;
	private static final int TYPE_MODULE_UNLOAD = 0x0d;

	record ModulePacket(long fileOffset, long major, long base, long size, long checksum,
			long timestamp, long auxiliaryId, String path) {}

	record ModuleUnload(long fileOffset, long major, long base, long auxiliaryId) {}

	record SequencePacket(long fileOffset, int subType, long major) {}

	/** Framed 0x11 bytes and provenance, without an assigned replay position. */
	record MemoryPacket(long fileOffset, long address, byte[] bytes) {}

	record WalkResult(long pages, Map<Integer, Long> packetTypes, List<ModulePacket> modules,
			List<ModuleUnload> moduleUnloads, List<SequencePacket> sequences) {}

	static WalkResult read(File run, TaskMonitor monitor) throws IOException, CancelledException {
		return read(run, TtdModuleRecordReader.read(run, monitor), monitor);
	}

	static WalkResult read(File run, List<TtdModuleRecordReader.ModuleLoad> known,
			TaskMonitor monitor) throws IOException, CancelledException {
		return read(run, known, monitor, -1, null);
	}

	/** Return a capture only if its offset is an exact boundary in the fully walked suffix. */
	static MemoryPacket readMemoryPacketAt(File run, long fileOffset, TaskMonitor monitor)
			throws IOException, CancelledException {
		List<MemoryPacket> matches = new ArrayList<>(1);
		read(run, TtdModuleRecordReader.read(run, monitor), monitor, fileOffset, matches::add);
		return matches.isEmpty() ? null : matches.get(0);
	}

	/** Enumerate only framed process-stream captures. No packet has an assigned replay time. */
	static void forEachMemoryPacket(File run, Consumer<MemoryPacket> consumer,
			TaskMonitor monitor) throws IOException, CancelledException {
		forEachMemoryPacket(run, TtdModuleRecordReader.read(run, monitor), consumer, monitor);
	}

	static void forEachMemoryPacket(File run, List<TtdModuleRecordReader.ModuleLoad> known,
			Consumer<MemoryPacket> consumer, TaskMonitor monitor)
			throws IOException, CancelledException {
		read(run, known, monitor, -1, consumer);
	}

	private static WalkResult read(File run, List<TtdModuleRecordReader.ModuleLoad> known,
			TaskMonitor monitor, long selectedOffset, Consumer<MemoryPacket> consumer)
			throws IOException, CancelledException {
		return new ProcessWalk(known, monitor, selectedOffset, consumer).read(run);
	}

	/** Decodes only the current framed packet; payload bytes never select a packet type. */
	private static final class ProcessWalk {
		private final List<TtdModuleRecordReader.ModuleLoad> known;
		private final TaskMonitor monitor;
		private final long selectedOffset;
		private final Consumer<MemoryPacket> consumer;
		private final Map<Integer, Long> types = new TreeMap<>();
		private final List<ModulePacket> modules = new ArrayList<>();
		private final List<ModuleUnload> unloads = new ArrayList<>();
		private final List<SequencePacket> sequences = new ArrayList<>();
		private byte[] bytes;
		private ByteBuffer data;
		private int offset;
		private int end;
		private long pageBase;
		private long firstOffset;

		ProcessWalk(List<TtdModuleRecordReader.ModuleLoad> known, TaskMonitor monitor,
				long selectedOffset, Consumer<MemoryPacket> consumer) {
			this.known = known;
			this.monitor = monitor;
			this.selectedOffset = selectedOffset;
			this.consumer = consumer;
		}

		WalkResult read(File run) throws IOException, CancelledException {
			if (known.isEmpty()) {
				throw new IOException("No TTD module-load anchor for process stream");
			}
			firstOffset = known.stream()
					.mapToLong(TtdModuleRecordReader.ModuleLoad::fileOffset)
					.min()
					.orElseThrow() +
				4;
			try (TtdPageFileReader pages = new TtdPageFileReader(run);
					RandomAccessFile file = new RandomAccessFile(run, "r")) {
				TtdPageFileReader.Stream stream = pages.readStreams()
						.stream()
						.filter(s -> s.id() == 1)
						.findFirst()
						.orElseThrow(
							() -> new IOException("TTD process stream is missing"));
				if (firstOffset / pages.pageSize() != stream.pages().get(0).indexInFile()) {
					throw new IOException(
						"TTD first module is not in the process-stream prologue page");
				}
				bytes = new byte[(int) pages.pageSize()];
				data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
				for (TtdPageFileReader.Page page : stream.pages()) {
					monitor.checkCancelled();
					readPage(file, page, pages.pageSize());
				}
				validateModules();
				return new WalkResult(stream.pages().size(), Map.copyOf(types),
					List.copyOf(modules), List.copyOf(unloads), List.copyOf(sequences));
			}
		}

		private void readPage(RandomAccessFile file, TtdPageFileReader.Page page, long pageSize)
				throws IOException {
			pageBase = page.indexInFile() * pageSize;
			file.seek(pageBase);
			file.readFully(bytes);
			end = Math.toIntExact(TtdPageFileReader.PAGE_USED_BYTES_ORIGIN + page.usedBytes());
			if (end > bytes.length) {
				throw new IOException("TTD used-byte count exceeds process page boundary");
			}
			offset = page.indexInStream() == 0
					? (int) (firstOffset % pageSize)
					: TtdPageFileReader.PAGE_HEADER_SIZE;
			while (offset < end) {
				if (end - offset < 4) {
					throw new IOException("Truncated TTD process packet");
				}
				int type = Byte.toUnsignedInt(bytes[offset]);
				int size = readPacket(type);
				types.merge(type, 1L, Long::sum);
				offset += size;
			}
		}

		private int readPacket(int type) throws IOException {
			return switch (type) {
				case TYPE_MEMORY_CAPTURE -> readMemory();
				case TYPE_MODULE_LOAD -> readModule();
				case TYPE_MODULE_UNLOAD -> readUnload();
				case TYPE_SEQUENCE -> readSequence();
				default -> throw unknownPacket(type);
			};
		}

		private IOException unknownPacket(int type) {
			return new IOException("Unknown TTD process packet 0x" + Integer.toHexString(type) +
				" at 0x" + Long.toHexString(pageBase + offset));
		}

		private int readMemory() throws IOException {
			if (bytes[offset + 1] != 0) {
				throw unknownPacket(0x11);
			}
			long packetOffset = pageBase + offset;
			int length = Short.toUnsignedInt(data.getShort(offset + PACKET_PARAMETER_OFFSET));
			int size = 12 + length;
			if (length == 0 || length > 4096 || size > end - offset) {
				throw new IOException("Invalid TTD memory record at 0x" +
					Long.toHexString(packetOffset));
			}
			if (consumer != null &&
				(selectedOffset < 0 || packetOffset == selectedOffset)) {
				consumer.accept(
					new MemoryPacket(packetOffset, data.getLong(offset + 4),
						Arrays.copyOfRange(bytes, offset + 12, offset + size)));
			}
			return size;
		}

		private int readModule() throws IOException {
			if (Short.toUnsignedInt(data.getShort(offset + PACKET_PARAMETER_OFFSET)) != 0) {
				throw unknownPacket(0x0c);
			}
			long packetOffset = pageBase + offset;
			if (end - offset < MODULE_PATH_OFFSET) {
				throw new IOException("Truncated TTD module record");
			}
			int characters = Short.toUnsignedInt(data.getShort(offset + MODULE_PATH_LENGTH_OFFSET));
			int size = (MODULE_PATH_OFFSET + 2 * characters + PACKET_ALIGNMENT - 1) &
				~(PACKET_ALIGNMENT - 1);
			if (characters < MIN_MODULE_PATH_CHARACTERS ||
				characters > MAX_MODULE_PATH_CHARACTERS || size > end - offset ||
				data.getShort(offset + MODULE_PATH_OFFSET + (characters - 1) * 2) != 0) {
				throw new IOException("Invalid TTD module packet at 0x" +
					Long.toHexString(packetOffset));
			}
			modules.add(new ModulePacket(packetOffset, data.getLong(offset + 4),
				data.getLong(offset + 12), Integer.toUnsignedLong(data.getInt(offset + 20)),
				Integer.toUnsignedLong(data.getInt(offset + 24)),
				Integer.toUnsignedLong(data.getInt(offset + 28)),
				Integer.toUnsignedLong(data.getInt(offset + 32)),
				new String(bytes, offset + MODULE_PATH_OFFSET, (characters - 1) * 2,
					StandardCharsets.UTF_16LE)));
			return size;
		}

		private int readUnload() throws IOException {
			if (bytes[offset + 1] != 0 ||
				Short.toUnsignedInt(data.getShort(offset + PACKET_PARAMETER_OFFSET)) != 0) {
				throw unknownPacket(0x0d);
			}
			long packetOffset = pageBase + offset;
			int size = 24;
			if (size > end - offset) {
				throw new IOException("Truncated TTD module unload at 0x" +
					Long.toHexString(packetOffset));
			}
			long major = data.getLong(offset + 4);
			long base = data.getLong(offset + 12);
			if (major <= 0 || major >= Long.MAX_VALUE || base < 0x10000 ||
				base >= 0x800000000000L || (base & 0xfff) != 0) {
				throw new IOException("Invalid TTD module unload at 0x" +
					Long.toHexString(packetOffset));
			}
			unloads.add(new ModuleUnload(packetOffset, major, base,
				Integer.toUnsignedLong(data.getInt(offset + 20))));
			return size;
		}

		private int readSequence() throws IOException {
			int subtype = bytes[offset + 1];
			if ((subtype != SEQUENCE_SOFT && subtype != SEQUENCE_HARD) ||
				Short.toUnsignedInt(data.getShort(offset + PACKET_PARAMETER_OFFSET)) != 0) {
				throw unknownPacket(0x04);
			}
			long packetOffset = pageBase + offset;
			int size = subtype == SEQUENCE_SOFT ? 20 : 24;
			if (size > end - offset) {
				throw new IOException("Truncated TTD process sequence");
			}
			sequences.add(new SequencePacket(packetOffset, bytes[offset + 1],
				data.getLong(offset + 4)));
			return size;
		}

		private void validateModules() throws IOException {
			if (modules.size() != known.size()) {
				throw new IOException("TTD process walk disagrees with module-load catalogue");
			}
			Map<Long, TtdModuleRecordReader.ModuleLoad> byOffset = new HashMap<>();
			for (TtdModuleRecordReader.ModuleLoad module : known) {
				byOffset.put(module.fileOffset() + 4, module);
			}
			for (ModulePacket packet : modules) {
				TtdModuleRecordReader.ModuleLoad module = byOffset.get(packet.fileOffset());
				if (module == null || module.major() != packet.major() ||
					module.base() != packet.base() || module.size() != packet.size() ||
					module.checksum() != packet.checksum() ||
					module.timestamp() != packet.timestamp() ||
					module.auxiliaryId() != packet.auxiliaryId() ||
					!module.path().equals(packet.path())) {
					throw new IOException("TTD process packet disagrees with module load at 0x" +
						Long.toHexString(packet.fileOffset()));
				}
			}
		}
	}

}
