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
import java.util.function.*;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Reads the outer page framing of a TTD .run file. The file starts with a header page; subsequent
 * pages carry streams of variable-sized packets. Bounded candidate readers expose raw structural
 * evidence, not replay positions or applied state. Layout observations from cmd01/notepad01 and the
 * shipped expCreateThreadExit01 recording are described in ttd/packet-layouts.md.
 */
final class TtdPageFileReader implements AutoCloseable {
	static final String RUN_MAGIC = "TTDLog\0";
	static final long RUN_ID_OFFSET = 0x48;
	static final int RUN_FILE_TYPE_OFFSET = 0x14;
	static final int RUN_REVISION_OFFSET = 0x15;
	static final int RUN_PAGE_SHIFT_OFFSET = 0x18;
	static final int RUN_OPEN_INFO_SIZE_OFFSET = 0x1a;
	static final int RUN_HEADER_SIZE = 0x28;
	static final int PAGE_HEADER_SIZE = 0x1c;
	// usedBytes is measured from +0x14, while continuation packets start after +0x1c.
	static final int PAGE_USED_BYTES_ORIGIN = 0x14;
	static final int MIN_PAGE_SHIFT = 16;
	static final int MAX_PAGE_SHIFT = 24;
	private static final int CAPTURE_SIZE = 0x1000;
	private static final int CAPTURE_RECORD_HEADER_SIZE = 12;
	private static final int THREAD_TEB_RECORD_OFFSET = 0x74;
	private static final int THREAD_TEB_CAPTURE_SIZE = 0x1840;
	private final RandomAccessFile file;
	private final long pageSize;

	record Page(int streamId, long indexInStream, long indexInFile, long nextIndexInFile,
			long packetCount, long usedBytes) {}

	/** Summary of a logical stream, which can occupy non-adjacent file pages. */
	record Stream(int id, List<Page> pages, long packetCount) {}

	/** Repeated process/thread IDs in the first page of a non-memory stream. */
	record ThreadStream(int streamId, long processId, long threadId) {}

	/** Location and contents of a guest-memory capture, without an inferred replay position. */
	record MemoryCapture(long fileOffset, long address, byte[] bytes) {}

	/**
	 * Raw 0x23 RegisterData packet candidate. Values are packed in nonzero-ID order with
	 * architecture-dependent widths; neither register names nor a replay position are implied.
	 */
	record RegisterDataCandidate(long fileOffset, int streamId, byte[] zeroedIds,
			byte[] nonzeroIds, byte[] valueBytes) {
		/** Split the raw bytes only when a separately verified descriptor supplies every width. */
		List<IndexedRegisterValue> decodeValues(IntUnaryOperator widthForId) throws IOException {
			List<IndexedRegisterValue> values = new ArrayList<>();
			int offset = 0;
			for (byte id : nonzeroIds) {
				int index = Byte.toUnsignedInt(id);
				int width = widthForId.applyAsInt(index);
				if (width <= 0 || width > valueBytes.length - offset) {
					throw new IOException("Invalid width for TTD register ID " + index);
				}
				values.add(new IndexedRegisterValue(index,
					Arrays.copyOfRange(valueBytes, offset, offset + width)));
				offset += width;
			}
			if (offset != valueBytes.length) {
				throw new IOException("TTD register widths do not consume the packet data");
			}
			return List.copyOf(values);
		}
	}

	/** Register ID and its raw bytes, without an inferred name or replay time. */
	record IndexedRegisterValue(int id, byte[] bytes) {}

	/**
	 * An observed hard-sequence marker followed by a second sequence marker. The stream ID and
	 * file offset locate the bytes; they do not identify a replay thread or a memory snapshot.
	 */
	record SequenceBoundary(long fileOffset, int streamId, long major, long nextMajor) {}

	TtdPageFileReader(File run) throws IOException {
		file = new RandomAccessFile(run, "r");
		try {
			byte[] header = new byte[RUN_HEADER_SIZE];
			file.readFully(header);
			if (!RUN_MAGIC.equals(new String(header, 0, RUN_MAGIC.length(),
				StandardCharsets.US_ASCII))) {
				throw new IOException("Not a TTD .run file");
			}
			ByteBuffer data = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
			int fileType = Byte.toUnsignedInt(data.get(RUN_FILE_TYPE_OFFSET));
			int revision = Byte.toUnsignedInt(data.get(RUN_REVISION_OFFSET));
			int pageShift = Byte.toUnsignedInt(data.get(RUN_PAGE_SHIFT_OFFSET));
			// cmd01, notepad01, and expCreateThreadExit01 have 14 00 58 00 at +0x18:
			// the size is 88 at +0x1a, not 22528 from the former sequential +0x19 read.
			int openInfoSize = Short.toUnsignedInt(data.getShort(RUN_OPEN_INFO_SIZE_OFFSET));
			if (fileType != 1 || revision != 0 || pageShift < MIN_PAGE_SHIFT ||
				pageShift > MAX_PAGE_SHIFT) {
				throw new IOException("Unsupported TTD page file type, revision, or page size");
			}
			pageSize = 1L << pageShift;
			if (pageSize <= RUN_HEADER_SIZE + openInfoSize || file.length() < 2 * pageSize ||
				file.length() % pageSize != 0) {
				throw new IOException("Invalid TTD page file size or header");
			}
		}
		catch (IOException | RuntimeException e) {
			file.close();
			throw e;
		}
	}

	long pageSize() {
		return pageSize;
	}

	long pageCount() throws IOException {
		return file.length() / pageSize;
	}

	/** @return null for a zero-filled/unallocated page, or its validated framing metadata */
	Page readPage(long pageIndex) throws IOException {
		if (pageIndex <= 0 || pageIndex >= pageCount()) {
			throw new IOException("TTD page index out of bounds: " + pageIndex);
		}
		file.seek(pageIndex * pageSize);
		byte[] header = new byte[PAGE_HEADER_SIZE];
		// Keep the zero-marker early return: no remaining header fields are interpreted.
		file.readFully(header, 0, Integer.BYTES);
		ByteBuffer data = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
		int marker = data.getInt(0);
		if (marker == 0) {
			return null; // Preallocated, but unwritten, trailing page
		}
		if (marker != 0x65676150) { // ASCII "Page", little endian
			throw new IOException("Invalid TTD page marker at index " + pageIndex);
		}
		file.readFully(header, Integer.BYTES, PAGE_HEADER_SIZE - Integer.BYTES);
		int streamId = data.getInt(4);
		long inStream = Integer.toUnsignedLong(data.getInt(8));
		long inFile = Integer.toUnsignedLong(data.getInt(12));
		long next = Integer.toUnsignedLong(data.getInt(16));
		long packets = Integer.toUnsignedLong(data.getInt(20));
		long used = Integer.toUnsignedLong(data.getInt(24));
		if (streamId <= 0 || inFile != pageIndex || next < pageIndex ||
			next >= pageCount() ||
			used > pageSize || (packets == 0) != (used == 0)) {
			throw new IOException("Invalid TTD page header at index " + pageIndex);
		}
		return new Page(streamId, inStream, inFile, next, packets, used);
	}

	/**
	 * Enumerate allocated pages in file order and group them by stream. The index-in-stream and
	 * next-page links must agree, even when other streams' pages are interleaved in the file.
	 */
	List<Stream> readStreams() throws IOException {
		Map<Integer, List<Page>> byStream = new LinkedHashMap<>();
		Map<Integer, Long> packetCounts = new HashMap<>();
		Map<Integer, Page> previous = new HashMap<>();
		for (long i = 1; i < pageCount(); i++) {
			Page page = readPage(i);
			if (page == null) {
				continue; // The recorder may have preallocated trailing pages.
			}
			Page prev = previous.put(page.streamId(), page);
			if ((prev == null && page.indexInStream() != 0) ||
				(prev != null && (page.indexInStream() != prev.indexInStream() + 1 ||
					prev.nextIndexInFile() != i))) {
				throw new IOException("Broken TTD page chain for stream " + page.streamId());
			}
			byStream.computeIfAbsent(page.streamId(), _id -> new ArrayList<>()).add(page);
			packetCounts.merge(page.streamId(), page.packetCount(), Long::sum);
		}
		List<Stream> result = new ArrayList<>();
		for (Map.Entry<Integer, List<Page>> entry : byStream.entrySet()) {
			Page last = entry.getValue().get(entry.getValue().size() - 1);
			if (last.nextIndexInFile() != last.indexInFile()) {
				throw new IOException("Unterminated TTD page chain for stream " + entry.getKey());
			}
			result.add(new Stream(entry.getKey(), List.copyOf(entry.getValue()),
				packetCounts.get(entry.getKey())));
		}
		return List.copyOf(result);
	}

	/**
	 * Read the two copies of the process/thread identifiers in each thread-stream prologue.
	 * The process ID is at +0xc0 and +0x858, and the thread ID at +0xc8 and +0x860.
	 * Unrecognized prologues are left as streams instead of assigning guessed thread IDs.
	 */
	List<ThreadStream> readThreadStreams() throws IOException {
		return readThreadStreams(readStreams());
	}

	List<ThreadStream> readThreadStreams(List<Stream> streams) throws IOException {
		List<ThreadStream> result = new ArrayList<>();
		byte[] prologue = new byte[0x868];
		ByteBuffer data = ByteBuffer.wrap(prologue).order(ByteOrder.LITTLE_ENDIAN);
		for (Stream stream : streams) {
			if (stream.id() == 1) {
				continue;
			}
			file.seek(stream.pages().get(0).indexInFile() * pageSize);
			file.readFully(prologue);
			long processId = data.getLong(0xc0);
			long threadId = data.getLong(0xc8);
			if (processId == 0 || processId > 0xffffffffL ||
				threadId == 0 || threadId > 0xffffffffL ||
				processId != data.getLong(0x858) || threadId != data.getLong(0x860)) {
				continue;
			}
			result.add(new ThreadStream(stream.id(), processId, threadId));
		}
		return List.copyOf(result);
	}

	/**
	 * Read the validated initial TEB capture embedded at the fixed position in a thread prologue.
	 * This is entry input, not a generally timed 0x11 process-stream packet.
	 */
	MemoryCapture readThreadTebCapture(int streamId, long processId, long threadId)
			throws IOException {
		Stream stream = readStreams().stream()
				.filter(s -> s.id() == streamId)
				.findFirst()
				.orElse(null);
		if (stream == null || streamId == 1) {
			return null;
		}
		long base = stream.pages().get(0).indexInFile() * pageSize;
		file.seek(base + THREAD_TEB_RECORD_OFFSET);
		byte[] record = new byte[CAPTURE_RECORD_HEADER_SIZE + THREAD_TEB_CAPTURE_SIZE];
		file.readFully(record);
		ByteBuffer data = ByteBuffer.wrap(record).order(ByteOrder.LITTLE_ENDIAN);
		if (record[0] != TYPE_MEMORY_CAPTURE || record[1] != 0 ||
			Short.toUnsignedInt(
				data.getShort(PACKET_PARAMETER_OFFSET)) != THREAD_TEB_CAPTURE_SIZE) {
			return null;
		}
		long teb = data.getLong(4);
		int payload = CAPTURE_RECORD_HEADER_SIZE;
		if (teb == 0 || (teb & 0xfff) != 0 || data.getLong(payload + 0x30) != teb ||
			data.getLong(payload + 0x40) != processId || data.getLong(payload + 0x48) != threadId ||
			data.getLong(payload + 0x7d8) != processId ||
			data.getLong(payload + 0x7e0) != threadId) {
			return null;
		}
		return new MemoryCapture(base + THREAD_TEB_RECORD_OFFSET, teb,
			Arrays.copyOfRange(record, payload, record.length));
	}

	/**
	 * Find candidate hard-sequence boundaries in non-memory streams. TTDReplay.dll recognizes the
	 * 04 02 packet as a hard sequence and reads its major at offset +4. The supported form is a
	 * 24-byte record followed by 04 01 and a later major. This bounded prologue scan does not infer
	 * a step count or time-associated state.
	 */
	void forEachSequenceBoundary(Consumer<SequenceBoundary> consumer) throws IOException {
		try {
			forEachSequenceBoundary(consumer, TaskMonitor.DUMMY);
		}
		catch (CancelledException e) {
			throw new AssertionError("Dummy monitor cancelled", e);
		}
	}

	void forEachSequenceBoundary(Consumer<SequenceBoundary> consumer, TaskMonitor monitor)
			throws IOException, CancelledException {
		byte[] buffer = new byte[(int) pageSize];
		ByteBuffer data = ByteBuffer.wrap(buffer).order(ByteOrder.LITTLE_ENDIAN);
		for (long pageIndex = 1; pageIndex < pageCount(); pageIndex++) {
			monitor.checkCancelled();
			Page page = readPage(pageIndex);
			if (page == null || page.streamId() == 1) {
				continue;
			}
			file.seek(pageIndex * pageSize);
			file.readFully(buffer);
			int end = Math.toIntExact(PAGE_USED_BYTES_ORIGIN + page.usedBytes());
			if (end > buffer.length) {
				throw new IOException("TTD used-byte count exceeds execution page boundary");
			}
			for (int pos = PAGE_HEADER_SIZE; pos + 36 <= end; pos++) {
				if (buffer[pos] != TYPE_SEQUENCE || buffer[pos + 1] != SEQUENCE_HARD ||
					buffer[pos + 2] != 0 || buffer[pos + 3] != 0 ||
					buffer[pos + 24] != TYPE_SEQUENCE ||
					buffer[pos + 25] != SEQUENCE_SOFT || buffer[pos + 26] != 0 ||
					buffer[pos + 27] != 0) {
					continue;
				}
				long major = data.getLong(pos + 4);
				long nextMajor = data.getLong(pos + 28);
				if (major > 0 && nextMajor > major) {
					consumer.accept(new SequenceBoundary(pageIndex * pageSize + pos,
						page.streamId(), major, nextMajor));
					pos += 35;
				}
			}
		}
	}

	/**
	 * Read stream-1 pages consisting entirely of consecutive 0x11 records. The two-byte
	 * little-endian length at record offset 2 can be shorter than 0x1000; validate those records
	 * too, but deliver only aligned, full-page captures. Mixed-content pages are skipped. Neither
	 * the record order nor its file offset establishes a replay position.
	 */
	void forEachFramedMemoryCapture(Consumer<MemoryCapture> consumer) throws IOException {
		try {
			forEachFramedMemoryCapture(consumer, TaskMonitor.DUMMY);
		}
		catch (CancelledException e) {
			throw new AssertionError("Dummy monitor cancelled", e);
		}
	}

	void forEachFramedMemoryCapture(Consumer<MemoryCapture> consumer, TaskMonitor monitor)
			throws IOException, CancelledException {
		byte[] buffer = new byte[(int) pageSize];
		ByteBuffer data = ByteBuffer.wrap(buffer).order(ByteOrder.LITTLE_ENDIAN);
		for (long pageIndex = 1; pageIndex < pageCount(); pageIndex++) {
			monitor.checkCancelled();
			Page page = readPage(pageIndex);
			if (page == null || page.streamId() != 1 || page.packetCount() == 0 ||
				page.packetCount() > (pageSize - PAGE_HEADER_SIZE) / CAPTURE_RECORD_HEADER_SIZE ||
				page.usedBytes() < 8 + page.packetCount() * (CAPTURE_RECORD_HEADER_SIZE + 1)) {
				continue;
			}
			file.seek(pageIndex * pageSize);
			file.readFully(buffer);
			List<MemoryCapture> captures = new ArrayList<>();
			int offset = PAGE_HEADER_SIZE;
			boolean valid = true;
			for (long i = 0; i < page.packetCount(); i++) {
				if (offset + CAPTURE_RECORD_HEADER_SIZE > pageSize ||
					buffer[offset] != TYPE_MEMORY_CAPTURE || buffer[offset + 1] != 0) {
					valid = false;
					break;
				}
				int length = Short.toUnsignedInt(data.getShort(offset + PACKET_PARAMETER_OFFSET));
				if (length == 0 || length > CAPTURE_SIZE ||
					offset + CAPTURE_RECORD_HEADER_SIZE + length > pageSize) {
					valid = false;
					break;
				}
				long address = data.getLong(offset + 4);
				if (address == 0 ||
					(length == CAPTURE_SIZE && (address & (CAPTURE_SIZE - 1)) != 0)) {
					valid = false;
					break;
				}
				if (length == CAPTURE_SIZE) {
					captures.add(new MemoryCapture(pageIndex * pageSize + offset, address,
						Arrays.copyOfRange(buffer, offset + CAPTURE_RECORD_HEADER_SIZE,
							offset + CAPTURE_RECORD_HEADER_SIZE + CAPTURE_SIZE)));
				}
				offset += CAPTURE_RECORD_HEADER_SIZE + length;
			}
			// In the observed pages, usedBytes counts from page offset 0x14, not 0x1c.
			if (valid && offset == PAGE_USED_BYTES_ORIGIN + page.usedBytes()) {
				captures.forEach(consumer);
			}
		}
	}

	/**
	 * Read a candidate RegisterData packet at a known .run offset. The replay DLL reads the
	 * little-endian 16-bit data length at +2, zero/nonzero register counts at +4/+5, then the
	 * two ID lists and packed value bytes at +6. Actual values have widths defined by an
	 * architecture-specific descriptor table. This raw candidate reader deliberately does not
	 * choose a descriptor; TtdThreadContextReader provides the checked x64 descriptor. This method
	 * validates local framing only; byte patterns inside other payloads can resemble packets.
	 */
	RegisterDataCandidate readRegisterDataCandidate(long offset) throws IOException {
		if (offset < pageSize || offset > file.length() - REGISTER_DATA_PREFIX_SIZE) {
			return null;
		}
		long withinPage = offset % pageSize;
		if (withinPage < PAGE_HEADER_SIZE || withinPage > pageSize - REGISTER_DATA_PREFIX_SIZE) {
			return null;
		}
		Page page = readPage(offset / pageSize);
		if (page == null || page.streamId() == 1) {
			return null;
		}
		long usedEnd = PAGE_USED_BYTES_ORIGIN + page.usedBytes();
		if (usedEnd > pageSize || withinPage + REGISTER_DATA_PREFIX_SIZE > usedEnd) {
			return null;
		}
		file.seek(offset);
		byte[] header = new byte[REGISTER_DATA_PREFIX_SIZE];
		file.readFully(header);
		if (header[0] != TYPE_REGISTER_DATA || header[1] != 0) {
			return null;
		}
		ByteBuffer view = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
		int length = Short.toUnsignedInt(view.getShort(PACKET_PARAMETER_OFFSET));
		int zeroed = Byte.toUnsignedInt(header[4]);
		int nonzero = Byte.toUnsignedInt(header[5]);
		long paddedSize = (REGISTER_DATA_PREFIX_SIZE + (long) length + PACKET_ALIGNMENT - 1) &
			~(PACKET_ALIGNMENT - 1L);
		if (zeroed + nonzero > length || paddedSize > usedEnd - withinPage) {
			return null;
		}
		byte[] data = new byte[length];
		file.readFully(data);
		return new RegisterDataCandidate(offset, page.streamId(),
			Arrays.copyOfRange(data, 0, zeroed),
			Arrays.copyOfRange(data, zeroed, zeroed + nonzero),
			Arrays.copyOfRange(data, zeroed + nonzero, length));
	}

	@Override
	public void close() throws IOException {
		file.close();
	}
}
