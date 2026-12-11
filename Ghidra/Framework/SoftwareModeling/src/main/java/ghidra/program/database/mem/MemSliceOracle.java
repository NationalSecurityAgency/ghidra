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
package ghidra.program.database.mem;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.mem.*;

/**
 * Exports a stable, block-level description of a program's memory as JSON, so that two readers
 * of the same memory can be compared byte for byte.
 * <p>
 * The export answers one question: <em>does a reader of the memory database see the same bytes
 * as the program's own read path?</em> For every {@link MemoryBlock} it records
 * <ul>
 * <li>the block's identity as the database sees it: block record id, name, start address,
 * length, initialized flag and the persisted sub-block type of its first span;</li>
 * <li>the sha256 of <em>every</em> byte of the block, read through
 * {@link MemoryBlockDB#getBytes(long, byte[], int, int)} -- the call the production read path
 * uses, and therefore the call under test;</li>
 * <li>the sha256 of the first {@value #BLOCK_HEAD_BYTES} and last {@value #BLOCK_TAIL_BYTES}
 * bytes of the block, and of the first and last {@value #SUB_BLOCK_EDGE_BYTES} bytes of every
 * sub-block span, because those boundaries are where a reader switches source.</li>
 * </ul>
 * <p>
 * Two rules make the text comparable between two runs:
 * <ul>
 * <li>The native memory switch ({@code ghidra.db.nativeMem.enabled}) is never written into the
 * export.  It decides which reader serves a byte, not which byte is served, so a difference
 * between a switch-off run and a switch-on run is a real defect rather than an expected
 * difference.</li>
 * <li>Bytes that {@code Memory} refuses to read (uninitialized spans) are recorded with a
 * {@code null} digest instead of being skipped.  A block that cannot be read end to end has
 * {@code "readable":false}, and its spans are still listed, so the geometry is compared
 * too.</li>
 * </ul>
 * <p>
 * This class lives beside {@link MemoryBlockDB} rather than in a script because the block
 * record id ({@link MemoryBlockDB#getID()}) and the persisted sub-block type codes
 * ({@link MemoryMapDBAdapter#SUB_TYPE_BUFFER} and friends) are package private, and reading
 * them through reflection would be a second, less faithful source of truth.
 */
public final class MemSliceOracle {

	/** Identifies the JSON shape; changes whenever the shape changes. */
	public static final String SCHEMA = "ghidra-mem-slice/1";

	/** Bytes sampled at the start of every block. */
	public static final int BLOCK_HEAD_BYTES = 32;

	/** Bytes sampled at the end of every block. */
	public static final int BLOCK_TAIL_BYTES = 32;

	/** Bytes sampled at the start and at the end of every sub-block span. */
	public static final int SUB_BLOCK_EDGE_BYTES = 4;

	/** Block id reported for a block that is not a database block. */
	private static final int NO_BLOCK_ID = -1;

	/** Sub-block type reported for a block or a span whose type is unknown. */
	private static final int NO_SUB_TYPE = -1;

	/** Read granularity: big enough to keep the kernel calls few, small enough to bound memory. */
	private static final int READ_CHUNK = 1 << 20;

	private static final char[] HEX = "0123456789abcdef".toCharArray();

	private MemSliceOracle() {
		// static only
	}

	/**
	 * The export text plus the bookkeeping a caller wants to log next to it.
	 */
	public static final class Result {

		private final String json;
		private final int blockCount;
		private final long totalBytes;
		private final long bytesRead;
		private final int unreadableBlocks;
		private final boolean nativeSwitchOn;
		private final long nativeServedReads;
		private final long nativeServedBytes;
		private final long fallbackWarnings;
		private final long fileBytesSkipped;

		private Result(String json, int blockCount, long totalBytes, long bytesRead,
				int unreadableBlocks, boolean nativeSwitchOn, long nativeServedReads,
				long nativeServedBytes, long fallbackWarnings, long fileBytesSkipped) {
			this.json = json;
			this.blockCount = blockCount;
			this.totalBytes = totalBytes;
			this.bytesRead = bytesRead;
			this.unreadableBlocks = unreadableBlocks;
			this.nativeSwitchOn = nativeSwitchOn;
			this.nativeServedReads = nativeServedReads;
			this.nativeServedBytes = nativeServedBytes;
			this.fallbackWarnings = fallbackWarnings;
			this.fileBytesSkipped = fileBytesSkipped;
		}

		/**
		 * Returns the export text: one JSON object, no newlines, no trailing newline, so two
		 * exports can be compared byte for byte.
		 * @return the JSON text
		 */
		public String getJson() {
			return json;
		}

		/**
		 * Returns how many memory blocks were exported.
		 * @return the block count
		 */
		public int getBlockCount() {
			return blockCount;
		}

		/**
		 * Returns the sum of the lengths of all exported blocks.
		 * @return the total block length in bytes
		 */
		public long getTotalBytes() {
			return totalBytes;
		}

		/**
		 * Returns how many bytes the block read calls actually delivered, including the bytes
		 * read before a read that failed.  This is the number a caller logs next to the export
		 * to show that the bytes really were read rather than taken from a cache.
		 * @return the number of bytes read
		 */
		public long getBytesRead() {
			return bytesRead;
		}

		/**
		 * Returns how many blocks could not be read end to end and therefore carry no digest.
		 * @return the unreadable block count
		 */
		public int getUnreadableBlocks() {
			return unreadableBlocks;
		}

		/**
		 * Returns whether the native memory switch was on for this memory map.
		 * @return true if {@code ghidra.db.nativeMem.enabled} was on
		 */
		public boolean isNativeSwitchOn() {
			return nativeSwitchOn;
		}

		/**
		 * Returns how many reads the native kernel served in full during this export, or 0 when
		 * the native path was never taken.
		 * <p>
		 * This is routing evidence, not export content: it is deliberately kept out of the JSON
		 * so that a switch-off run and a switch-on run still have to compare equal byte for byte,
		 * while a caller can still show that the switch-on run really did read through the
		 * kernel.  A switch-on run that reports 0 here has proven nothing and must be treated as
		 * a failed evidence run.
		 * @return the number of native reads served during this export
		 */
		public long getNativeServedReads() {
			return nativeServedReads;
		}

		/**
		 * Returns how many bytes the native kernel served during this export, on the same basis
		 * as {@link #getNativeServedReads()}.
		 * @return the number of bytes served by the native read path
		 */
		public long getNativeServedBytes() {
			return nativeServedBytes;
		}

		/**
		 * Returns how many memory fallback warnings this export produced.
		 * <p>
		 * A block whose image the kernel refuses increments this count once, so the count is the
		 * process-wide answer to "did the native path give up on anything during this export?".
		 * A release run with the switch on has to report 0; the value is routing evidence, so it
		 * is kept out of the JSON like the served counts.
		 * @return the number of fallback warnings raised during this export
		 */
		public long getFallbackWarnings() {
			return fallbackWarnings;
		}

		/**
		 * Returns how many reads stayed in Java during this export because they touch a
		 * file-bytes span whose layers have been written to, counted apart from the fallback
		 * warnings because that gap is expected rather than a fault.
		 * <p>
		 * Kept out of the JSON like the other routing counts.  A switch-on release run has to
		 * report 0 here as well: the gate is nativeBytes == bytesRead, and any non-zero value
		 * means part of the export silently stayed in Java.
		 * @return the number of reads kept in Java because a file-bytes span was written to
		 */
		public long getFileBytesSkipped() {
			return fileBytesSkipped;
		}
	}

	/**
	 * Exports the given memory map.
	 * @param memory the memory to export
	 * @return the export text and its bookkeeping
	 */
	public static Result export(Memory memory) {
		long nativeReadsBefore = MemoryBlockDB.getNativeServedReads();
		long nativeBytesBefore = MemoryBlockDB.getNativeServedBytes();
		long fallbackBefore = MemoryMapDB.getMemFallbackWarnings();
		long fileBytesSkippedBefore = MemoryBlockDB.getFileBytesSkipped();
		StringBuilder json = new StringBuilder(4096);
		json.append("{\"schema\":");
		appendString(json, SCHEMA);
		json.append(",\"sampling\":{\"blockHeadBytes\":").append(BLOCK_HEAD_BYTES);
		json.append(",\"blockTailBytes\":").append(BLOCK_TAIL_BYTES);
		json.append(",\"subBlockEdgeBytes\":").append(SUB_BLOCK_EDGE_BYTES);
		json.append("},\"blocks\":[");

		MemoryBlock[] blocks = memory.getBlocks();
		Counter counter = new Counter();
		int unreadable = 0;
		for (int i = 0; i < blocks.length; i++) {
			if (i > 0) {
				json.append(',');
			}
			if (!appendBlock(json, blocks[i], counter)) {
				unreadable++;
			}
		}

		json.append("],\"summary\":{\"blocks\":").append(blocks.length);
		json.append(",\"bytes\":").append(counter.totalBytes);
		json.append(",\"bytesRead\":").append(counter.bytesRead);
		json.append(",\"unreadable\":").append(unreadable);
		json.append("}}");

		return new Result(json.toString(), blocks.length, counter.totalBytes, counter.bytesRead,
			unreadable, isNativeSwitchOn(memory),
			MemoryBlockDB.getNativeServedReads() - nativeReadsBefore,
			MemoryBlockDB.getNativeServedBytes() - nativeBytesBefore,
			MemoryMapDB.getMemFallbackWarnings() - fallbackBefore,
			MemoryBlockDB.getFileBytesSkipped() - fileBytesSkippedBefore);
	}

	/**
	 * Appends one block object.
	 * @param json the buffer
	 * @param block the block to describe
	 * @param counter running totals
	 * @return true if the whole block could be digested
	 */
	private static boolean appendBlock(StringBuilder json, MemoryBlock block, Counter counter) {
		long length = block.getSize();
		counter.totalBytes += length;

		Sample whole = digest(block, 0, length, counter);
		boolean readable = whole != null;

		json.append("{\"blockId\":").append(blockId(block));
		json.append(",\"name\":");
		appendString(json, block.getName());
		json.append(",\"start\":");
		appendString(json, block.getStart().toString());
		json.append(",\"length\":").append(length);
		json.append(",\"initialized\":").append(block.isInitialized());

		List<MemoryBlockSourceInfo> sources = block.getSourceInfos();
		json.append(",\"subType\":")
				.append(sources.isEmpty() ? NO_SUB_TYPE : persistedSubType(sources.get(0)));
		json.append(",\"readable\":").append(readable);
		json.append(",\"sha256\":");
		appendDigest(json, readable ? whole.sha256 : null);

		json.append(",\"head\":");
		appendSample(json, sample(block, 0, BLOCK_HEAD_BYTES, counter));
		json.append(",\"tail\":");
		appendSample(json,
			sample(block, Math.max(0, length - BLOCK_TAIL_BYTES), BLOCK_TAIL_BYTES, counter));

		json.append(",\"sources\":[");
		for (int i = 0; i < sources.size(); i++) {
			if (i > 0) {
				json.append(',');
			}
			appendSource(json, block, sources.get(i), i, counter);
		}
		json.append("]}");
		return readable;
	}

	private static void appendSource(StringBuilder json, MemoryBlock block,
			MemoryBlockSourceInfo source, int index, Counter counter) {
		long offset = source.getMinAddress().subtract(block.getStart());
		long length = source.getLength();
		long edge = Math.min(length, SUB_BLOCK_EDGE_BYTES);

		json.append("{\"index\":").append(index);
		json.append(",\"offset\":").append(offset);
		json.append(",\"length\":").append(length);
		json.append(",\"subType\":").append(persistedSubType(source));
		json.append(",\"first\":");
		appendSample(json, sample(block, offset, edge, counter));
		json.append(",\"last\":");
		appendSample(json, sample(block, offset + length - edge, edge, counter));
		json.append('}');
	}

	/**
	 * Digests a sample of at most {@code wanted} bytes at {@code offset}, clamped to the block.
	 * @return the sample, or null if the bytes could not be read
	 */
	private static Sample sample(MemoryBlock block, long offset, long wanted, Counter counter) {
		long length = Math.min(wanted, block.getSize() - offset);
		return digest(block, offset, length, counter);
	}

	/**
	 * Reads {@code length} bytes from {@code offset} and digests them.
	 * @return the sample, or null if the read path refused or shortened the read
	 */
	private static Sample digest(MemoryBlock block, long offset, long length, Counter counter) {
		if (length <= 0) {
			return null;
		}
		MessageDigest md = sha256();
		byte[] buffer = new byte[(int) Math.min(length, READ_CHUNK)];
		long done = 0;
		try {
			while (done < length) {
				int want = (int) Math.min(buffer.length, length - done);
				int got = readInto(block, offset + done, buffer, want);
				if (got <= 0) {
					return null;
				}
				md.update(buffer, 0, got);
				done += got;
				counter.bytesRead += got;
			}
		}
		catch (MemoryAccessException e) {
			return null;
		}
		return new Sample(offset, length, hex(md.digest()));
	}

	/**
	 * Reads bytes through the block's byte-array read, which is the call under test.
	 * <p>
	 * {@link MemoryBlock} itself has no offset-based read, so a database block is asked through
	 * {@link MemoryBlockDB#getBytes(long, byte[], int, int)}; anything else falls back to the
	 * address-based read.  A caller that reached for {@code getData()} or
	 * {@code getByte(Address)} instead would bypass the block-offset read path and prove
	 * nothing about it.
	 * @param block the block to read
	 * @param offset the offset in the block
	 * @param dst the destination
	 * @param len the number of bytes wanted
	 * @return the number of bytes delivered
	 * @throws MemoryAccessException if the read path refuses the bytes
	 */
	private static int readInto(MemoryBlock block, long offset, byte[] dst, int len)
			throws MemoryAccessException {
		if (block instanceof MemoryBlockDB dbBlock) {
			return dbBlock.getBytes(offset, dst, 0, len);
		}
		Address address = block.getStart().add(offset);
		return block.getBytes(address, dst, 0, len);
	}

	private static void appendSample(StringBuilder json, Sample sample) {
		if (sample == null) {
			json.append("null");
			return;
		}
		json.append("{\"offset\":").append(sample.offset);
		json.append(",\"length\":").append(sample.length);
		json.append(",\"sha256\":");
		appendDigest(json, sample.sha256);
		json.append('}');
	}

	private static void appendDigest(StringBuilder json, String digest) {
		if (digest == null) {
			json.append("null");
			return;
		}
		appendString(json, digest);
	}

	private static int blockId(MemoryBlock block) {
		if (block instanceof MemoryBlockDB dbBlock) {
			return (int) dbBlock.getID();
		}
		return NO_BLOCK_ID;
	}

	private static int persistedSubType(MemoryBlockSourceInfo source) {
		if (source instanceof MemoryBlockSourceInfoDB dbSource) {
			return dbSource.getPersistedSubType();
		}
		return NO_SUB_TYPE;
	}

	private static boolean isNativeSwitchOn(Memory memory) {
		if (memory instanceof MemoryMapDB dbMemory) {
			return dbMemory.isNativeMemSwitchOn();
		}
		return Boolean.parseBoolean(System.getProperty(MemoryMapDB.NATIVE_MEM_PROPERTY, "false"));
	}

	private static MessageDigest sha256() {
		try {
			return MessageDigest.getInstance("SHA-256");
		}
		catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("SHA-256 is required of every Java runtime", e);
		}
	}

	private static String hex(byte[] bytes) {
		StringBuilder buf = new StringBuilder(bytes.length * 2);
		for (byte b : bytes) {
			buf.append(HEX[(b >> 4) & 0xf]).append(HEX[b & 0xf]);
		}
		return buf.toString();
	}

	/**
	 * Appends a JSON string, escaping what JSON requires.
	 * @param json the buffer
	 * @param text the text to append
	 */
	private static void appendString(StringBuilder json, String text) {
		json.append('"');
		for (int i = 0; i < text.length(); i++) {
			char c = text.charAt(i);
			switch (c) {
				case '"' -> json.append("\\\"");
				case '\\' -> json.append("\\\\");
				case '\b' -> json.append("\\b");
				case '\f' -> json.append("\\f");
				case '\n' -> json.append("\\n");
				case '\r' -> json.append("\\r");
				case '\t' -> json.append("\\t");
				default -> {
					if (c < 0x20) {
						json.append("\\u%04x".formatted((int) c));
					}
					else {
						json.append(c);
					}
				}
			}
		}
		json.append('"');
	}

	/** One digested sample: where it started, how long it was, and its digest. */
	private static final class Sample {

		private final long offset;
		private final long length;
		private final String sha256;

		private Sample(long offset, long length, String sha256) {
			this.offset = offset;
			this.length = length;
			this.sha256 = sha256;
		}
	}

	/** Running totals for the summary section. */
	private static final class Counter {

		private long totalBytes;
		private long bytesRead;
	}
}
