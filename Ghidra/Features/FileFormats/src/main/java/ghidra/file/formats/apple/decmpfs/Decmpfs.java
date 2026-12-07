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
package ghidra.file.formats.apple.decmpfs;

import static ghidra.file.formats.lzfse.LzfseFileSystemFactory.*;

import java.io.*;
import java.util.Arrays;

import ghidra.app.util.bin.*;
import ghidra.file.formats.lzfse.LzfseCliToolWrapper;
import ghidra.file.formats.zlib.ZLIB;
import ghidra.util.LittleEndianDataConverter;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/// Decompresses files that use HFS+/APFS transparent compression ("decmpfs").
///
/// The compressed data is either stored in the "com.apple.decmpfs" extended attribute (after
/// a 16 byte header), or in the file's resource fork (the "com.apple.ResourceFork" extended
/// attribute in APFS), split into 64KiB chunks.
/// ```
/// decmpfs_disk_header {                     // little endian
///    0  uint32  compression_magic;          // 'fpmc'
///    4  uint32  compression_type;           // CMP_xxx
///    8  uint64  uncompressed_size;
///   16  uint8   attr_bytes[];               // the compressed data, for the CMP_xxx_ATTR types
/// }
/// ```
/// See `decompressZlibRsrc()` and `decompressLzRsrc()` for the layout of the
/// resource fork.
public class Decmpfs {
	private static final int DECMPFS_HEADER_SIZE = 16;
	private static final int CHUNK_SIZE = 64 * 1024;

	private static final int CMP_UNCOMPRESSED_ATTR = 1;
	private static final int CMP_ZLIB_ATTR = 3;
	private static final int CMP_ZLIB_RSRC = 4;
	private static final int CMP_LZVN_ATTR = 7;
	private static final int CMP_LZVN_RSRC = 8;
	private static final int CMP_UNCOMPRESSED_MARKED_ATTR = 9;
	private static final int CMP_LZFSE_ATTR = 11;
	private static final int CMP_LZFSE_RSRC = 12;

	/// Parsed decmpfs header.
	///
	/// @param compressionType compression type
	/// @param uncompressedSize size of the file after decompression
	/// @param attrData bytes of the decmpfs attribute (including the header)
	public record Header(int compressionType, long uncompressedSize, byte[] attrData) {}

	/// Supplies the resource fork of a compressed file.
	@FunctionalInterface
	public interface ResourceForkSupplier {
		/// {@return a [ByteProvider] containing the resource fork, owned by the caller}
		///
		/// @throws IOException if the file has no resource fork or error reading
		ByteProvider get() throws IOException;
	}

	/// {@return the decmpfs [Header] parsed from the bytes of a "com.apple.decmpfs" extended
	/// attribute, or null if the bytes aren't a valid header}
	///
	/// @param attrData bytes of the extended attribute
	public static Header parseHeader(byte[] attrData) {
		if (attrData == null || attrData.length < DECMPFS_HEADER_SIZE) {
			return null;
		}
		byte[] magic = DecmpfsConstants.DECMPFS_MAGIC_BYTES;
		if (!Arrays.equals(attrData, 0, magic.length, magic, 0, magic.length)) {
			return null;
		}
		BinaryReader reader = new BinaryReader(new ByteArrayProvider(attrData), true);
		try {
			// compression_type, uncompressed_size
			return new Header(reader.readInt(4), reader.readLong(8), attrData);
		}
		catch (IOException e) {
			return null; // can't happen, length was checked
		}
	}

	private final Header header;
	private final ResourceForkSupplier resourceForkSupplier;
	private final String description;
	private final boolean isLzvn;

	/// Creates a decompressor for a compressed file.
	///
	/// @param header [Header] of the file
	/// @param resourceForkSupplier [ResourceForkSupplier] of the file's resource fork, only
	/// used for the compression types that store data in the resource fork
	/// @param description description of the file, used in error messages
	public Decmpfs(Header header, ResourceForkSupplier resourceForkSupplier,
			String description) {
		this.header = header;
		this.resourceForkSupplier = resourceForkSupplier;
		this.description = description;
		this.isLzvn = header.compressionType() == CMP_LZVN_ATTR ||
			header.compressionType() == CMP_LZVN_RSRC;
	}

	/// Decompresses the file, writing the bytes to the output stream.
	///
	/// @param os [OutputStream] to write to
	/// @param monitor [TaskMonitor]
	/// @throws IOException if error or unsupported compression type
	/// @throws CancelledException if cancelled
	public void decompress(OutputStream os, TaskMonitor monitor)
			throws IOException, CancelledException {
		byte[] attr = header.attrData();
		int attrPayloadLen = attr.length - DECMPFS_HEADER_SIZE;
		long size = header.uncompressedSize();
		switch (header.compressionType()) {
			case CMP_UNCOMPRESSED_ATTR:
				os.write(attr, DECMPFS_HEADER_SIZE, (int) Math.min(attrPayloadLen, size));
				break;
			case CMP_ZLIB_ATTR:
				os.write(zlibChunk(attr, DECMPFS_HEADER_SIZE, attrPayloadLen, (int) size));
				break;
			case CMP_ZLIB_RSRC:
				decompressZlibRsrc(os, monitor);
				break;
			case CMP_UNCOMPRESSED_MARKED_ATTR:
				// stored uncompressed after a 1 byte marker
				os.write(attr, DECMPFS_HEADER_SIZE + 1,
					(int) Math.min(Math.max(attrPayloadLen - 1, 0), size));
				break;
			case CMP_LZVN_ATTR:
			case CMP_LZFSE_ATTR:
				decompressLzAttr(os, attr, monitor);
				break;
			case CMP_LZVN_RSRC:
			case CMP_LZFSE_RSRC:
				decompressLzRsrc(os, monitor);
				break;
			default:
				throw new IOException("Unsupported decmpfs compression type %d for %s"
						.formatted(header.compressionType(), description));
		}
	}

	private ByteProvider getResourceFork() throws IOException {
		ByteProvider result = resourceForkSupplier.get();
		if (result == null) {
			throw new IOException("Missing resource fork for compressed file " + description);
		}
		return result;
	}

	/// Decompresses zlib chunks stored in a classic Mac resource fork.  The resource fork header
	/// is big endian, the chunk table is little endian:
	/// ```
	/// resource fork {
	///      0  uint32  data_offset;          // big endian, offset of the resource data
	///         ...
	///   data_offset:
	///      0  uint32  resource_len;         // big endian
	///      4  uint32  num_blocks;           // start of the chunk table
	///      8  struct {
	///           uint32  offset;             // relative to the start of the chunk table
	///           uint32  len;
	///         } blocks[num_blocks];
	/// }
	/// ```
	/// Each block decompresses to 64KiB, except for the last one.
	private void decompressZlibRsrc(OutputStream os, TaskMonitor monitor)
			throws IOException, CancelledException {
		try (ByteProvider rsrc = getResourceFork()) {
			BinaryReader beReader = new BinaryReader(rsrc, false);
			BinaryReader leReader = new BinaryReader(rsrc, true);
			long dataOfs = beReader.readUnsignedInt(0); // data_offset
			long tableOfs = dataOfs + 4; // skip resource_len
			long blockCount = leReader.readUnsignedInt(tableOfs); // num_blocks
			long remaining = header.uncompressedSize();
			if (blockCount * 8 > rsrc.length()) {
				throw new IOException("Bad zlib resource fork block count");
			}
			for (long i = 0; i < blockCount && remaining > 0; i++) {
				monitor.checkCancelled();
				long blockOfs = leReader.readUnsignedInt(tableOfs + 4 + i * 8); // blocks[i].offset
				long blockLen = leReader.readUnsignedInt(tableOfs + 8 + i * 8); // blocks[i].len
				if (blockLen > CHUNK_SIZE * 2) {
					throw new IOException("Bad zlib resource fork block length");
				}
				byte[] block = rsrc.readBytes(tableOfs + blockOfs, blockLen);
				int expected = (int) Math.min(CHUNK_SIZE, remaining);
				byte[] result = zlibChunk(block, 0, block.length, expected);
				os.write(result);
				remaining -= result.length;
			}
		}
	}

	private static byte[] zlibChunk(byte[] src, int ofs, int len, int expectedLen)
			throws IOException {
		if (len > 0 && (src[ofs] & 0x0f) == 0x0f) {
			// stored uncompressed, after a 1 byte marker
			return Arrays.copyOfRange(src, ofs + 1, ofs + 1 + Math.min(len - 1, expectedLen));
		}
		byte[] result = new byte[expectedLen];
		if (ZLIB.inflate(src, ofs, len, result) != expectedLen) {
			throw new IOException("Short zlib decmpfs chunk");
		}
		return result;
	}

	private void decompressLzAttr(OutputStream os, byte[] attr, TaskMonitor monitor)
			throws IOException, CancelledException {
		ByteArrayOutputStream lzStream = new ByteArrayOutputStream();
		appendLzChunk(lzStream, attr, DECMPFS_HEADER_SIZE, attr.length - DECMPFS_HEADER_SIZE,
			(int) header.uncompressedSize());
		writeInt(lzStream, LZFSE_ENDOFSTREAM_BLOCK_MAGIC);
		runLzfse(lzStream.toByteArray(), os, monitor);
	}

	/// Decompresses lzvn or lzfse chunks stored in the resource fork.  Unlike the zlib layout,
	/// the resource fork is just a little endian table of chunk offsets followed by the chunks:
	/// ```
	/// lz resource fork {
	///    0  uint32  chunk_offsets[num_chunks + 1];  // offsets from the start of the fork, the
	///                                               // last is the end of the last chunk
	///       uint8   chunks[];
	/// }
	/// ```
	/// Each chunk decompresses to 64KiB, except for the last one.  All the chunks are converted
	/// into a single lzfse stream that can be fed to the lzfse tool in one pass.
	private void decompressLzRsrc(OutputStream os, TaskMonitor monitor)
			throws IOException, CancelledException {
		try (ByteProvider rsrc = getResourceFork()) {
			BinaryReader reader = new BinaryReader(rsrc, true);
			// the first offset is also the size of the offset table
			long firstOfs = reader.readUnsignedInt(0); // chunk_offsets[0]
			long chunkCount = firstOfs / 4 - 1;
			long size = header.uncompressedSize();
			long expectedChunkCount = (size + CHUNK_SIZE - 1) / CHUNK_SIZE;
			if (firstOfs % 4 != 0 || chunkCount < expectedChunkCount ||
				firstOfs > rsrc.length()) {
				throw new IOException("Bad lz resource fork chunk table");
			}
			ByteArrayOutputStream lzStream = new ByteArrayOutputStream();
			long remaining = size;
			for (long i = 0; i < expectedChunkCount; i++) {
				monitor.checkCancelled();
				long start = reader.readUnsignedInt(i * 4); // chunk_offsets[i]
				long end = reader.readUnsignedInt((i + 1) * 4); // chunk_offsets[i + 1]
				if (end < start || end > rsrc.length() || end - start > CHUNK_SIZE * 2) {
					throw new IOException("Bad lz resource fork chunk offsets");
				}
				byte[] chunk = rsrc.readBytes(start, end - start);
				int expected = (int) Math.min(CHUNK_SIZE, remaining);
				appendLzChunk(lzStream, chunk, 0, chunk.length, expected);
				remaining -= expected;
			}
			writeInt(lzStream, LZFSE_ENDOFSTREAM_BLOCK_MAGIC);
			runLzfse(lzStream.toByteArray(), os, monitor);
		}
	}

	/// Appends a chunk to a lzfse stream, converting it to an lzfse block if needed.
	///
	/// @param lzStream stream to append to
	/// @param buf buffer containing the chunk
	/// @param ofs offset of the chunk in the buffer
	/// @param len length of the chunk
	/// @param expectedLen number of bytes the chunk should decompress to
	/// @throws IOException if error
	private void appendLzChunk(ByteArrayOutputStream lzStream, byte[] buf, int ofs, int len,
			int expectedLen) throws IOException {
		if (len <= 0) {
			return;
		}
		if (isLzvn) {
			if (buf[ofs] == 0x06) {
				// stored uncompressed after a 1 byte marker
				appendRawBlock(lzStream, buf, ofs + 1, Math.min(len - 1, expectedLen));
				return;
			}
			writeInt(lzStream, LZFSE_COMPRESSEDLZVN_BLOCK_MAGIC);
			writeInt(lzStream, expectedLen);
			writeInt(lzStream, len);
			lzStream.write(buf, ofs, len);
			return;
		}

		// lzfse: each chunk is a complete lzfse stream, or raw data after a 0xff marker
		if (buf[ofs] == (byte) 0xff) {
			appendRawBlock(lzStream, buf, ofs + 1, Math.min(len - 1, expectedLen));
			return;
		}
		if (len >= 4 && LittleEndianDataConverter.INSTANCE.getInt(buf,
			ofs + len - 4) == LZFSE_ENDOFSTREAM_BLOCK_MAGIC) {
			len -= 4; // strip the end-of-stream marker, a single one is added at the very end
		}
		lzStream.write(buf, ofs, len);
	}

	private static void appendRawBlock(ByteArrayOutputStream lzStream, byte[] data, int ofs,
			int len) throws IOException {
		writeInt(lzStream, LZFSE_UNCOMPRESSED_BLOCK_MAGIC);
		writeInt(lzStream, len);
		lzStream.write(data, ofs, len);
	}

	private static void writeInt(OutputStream os, int value) throws IOException {
		os.write(LittleEndianDataConverter.INSTANCE.getBytes(value));
	}

	private static void runLzfse(byte[] lzfseStream, OutputStream os, TaskMonitor monitor)
			throws IOException, CancelledException {
		LzfseCliToolWrapper tool = LzfseCliToolWrapper.getTool(monitor);
		tool.decompressStream(new ByteArrayInputStream(lzfseStream), os, monitor);
	}
}
