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
package ghidra.file.formats.apple.dmg;

import static ghidra.file.formats.lzfse.LzfseFileSystemFactory.*;

import java.io.*;
import java.util.*;

import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream;
import org.apache.commons.compress.compressors.xz.XZCompressorInputStream;
import org.jdom2.*;
import org.jdom2.input.SAXBuilder;

import ghidra.app.util.bin.*;
import ghidra.file.formats.lzfse.LzfseCliToolWrapper;
import ghidra.file.formats.zlib.ZLIB;
import ghidra.util.LittleEndianDataConverter;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.xml.XmlUtilities;

/**
 * Minimal reader for Apple UDIF disk images (the format used by most .dmg files).
 * <p>
 * A UDIF image is a sequence of (possibly compressed) data chunks, followed by an xml property
 * list that describes how the chunks map to the sectors of each partition of the disk image,
 * followed by a 512 byte "koly" trailer ({@link UDIFHeader}).
 * <p>
 * This class lists the partitions found in the property list ("blkx" resource).  Use
 * {@link UDIFPartitionByteProvider} to read the bytes of a partition.
 */
public class UDIFImage {
	private static final int SECTOR_SIZE = 512;

	private static final int MISH_MAGIC = 0x6d697368; // 'mish'
	private static final int MISH_HEADER_SIZE = 204;
	private static final int MISH_CHUNK_SIZE = 40;
	private static final long MAX_CHUNK_SIZE = 64 * 1024 * 1024;

	private static final int CHUNK_ZERO_FILL = 0x00000000;
	private static final int CHUNK_RAW = 0x00000001;
	private static final int CHUNK_IGNORE = 0x00000002;
	private static final int CHUNK_ADC = 0x80000004;
	private static final int CHUNK_ZLIB = 0x80000005;
	private static final int CHUNK_BZIP2 = 0x80000006;
	private static final int CHUNK_LZFSE = 0x80000007;
	private static final int CHUNK_LZMA = 0x80000008;
	private static final int CHUNK_COMMENT = 0x7ffffffe;
	private static final int CHUNK_TERMINATOR = 0xffffffff;

	/**
	 * A chunk of a partition.
	 *
	 * @param type chunk type (compression scheme)
	 * @param sectorNumber first sector of the chunk, relative to the start of the partition
	 * @param sectorCount number of sectors in the chunk
	 * @param compressedOffset offset of the chunk's data in the image
	 * @param compressedLength length of the chunk's data in the image
	 */
	public record Chunk(int type, long sectorNumber, long sectorCount, long compressedOffset,
			long compressedLength) {

		/**
		 * {@return offset of the chunk's first byte, relative to the start of the partition}
		 */
		public long start() {
			return sectorNumber * SECTOR_SIZE;
		}

		/**
		 * {@return number of decompressed bytes in the chunk}
		 */
		public long length() {
			return sectorCount * SECTOR_SIZE;
		}

		/**
		 * {@return offset just past the chunk's last byte, relative to the start of the partition}
		 */
		public long end() {
			return start() + length();
		}

		/**
		 * {@return true if the chunk's bytes are stored uncompressed in the image}
		 */
		public boolean isStored() {
			return type == CHUNK_RAW;
		}

		/**
		 * {@return true if the chunk's bytes are all zeros (no data is stored in the image)}
		 */
		public boolean isZeros() {
			return type == CHUNK_ZERO_FILL || type == CHUNK_IGNORE;
		}
	}

	/**
	 * A partition (a "blkx" table) in the image.
	 *
	 * @param name name of the partition, eg. "disk image (Apple_APFS : 4)"
	 * @param id id of the partition
	 * @param sectorCount number of sectors in the partition
	 * @param chunks list of the partition's {@link Chunk}s, sorted by sector number
	 */
	public record Partition(String name, int id, long sectorCount, List<Chunk> chunks) {

		/**
		 * {@return the number of bytes in the partition}
		 */
		public long length() {
			return sectorCount * SECTOR_SIZE;
		}
	}

	/**
	 * {@return true if the specified provider has a valid UDIF trailer}
	 *
	 * @param provider {@link ByteProvider}
	 */
	public static boolean isUDIF(ByteProvider provider) {
		try {
			if (provider.length() < SECTOR_SIZE) {
				return false;
			}
			UDIFHeader udif = UDIFHeader.read(provider);
			return udif.isValid() && udif.hasGoodOffsets(provider);
		}
		catch (IOException e) {
			return false;
		}
	}

	/**
	 * {@return a new {@link UDIFImage} with the header and partition list read from the specified
	 * provider, never null}
	 *
	 * @param provider {@link ByteProvider} containing a UDIF image
	 * @throws IOException if not a UDIF image or error parsing
	 */
	public static UDIFImage read(ByteProvider provider) throws IOException {
		UDIFHeader udif = UDIFHeader.read(provider);
		if (!udif.isValid() || !udif.hasGoodOffsets(provider)) {
			throw new IOException("Invalid UDIF trailer");
		}
		if (udif.getXmlLength() > Integer.MAX_VALUE) {
			throw new IOException("UDIF property list too large");
		}
		byte[] xmlBytes = provider.readBytes(udif.getXmlOffset(), udif.getXmlLength());
		List<Partition> partitions = parsePlist(xmlBytes, udif.getDataForkOffset());
		return new UDIFImage(partitions);
	}

	private final List<Partition> partitions;

	private UDIFImage(List<Partition> partitions) {
		this.partitions = partitions;
	}

	/**
	 * {@return the list of partitions in the image}
	 */
	public List<Partition> getPartitions() {
		return partitions;
	}

	/**
	 * {@return true if decompressing several of the specified chunk's type at once is cheaper
	 * than decompressing them one at a time}
	 *
	 * @param chunk {@link Chunk}
	 */
	static boolean isBatchable(Chunk chunk) {
		return chunk.type() == CHUNK_LZFSE;
	}

	/**
	 * {@return the decompressed bytes of each of the specified chunks}  A decompressed chunk may
	 * be shorter than {@link Chunk#length()}, in which case the remainder is zeros.
	 *
	 * @param provider {@link ByteProvider} containing the UDIF image
	 * @param chunks list of compressed {@link Chunk}s, all the same type
	 * @param monitor {@link TaskMonitor}
	 * @throws IOException if error reading or decompressing
	 * @throws CancelledException if cancelled
	 */
	static List<byte[]> decompressChunks(ByteProvider provider, List<Chunk> chunks,
			TaskMonitor monitor) throws IOException, CancelledException {
		if (chunks.size() > 1 && chunks.get(0).type() == CHUNK_LZFSE) {
			List<byte[]> result = unlzfseBatch(provider, chunks, monitor);
			if (result != null) {
				return result;
			}
		}
		List<byte[]> result = new ArrayList<>();
		for (Chunk chunk : chunks) {
			result.add(decompressChunk(provider, chunk, monitor));
		}
		return result;
	}

	private static byte[] decompressChunk(ByteProvider provider, Chunk chunk, TaskMonitor monitor)
			throws IOException, CancelledException {
		int len = (int) chunk.length();
		return switch (chunk.type()) {
			case CHUNK_ZLIB -> inflate(readChunk(provider, chunk), len);
			case CHUNK_BZIP2 -> bunzip2(readChunk(provider, chunk), len);
			case CHUNK_LZMA -> unxz(readChunk(provider, chunk), len);
			case CHUNK_ADC -> adcDecompress(readChunk(provider, chunk), len);
			case CHUNK_LZFSE -> unlzfse(readChunk(provider, chunk), len, monitor);
			default -> throw new IOException(
				"Unsupported UDIF chunk type: 0x%x".formatted(chunk.type()));
		};
	}

	private static byte[] readChunk(ByteProvider provider, Chunk chunk) throws IOException {
		return provider.readBytes(chunk.compressedOffset(), chunk.compressedLength());
	}

	private static byte[] inflate(byte[] compressed, int expectedLen) throws IOException {
		byte[] result = new byte[expectedLen];
		ZLIB.inflate(compressed, 0, compressed.length, result);
		return result; // a short chunk is padded with zeros
	}

	private static byte[] bunzip2(byte[] compressed, int expectedLen) throws IOException {
		try (InputStream is =
			new BZip2CompressorInputStream(new ByteArrayInputStream(compressed))) {
			return is.readNBytes(expectedLen);
		}
	}

	private static byte[] unxz(byte[] compressed, int expectedLen) throws IOException {
		try (InputStream is = new XZCompressorInputStream(new ByteArrayInputStream(compressed))) {
			return is.readNBytes(expectedLen);
		}
	}

	private static byte[] unlzfse(byte[] compressed, int expectedLen, TaskMonitor monitor)
			throws IOException, CancelledException {
		LzfseCliToolWrapper lzfseTool = LzfseCliToolWrapper.getTool(monitor);
		ByteArrayOutputStream baos = new ByteArrayOutputStream(expectedLen);
		lzfseTool.decompressStream(new ByteArrayInputStream(compressed), baos, monitor);
		return baos.toByteArray();
	}

	/**
	 * Decompresses several lzfse chunks with a single run of the lzfse tool by joining their
	 * blocks into a single stream (dropping the end-of-stream block of all but the last chunk).
	 *
	 * @return the decompressed bytes of each chunk, or null if the chunks couldn't be joined or
	 * their decompressed lengths can't be determined
	 */
	private static List<byte[]> unlzfseBatch(ByteProvider provider, List<Chunk> chunks,
			TaskMonitor monitor) throws IOException, CancelledException {
		ByteArrayOutputStream joined = new ByteArrayOutputStream();
		long totalLen = 0;
		for (int i = 0; i < chunks.size(); i++) {
			byte[] compressed = readChunk(provider, chunks.get(i));
			int len = compressed.length;
			if (len < 4 || LittleEndianDataConverter.INSTANCE.getInt(compressed,
				len - 4) != LZFSE_ENDOFSTREAM_BLOCK_MAGIC) {
				return null;
			}
			joined.write(compressed, 0, i < chunks.size() - 1 ? len - 4 : len);
			totalLen += chunks.get(i).length();
		}
		byte[] all = unlzfse(joined.toByteArray(), (int) totalLen, monitor);
		if (all.length != totalLen) {
			return null; // some chunk was short, can't tell where each one ends
		}
		List<byte[]> result = new ArrayList<>();
		int ofs = 0;
		for (Chunk chunk : chunks) {
			int len = (int) chunk.length();
			result.add(Arrays.copyOfRange(all, ofs, ofs + len));
			ofs += len;
		}
		return result;
	}

	/**
	 * {@return the result of decompressing Apple Data Compression (ADC) data}
	 *
	 * @param src compressed bytes
	 * @param expectedLen expected length of decompressed data
	 * @throws IOException if bad data
	 */
	static byte[] adcDecompress(byte[] src, int expectedLen) throws IOException {
		byte[] dest = new byte[expectedLen];
		int in = 0;
		int out = 0;
		try {
			while (in < src.length && out < expectedLen) {
				int b = src[in] & 0xff;
				if ((b & 0x80) != 0) {
					// literal run
					int len = (b & 0x7f) + 1;
					len = Math.min(len, expectedLen - out);
					System.arraycopy(src, in + 1, dest, out, len);
					in += len + 1;
					out += len;
					continue;
				}
				int len;
				int offset;
				if ((b & 0x40) != 0) {
					// 3 byte code
					len = (b & 0x3f) + 4;
					offset = ((src[in + 1] & 0xff) << 8) | (src[in + 2] & 0xff);
					in += 3;
				}
				else {
					// 2 byte code
					len = ((b & 0x3c) >> 2) + 3;
					offset = ((b & 0x03) << 8) | (src[in + 1] & 0xff);
					in += 2;
				}
				int from = out - offset - 1;
				if (from < 0) {
					throw new IOException("Bad ADC back reference");
				}
				for (int i = 0; i < len && out < expectedLen; i++) {
					dest[out++] = dest[from + i];
				}
			}
		}
		catch (IndexOutOfBoundsException e) {
			throw new IOException("Bad ADC compressed data", e);
		}
		return dest;
	}

	//---------------------------------------------------------------------------------------------

	private static List<Partition> parsePlist(byte[] xmlBytes, long dataForkOffset)
			throws IOException {
		Document doc;
		try {
			SAXBuilder sax = XmlUtilities.createSecureSAXBuilder(false, true);
			doc = sax.build(new ByteArrayInputStream(xmlBytes));
		}
		catch (JDOMException e) {
			throw new IOException("Error parsing UDIF property list", e);
		}
		Element rootDict = doc.getRootElement().getChild("dict");
		Element rsrcFork = getDictValue(rootDict, "resource-fork");
		Element blkx = getDictValue(rsrcFork, "blkx");
		if (blkx == null || !"array".equals(blkx.getName())) {
			throw new IOException("Missing blkx resource in UDIF property list");
		}
		List<Partition> result = new ArrayList<>();
		for (Element blkxDict : blkx.getChildren("dict")) {
			Element nameElem = getDictValue(blkxDict, "Name");
			if (nameElem == null) {
				nameElem = getDictValue(blkxDict, "CFName");
			}
			Element idElem = getDictValue(blkxDict, "ID");
			Element dataElem = getDictValue(blkxDict, "Data");
			if (dataElem == null) {
				continue;
			}
			String name = nameElem != null ? nameElem.getTextTrim() : "";
			int id = 0;
			try {
				id = idElem != null ? Integer.parseInt(idElem.getTextTrim()) : 0;
			}
			catch (NumberFormatException e) {
				// ignore
			}
			byte[] mish;
			try {
				mish = Base64.getMimeDecoder().decode(dataElem.getText().trim());
			}
			catch (IllegalArgumentException e) {
				throw new IOException("Bad base64 data in UDIF property list", e);
			}
			result.add(parseMish(name, id, mish, dataForkOffset));
		}
		return result;
	}

	private static Element getDictValue(Element dict, String keyName) {
		if (dict == null) {
			return null;
		}
		List<Element> children = dict.getChildren();
		for (int i = 0; i < children.size() - 1; i++) {
			Element child = children.get(i);
			if ("key".equals(child.getName()) && keyName.equals(child.getTextTrim())) {
				return children.get(i + 1);
			}
		}
		return null;
	}

	private static Partition parseMish(String name, int id, byte[] mish, long dataForkOffset)
			throws IOException {
		BinaryReader br = new BinaryReader(new ByteArrayProvider(mish), false /* BE */);
		if (mish.length < MISH_HEADER_SIZE || br.readInt(0) != MISH_MAGIC) {
			throw new IOException("Bad UDIF blkx table: " + name);
		}
		long sectorCount = br.readLong(16);
		long dataOffset = br.readLong(24);
		int chunkCount = br.readInt(200);
		if (chunkCount < 0 ||
			MISH_HEADER_SIZE + (long) chunkCount * MISH_CHUNK_SIZE > mish.length) {
			throw new IOException("Bad UDIF blkx chunk count: " + name);
		}
		List<Chunk> chunks = new ArrayList<>();
		for (int i = 0; i < chunkCount; i++) {
			long ofs = MISH_HEADER_SIZE + (long) i * MISH_CHUNK_SIZE;
			int type = br.readInt(ofs);
			if (type == CHUNK_TERMINATOR) {
				break;
			}
			if (type == CHUNK_COMMENT) {
				continue;
			}
			long chunkSector = br.readLong(ofs + 8);
			long chunkSectorCount = br.readLong(ofs + 16);
			long compOffset = br.readLong(ofs + 24);
			long compLength = br.readLong(ofs + 32);
			if (chunkSector < 0 || chunkSectorCount < 0 || compOffset < 0 || compLength < 0 ||
				chunkSectorCount * SECTOR_SIZE > MAX_CHUNK_SIZE || compLength > MAX_CHUNK_SIZE) {
				throw new IOException("Bad UDIF chunk values: " + name);
			}
			chunks.add(new Chunk(type, chunkSector, chunkSectorCount,
				dataForkOffset + dataOffset + compOffset, compLength));
		}
		chunks.sort(Comparator.comparingLong(Chunk::sectorNumber));
		for (int i = 1; i < chunks.size(); i++) {
			if (chunks.get(i).start() < chunks.get(i - 1).end()) {
				throw new IOException("Overlapping UDIF chunks: " + name);
			}
		}
		return new Partition(name, id, sectorCount, chunks);
	}

}
