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
package ghidra.file.formats.apple.partition;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;

/// Reads the partition table of a raw disk image.
///
/// Handles GUID partition tables (GPT) and Apple partition maps (APM).  Partition types are
/// not interpreted; callers are expected to probe each partition for the file system they
/// are looking for.
public class DiskPartitions {

	/// Location of a partition in a disk image.
	///
	/// @param name name of the partition, or an empty string if it has none
	/// @param type type of the partition (APM only), or an empty string
	/// @param offset offset of the partition in the disk image
	/// @param length length of the partition
	public record DiskPartition(String name, String type, long offset, long length) {}

	private static final byte[] GPT_SIGNATURE = "EFI PART".getBytes(StandardCharsets.US_ASCII);
	private static final int[] GPT_SECTOR_SIZES = { 512, 4096 };
	private static final int GPT_MAX_ENTRIES = 256;
	private static final int GPT_MIN_ENTRY_SIZE = 128;

	private static final byte[] APM_DDM_SIGNATURE = { 'E', 'R' };
	private static final byte[] APM_ENTRY_SIGNATURE = { 'P', 'M' };
	private static final int APM_DEFAULT_BLOCK_SIZE = 512;
	private static final int APM_MAX_ENTRIES = 256;

	/// {@return the partitions found in the GPT or APM partition table of the disk image, or an
	/// empty list if the image doesn't have a recognized partition table}
	///
	/// Partitions are clipped to the length of the image, and empty partitions are skipped.
	///
	/// @param provider [ByteProvider] containing a disk image
	public static List<DiskPartition> read(ByteProvider provider) {
		for (int sectorSize : GPT_SECTOR_SIZES) {
			try {
				List<DiskPartition> result = readGPT(provider, sectorSize);
				if (result != null) {
					return result;
				}
			}
			catch (IOException e) {
				// ignore, try next
			}
		}
		try {
			List<DiskPartition> result = readAPM(provider);
			if (result != null) {
				return result;
			}
		}
		catch (IOException e) {
			// ignore
		}
		return List.of();
	}

	/// Reads the GPT partition entries.  The GPT header is in LBA 1:
	/// ```
	/// gpt_header {
	///    0  char    signature[8];           // "EFI PART"
	///       ...
	///   72  uint64  partition_entry_lba;    // first sector of the partition entry array
	///   80  uint32  num_partition_entries;
	///   84  uint32  partition_entry_size;
	///       ...
	/// }
	///
	/// gpt_partition_entry {
	///    0  guid_t  partition_type_guid;
	///   16  guid_t  unique_partition_guid;
	///   32  uint64  starting_lba;
	///   40  uint64  ending_lba;             // inclusive
	///   48  uint64  attributes;
	///   56  char16  partition_name[36];
	/// }
	/// ```
	private static List<DiskPartition> readGPT(ByteProvider provider, int sectorSize)
			throws IOException {
		if (provider.length() < sectorSize * 2L) {
			return null;
		}
		BinaryReader br = new BinaryReader(provider, true);
		if (!Arrays.equals(br.readByteArray(sectorSize, GPT_SIGNATURE.length), GPT_SIGNATURE)) {
			return null;
		}
		long entriesLBA = br.readLong(sectorSize + 72); // partition_entry_lba
		int entryCount = br.readInt(sectorSize + 80); // num_partition_entries
		entryCount = Math.min(entryCount, GPT_MAX_ENTRIES);
		int entrySize = br.readInt(sectorSize + 84); // partition_entry_size
		if (entrySize < GPT_MIN_ENTRY_SIZE || entriesLBA <= 0) {
			return null;
		}
		List<DiskPartition> result = new ArrayList<>();
		for (int i = 0; i < entryCount; i++) {
			long entryOfs = entriesLBA * sectorSize + (long) i * entrySize;
			if (entryOfs + entrySize > provider.length()) {
				break;
			}
			long firstLBA = br.readLong(entryOfs + 32); // starting_lba
			long lastLBA = br.readLong(entryOfs + 40); // ending_lba
			if (firstLBA <= 0 || lastLBA < firstLBA) {
				continue;
			}
			String name = trimNul(new String(br.readByteArray(entryOfs + 56, 72),
				StandardCharsets.UTF_16LE)); // partition_name
			addPartition(result, provider, name, "", firstLBA * sectorSize,
				(lastLBA - firstLBA + 1) * sectorSize);
		}
		return result;
	}

	/// Reads the Apple partition map.  Block 0 is the driver descriptor map, followed by one
	/// partition map entry per block:
	/// ```
	/// Block0 {                              // big endian
	///    0  uint16  sbSig;                  // 'ER'
	///    2  uint16  sbBlkSize;
	///       ...
	/// }
	///
	/// Partition {
	///    0  uint16  pmSig;                  // 'PM'
	///    2  uint16  pmSigPad;
	///    4  uint32  pmMapBlkCnt;            // number of entries in the map
	///    8  uint32  pmPyPartStart;          // first block of the partition
	///   12  uint32  pmPartBlkCnt;           // number of blocks in the partition
	///   16  char    pmPartName[32];
	///   48  char    pmParType[32];
	///       ...
	/// }
	/// ```
	private static List<DiskPartition> readAPM(ByteProvider provider) throws IOException {
		BinaryReader br = new BinaryReader(provider, false);
		int blockSize = APM_DEFAULT_BLOCK_SIZE;
		if (provider.length() >= 4 &&
			Arrays.equals(br.readByteArray(0, 2), APM_DDM_SIGNATURE)) { // sbSig
			int ddmBlockSize = br.readUnsignedShort(2); // sbBlkSize
			if (ddmBlockSize >= 512 && ddmBlockSize <= 4096 &&
				Integer.bitCount(ddmBlockSize) == 1) {
				blockSize = ddmBlockSize;
			}
		}
		if (provider.length() < blockSize * 2L ||
			!Arrays.equals(br.readByteArray(blockSize, 2), APM_ENTRY_SIGNATURE)) { // pmSig
			return null;
		}
		long entryCount = br.readUnsignedInt(blockSize + 4); // pmMapBlkCnt
		entryCount = Math.min(entryCount, APM_MAX_ENTRIES);
		List<DiskPartition> result = new ArrayList<>();
		for (long i = 1; i <= entryCount; i++) {
			long entryOfs = i * blockSize;
			if (entryOfs + blockSize > provider.length() ||
				!Arrays.equals(br.readByteArray(entryOfs, 2), APM_ENTRY_SIGNATURE)) { // pmSig
				break;
			}
			long start = br.readUnsignedInt(entryOfs + 8); // pmPyPartStart
			long count = br.readUnsignedInt(entryOfs + 12); // pmPartBlkCnt
			String name = readCString(br, entryOfs + 16, 32); // pmPartName
			String type = readCString(br, entryOfs + 48, 32); // pmParType
			addPartition(result, provider, name, type, start * blockSize, count * blockSize);
		}
		return result;
	}

	private static void addPartition(List<DiskPartition> result, ByteProvider provider,
			String name, String type, long offset, long length) {
		if (offset <= 0 || offset >= provider.length()) {
			return;
		}
		length = Math.min(length, provider.length() - offset);
		if (length > 0) {
			result.add(new DiskPartition(name, type, offset, length));
		}
	}

	private static String readCString(BinaryReader br, long offset, int maxLen)
			throws IOException {
		return trimNul(new String(br.readByteArray(offset, maxLen), StandardCharsets.US_ASCII));
	}

	private static String trimNul(String s) {
		int nul = s.indexOf('\0');
		return nul >= 0 ? s.substring(0, nul) : s;
	}
}
