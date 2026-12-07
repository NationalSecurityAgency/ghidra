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
package ghidra.file.formats.apple.apfs;

import java.io.IOException;
import java.util.*;
import java.util.regex.Pattern;

import ghidra.app.util.bin.*;
import ghidra.file.formats.apple.dmg.UDIFImage;
import ghidra.file.formats.apple.dmg.UDIFPartitionByteProvider;
import ghidra.file.formats.apple.dmg.UDIFImage.Partition;
import ghidra.formats.gfilesystem.*;
import ghidra.formats.gfilesystem.factory.GFileSystemFactoryByteProvider;
import ghidra.formats.gfilesystem.factory.GFileSystemProbeByteProvider;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/// Probes for and creates [APFSFileSystem] instances.
///
/// Handles:
///
/// - raw APFS containers (eg. the .dmg files found in iOS ipsw files)
/// - raw disk images with a GPT partition table that contains an APFS partition
/// - UDIF disk images (compressed or uncompressed .dmg files created by hdiutil) that
///   contain an APFS partition
public class APFSFileSystemFactory
		implements GFileSystemFactoryByteProvider<APFSFileSystem>, GFileSystemProbeByteProvider {

	private static final Pattern UDIF_APFS_PARTITION_NAME = Pattern.compile("Apple_APFS\\b");
	private static final Pattern UDIF_NON_APFS_PARTITION_NAME = Pattern.compile(
		"Apple_HFS|Apple_Free|Apple_partition_map|Driver|Patches|GPT |Master Boot Record|EFI");
	private static final long MIN_PARTITION_SIZE = 64 * 1024;

	// weak keys, and the values don't reference the provider, so entries are dropped along with
	// the provider
	private static final Map<ByteProvider, Optional<Partition>> UDIF_APFS_PARTITIONS =
		Collections.synchronizedMap(new WeakHashMap<>());

	private static final byte[] GPT_SIGNATURE = "EFI PART".getBytes();
	private static final int[] GPT_SECTOR_SIZES = { 512, 4096 };
	private static final int GPT_MAX_ENTRIES = 256;
	private static final int GPT_MIN_ENTRY_SIZE = 128;

	/// Location of a GPT partition.
	///
	/// @param offset offset of the partition in the disk image
	/// @param length length of the partition
	record GPTPartition(long offset, long length) {}

	@Override
	public boolean probe(ByteProvider byteProvider, FileSystemService fsService,
			TaskMonitor monitor) throws IOException, CancelledException {
		if (APFSContainer.isContainer(byteProvider)) {
			return true;
		}
		if (isUDIFWithAPFS(byteProvider)) {
			return true;
		}
		return findGPTAPFSPartition(byteProvider) != null;
	}

	/// {@return true if the specified provider is a UDIF (.dmg) image that has an APFS partition}
	///
	/// @param provider [ByteProvider]
	public static boolean isUDIFWithAPFS(ByteProvider provider) {
		return findUDIFAPFSPartition(provider) != null;
	}

	/// {@return the APFS partition of the specified UDIF image, or null if the provider isn't a
	/// UDIF image or doesn't have an APFS partition}
	///
	/// The result is remembered for each provider instance because the same provider is
	/// probed by several factories and then passed to [#create].
	///
	/// @param provider [ByteProvider]
	private static Partition findUDIFAPFSPartition(ByteProvider provider) {
		if (!UDIFImage.isUDIF(provider)) {
			return null;
		}
		return UDIF_APFS_PARTITIONS.computeIfAbsent(provider, p -> {
			try {
				return Optional.ofNullable(findAPFSPartition(UDIFImage.read(p), p));
			}
			catch (IOException e) {
				return Optional.empty();
			}
		}).orElse(null);
	}

	@Override
	public APFSFileSystem create(FSRLRoot targetFSRL, ByteProvider byteProvider,
			FileSystemService fsService, TaskMonitor monitor)
			throws IOException, CancelledException {
		// Unwrap the UDIF image and/or GPT partition table to reach the APFS container.  The
		// outer providers are handed to the file system to be closed along with the container.
		ByteProvider containerProvider = byteProvider;
		List<ByteProvider> outerProviders = new ArrayList<>();
		try {
			if (!APFSContainer.isContainer(containerProvider) &&
				UDIFImage.isUDIF(containerProvider)) {
				outerProviders.add(containerProvider);
				containerProvider = getUDIFPartition(containerProvider);
			}
			if (!APFSContainer.isContainer(containerProvider)) {
				GPTPartition partition = findGPTAPFSPartition(containerProvider);
				if (partition == null) {
					throw new IOException("Unable to find APFS container");
				}
				outerProviders.add(containerProvider);
				containerProvider = new ByteProviderWrapper(containerProvider, partition.offset(),
					partition.length(), containerProvider.getFSRL());
			}
		}
		catch (Exception e) {
			FSUtilities.uncheckedClose(containerProvider, null);
			outerProviders.forEach(bp -> FSUtilities.uncheckedClose(bp, null));
			throw e;
		}

		APFSFileSystem fs =
			new APFSFileSystem(targetFSRL, containerProvider, outerProviders, fsService);
		try {
			fs.mount(monitor);
			return fs;
		}
		catch (IOException | CancelledException e) {
			fs.close();
			throw e;
		}
	}

	private static ByteProvider getUDIFPartition(ByteProvider udifProvider) throws IOException {
		Partition partition = findUDIFAPFSPartition(udifProvider);
		if (partition == null) {
			throw new IOException("Unable to find APFS partition in UDIF image");
		}
		return new UDIFPartitionByteProvider(udifProvider, partition, udifProvider.getFSRL());
	}

	private static Partition findAPFSPartition(UDIFImage image, ByteProvider udifProvider) {
		List<Partition> partitions = image.getPartitions();
		for (Partition partition : partitions) {
			if (UDIF_APFS_PARTITION_NAME.matcher(partition.name()).find()) {
				return partition;
			}
		}
		// Some images (eg. Apple's developer disk images) use a generic name such as
		// "Whole_Disk" for a partition that contains a raw APFS container.  Peek at the
		// start of each partition that isn't obviously something else.
		for (Partition partition : partitions) {
			if (partition.length() < MIN_PARTITION_SIZE ||
				UDIF_NON_APFS_PARTITION_NAME.matcher(partition.name()).find()) {
				continue;
			}
			try (ByteProvider partitionProvider =
				new UDIFPartitionByteProvider(udifProvider, partition, null)) {
				if (APFSContainer.isContainer(partitionProvider)) {
					return partition;
				}
			}
			catch (IOException e) {
				// ignore, try next
			}
		}
		return null;
	}

	/// {@return the GPT partition that contains an APFS container, or null if not found}
	///
	/// @param provider [ByteProvider] containing a disk image
	static GPTPartition findGPTAPFSPartition(ByteProvider provider) {
		for (int sectorSize : GPT_SECTOR_SIZES) {
			try {
				GPTPartition result = findGPTAPFSPartition(provider, sectorSize);
				if (result != null) {
					return result;
				}
			}
			catch (IOException e) {
				// ignore, try next
			}
		}
		return null;
	}

	/// Searches the GPT partition entries for an APFS container.  The GPT header is in LBA 1:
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
	/// The partition type guid isn't checked, instead each partition is probed for an APFS
	/// container superblock.
	private static GPTPartition findGPTAPFSPartition(ByteProvider provider, int sectorSize)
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
			long offset = firstLBA * sectorSize;
			long length = (lastLBA - firstLBA + 1) * sectorSize;
			if (offset + length > provider.length()) {
				length = provider.length() - offset;
			}
			if (length > 0 && APFSContainer.isContainer(provider, offset)) {
				return new GPTPartition(offset, length);
			}
		}
		return null;
	}
}
