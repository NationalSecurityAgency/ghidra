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
package ghidra.file.formats.apple.hfsplus;

import java.io.IOException;
import java.util.*;
import java.util.regex.Pattern;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.ByteProviderWrapper;
import ghidra.file.formats.apple.dmg.*;
import ghidra.file.formats.apple.dmg.UDIFImage.Partition;
import ghidra.file.formats.apple.hfsplus.HFSPlusVolume.Location;
import ghidra.file.formats.apple.partition.DiskPartitions;
import ghidra.file.formats.apple.partition.DiskPartitions.DiskPartition;
import ghidra.formats.gfilesystem.*;
import ghidra.formats.gfilesystem.factory.GFileSystemFactoryByteProvider;
import ghidra.formats.gfilesystem.factory.GFileSystemProbeByteProvider;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.CryptoException;
import ghidra.util.task.TaskMonitor;

/// Probes for and creates [HFSPlusFileSystem] instances.
///
/// Handles:
///
/// - raw HFS+ and HFSX volumes, including HFS+ volumes embedded in an HFS wrapper volume
/// - raw disk images with a GPT or APM partition table that contains HFS+ volumes
/// - UDIF disk images (compressed or uncompressed .dmg files created by hdiutil) that contain
///   HFS+ volumes
/// - encrypted disk images (the "encrcdsa" / "cdsaencr" formats found in older iOS ipsw files),
///   which are decrypted with keys that are looked up using the name of the ipsw file
public class HFSPlusFileSystemFactory
		implements GFileSystemFactoryByteProvider<HFSPlusFileSystem>, GFileSystemProbeByteProvider {

	private static final Pattern UDIF_NON_HFS_PARTITION_NAME = Pattern.compile(
		"Apple_APFS|Apple_Free|Apple_partition_map|Driver|Patches|GPT |Master Boot Record|EFI");
	private static final long MIN_PARTITION_SIZE = 64 * 1024;

	/// Location of an HFS+ volume in a disk image.
	///
	/// @param udifPartition the UDIF partition that contains the volume, or null if the disk
	/// image isn't a UDIF image
	/// @param location [Location] of the volume, relative to the UDIF partition if there is one
	record VolumeLocation(Partition udifPartition, Location location) {}

	// weak keys, and the values don't reference the provider, so entries are dropped along with
	// the provider
	private static final Map<ByteProvider, List<VolumeLocation>> UDIF_VOLUMES =
		Collections.synchronizedMap(new WeakHashMap<>());

	@Override
	public boolean probe(ByteProvider byteProvider, FileSystemService fsService,
			TaskMonitor monitor) throws IOException, CancelledException {
		// Encrypted images are claimed without decrypting them, because decrypting is
		// expensive.  The images that use this encryption (iOS 9 and earlier) predate APFS, so
		// they contain HFS+ volumes.
		return isDecryptable(byteProvider) || !findVolumes(byteProvider).isEmpty();
	}

	@Override
	public HFSPlusFileSystem create(FSRLRoot targetFSRL, ByteProvider byteProvider,
			FileSystemService fsService, TaskMonitor monitor)
			throws IOException, CancelledException {
		ByteProvider imageProvider = byteProvider;
		List<ByteProvider> volumeProviders = new ArrayList<>();
		List<ByteProvider> extraProviders = new ArrayList<>();
		Map<Partition, ByteProvider> partitionProviders = new HashMap<>();
		try {
			if (isEncrypted(imageProvider)) {
				ByteProvider encrypted = imageProvider;
				imageProvider = decrypt(encrypted, fsService, monitor);
				FSUtilities.uncheckedClose(encrypted, null);
			}
			List<VolumeLocation> locations = findVolumes(imageProvider);
			if (locations.isEmpty()) {
				throw new IOException("Unable to find an HFS+ volume");
			}
			for (VolumeLocation vl : locations) {
				ByteProvider base = imageProvider;
				if (vl.udifPartition() != null) {
					ByteProvider udifImage = imageProvider;
					base = partitionProviders.computeIfAbsent(vl.udifPartition(),
						p -> new UDIFPartitionByteProvider(udifImage, p, udifImage.getFSRL()));
				}
				Location loc = vl.location();
				volumeProviders.add(new ByteProviderWrapper(base, loc.offset(), loc.length(),
					imageProvider.getFSRL()));
			}
			// close the partition providers before the image they read from
			extraProviders.addAll(partitionProviders.values());
			extraProviders.add(imageProvider);
		}
		catch (IOException | CancelledException | RuntimeException e) {
			// the volume providers are wrappers that don't need to be closed
			partitionProviders.values().forEach(bp -> FSUtilities.uncheckedClose(bp, null));
			FSUtilities.uncheckedClose(imageProvider, null);
			throw e;
		}

		HFSPlusFileSystem fs =
			new HFSPlusFileSystem(targetFSRL, volumeProviders, extraProviders, fsService);
		try {
			fs.mount(monitor);
			return fs;
		}
		catch (IOException | CancelledException | RuntimeException e) {
			fs.close();
			throw e;
		}
	}

	/// {@return the HFS+ volumes in the specified disk image, or an empty list if none}
	///
	/// For UDIF images, the result is remembered for each provider instance because the same
	/// provider is probed by several factories and then passed to [#create].
	///
	/// @param provider [ByteProvider] containing an HFS+ volume or a disk image
	static List<VolumeLocation> findVolumes(ByteProvider provider) {
		if (UDIFImage.isUDIF(provider)) {
			return UDIF_VOLUMES.computeIfAbsent(provider,
				HFSPlusFileSystemFactory::findUDIFVolumes);
		}
		return findRawVolumes(provider).stream().map(loc -> new VolumeLocation(null, loc)).toList();
	}

	private static List<VolumeLocation> findUDIFVolumes(ByteProvider udifProvider) {
		UDIFImage image;
		try {
			image = UDIFImage.read(udifProvider);
		}
		catch (IOException e) {
			return List.of();
		}
		List<VolumeLocation> result = new ArrayList<>();
		for (Partition partition : image.getPartitions()) {
			if (partition.length() < MIN_PARTITION_SIZE ||
				UDIF_NON_HFS_PARTITION_NAME.matcher(partition.name()).find()) {
				continue;
			}
			try (ByteProvider partitionProvider =
				new UDIFPartitionByteProvider(udifProvider, partition, null)) {
				for (Location loc : findRawVolumes(partitionProvider)) {
					result.add(new VolumeLocation(partition, loc));
				}
			}
			catch (IOException e) {
				// ignore, try next
			}
		}
		return List.copyOf(result);
	}

	/// {@return the HFS+ volumes found at the start of the provider, or in the partitions of its
	/// partition table}
	///
	/// @param provider [ByteProvider] containing an HFS+ volume or a raw disk image
	private static List<Location> findRawVolumes(ByteProvider provider) {
		Location loc = HFSPlusVolume.locate(provider, 0, provider.length());
		if (loc != null) {
			return List.of(loc);
		}
		List<Location> result = new ArrayList<>();
		for (DiskPartition partition : DiskPartitions.read(provider)) {
			loc = HFSPlusVolume.locate(provider, partition.offset(), partition.length());
			if (loc != null) {
				result.add(loc);
			}
		}
		return result;
	}

	/// {@return true if the provider is an encrypted disk image that is nested in a container,
	/// which is needed to look up its decryption keys}
	///
	/// @param provider [ByteProvider]
	private static boolean isDecryptable(ByteProvider provider) {
		FSRL fsrl = provider.getFSRL();
		return fsrl != null && fsrl.getNestingDepth() >= 2 && isEncrypted(provider);
	}

	private static boolean isEncrypted(ByteProvider provider) {
		try {
			if (provider.length() < DmgConstants.DMG_MAGIC_LENGTH) {
				return false;
			}
			byte[] magic = provider.readBytes(0, DmgConstants.DMG_MAGIC_LENGTH);
			return Arrays.equals(magic, DmgConstants.DMG_MAGIC_BYTES_v1) ||
				Arrays.equals(magic, DmgConstants.DMG_MAGIC_BYTES_v2);
		}
		catch (IOException e) {
			return false;
		}
	}

	/// {@return a [ByteProvider] containing the decrypted disk image}
	///
	/// The decryption keys are specific to the ipsw file that contains the disk image, so the
	/// disk image must be nested in a container.
	private static ByteProvider decrypt(ByteProvider provider, FileSystemService fsService,
			TaskMonitor monitor) throws IOException, CancelledException {
		FSRL containerFSRL = provider.getFSRL();
		if (containerFSRL == null || containerFSRL.getNestingDepth() < 2) {
			throw new CryptoException("Unable to decrypt DMG data because DMG crypto keys " +
				"are specific to the container it is embedded in and this DMG was not " +
				"in a container");
		}
		String dmgName = containerFSRL.getName();
		// the name of the iphone.ipsw container is used to look up the crypto keys
		String containerName = containerFSRL.getName(1);
		return fsService.getDerivedByteProvider(containerFSRL, null,
			"decrypted " + containerName, provider.length(),
			() -> new DmgDecryptorStream(containerName, dmgName, provider), monitor);
	}
}
