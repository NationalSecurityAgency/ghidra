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

import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;

import org.apache.commons.io.FilenameUtils;

import ghidra.app.util.bin.ByteProvider;
import ghidra.file.formats.apple.decmpfs.Decmpfs;
import ghidra.file.formats.apple.decmpfs.Decmpfs.Header;
import ghidra.formats.gfilesystem.*;
import ghidra.formats.gfilesystem.annotations.FileSystemInfo;
import ghidra.formats.gfilesystem.fileinfo.FileAttributes;
import ghidra.formats.gfilesystem.fileinfo.FileType;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/// A read-only file system that lists and extracts the files found in HFS+ and HFSX volumes.
///
/// The volumes can be raw volumes, partitions of a disk image, or partitions of a UDIF (.dmg)
/// disk image, which may be encrypted (see [HFSPlusFileSystemFactory]).
///
/// Each volume is presented as a top-level directory, named after the volume.
///
/// Hard links are presented as copies of the file (or directory) they link to, and the
/// volume's private hard link metadata directories are hidden.  Resource forks and extended
/// attributes (other than those used for transparent compression) are not presented.
//@formatter:off
@FileSystemInfo(
	type = "hfsplus",
	description = "HFS+",
	factory = HFSPlusFileSystemFactory.class
)
//@formatter:on
public class HFSPlusFileSystem extends AbstractFileSystem<HFSPlusEntry> {

	/// Name of the folder that holds the targets of file hard links.
	static final String PRIVATE_DATA_FOLDER = "\0\0\0\0HFS+ Private Data";
	/// Name of the folder that holds the targets of directory hard links.
	static final String PRIVATE_DIR_FOLDER = ".HFS+ Private Directory Data\r";

	private static final int MAX_SYMLINK_LENGTH = 4096;

	private List<ByteProvider> volumeProviders;
	private List<ByteProvider> extraProviders;
	private List<HFSPlusVolume> volumes = new ArrayList<>();

	/// Creates a new instance.  Call [#mount(TaskMonitor)] before using.
	///
	/// @param fsFSRL [FSRLRoot] of this file system
	/// @param volumeProviders a [ByteProvider] for each HFS+ volume, owned by this instance
	/// @param extraProviders other [ByteProvider]s to close when this file system is closed,
	/// after the volume providers
	/// @param fsService [FileSystemService]
	public HFSPlusFileSystem(FSRLRoot fsFSRL, List<ByteProvider> volumeProviders,
			List<ByteProvider> extraProviders, FileSystemService fsService) {
		super(fsFSRL, fsService);
		this.volumeProviders = new ArrayList<>(volumeProviders);
		this.extraProviders = new ArrayList<>(extraProviders);
	}

	/// Reads the volumes and indexes all files.
	///
	/// @param monitor [TaskMonitor]
	/// @throws IOException if error or bad data
	/// @throws CancelledException if cancelled
	public void mount(TaskMonitor monitor) throws IOException, CancelledException {
		Set<String> usedNames = new HashSet<>();
		for (int i = 0; i < volumeProviders.size(); i++) {
			monitor.checkCancelled();
			HFSPlusVolume volume = new HFSPlusVolume(volumeProviders.get(i));
			try {
				volume.mount(monitor);
			}
			catch (IOException e) {
				Msg.warn(this, "Unable to read HFS+ volume %d in %s: %s".formatted(i,
					fsFSRL.getContainer(), e.getMessage()));
				volume.clear();
				continue;
			}
			volumes.add(volume);

			String volName = uniqueName(volume.getName(), i, usedNames);
			if (volume.isJournalDirty()) {
				Msg.warn(this, ("HFS+ volume '%s' in %s has journal transactions that haven't " +
					"been written to the volume, recently changed files may be missing or out " +
					"of date").formatted(volName, fsFSRL.getContainer()));
			}
			GFile volDir = fsIndex.storeFileWithParent(volName, fsIndex.getRootDir(), -1, true,
				0, new HFSPlusEntry(volume, null, null, null));
			monitor.initialize(volume.getFileCount() + volume.getFolderCount(),
				"Indexing HFS+ volume " + volName);
			new VolumeIndexer(volume).indexFolder(HFSPlusVolume.ROOT_FOLDER_ID, volDir,
				monitor);
			volume.clearIndexOnlyRecords();
		}
		if (volumes.isEmpty()) {
			throw new IOException("No readable HFS+ volumes found");
		}
	}

	private static String uniqueName(String name, int index, Set<String> usedNames) {
		String result = name == null || name.isBlank() ? "volume" + index : name;
		result = result.replace('/', '_');
		if (!usedNames.add(result)) {
			result = result + "_" + index;
			usedNames.add(result);
		}
		return result;
	}

	/// Adds the files and folders of a volume to the file system index.
	private class VolumeIndexer {
		private final HFSPlusVolume volume;
		private final HFSPlusCatalogRecord privateDataFolder;
		private final HFSPlusCatalogRecord privateDirFolder;
		// children of the private folders, by name ("iNode<n>" and "dir_<n>")
		private final Map<String, HFSPlusCatalogRecord> fileLinkTargets;
		private final Map<String, HFSPlusCatalogRecord> dirLinkTargets;
		// the first directory indexed for each directory hard link target, by target folder id
		private final Map<Long, GFile> indexedDirLinkTargets = new HashMap<>();
		private final Set<Long> ancestors = new HashSet<>();

		VolumeIndexer(HFSPlusVolume volume) {
			this.volume = volume;
			this.privateDataFolder =
				getFolder(volume.getChild(HFSPlusVolume.ROOT_FOLDER_ID, PRIVATE_DATA_FOLDER));
			this.privateDirFolder =
				getFolder(volume.getChild(HFSPlusVolume.ROOT_FOLDER_ID, PRIVATE_DIR_FOLDER));
			this.fileLinkTargets = getChildrenByName(privateDataFolder);
			this.dirLinkTargets = getChildrenByName(privateDirFolder);
		}

		private static HFSPlusCatalogRecord getFolder(HFSPlusCatalogRecord rec) {
			return rec != null && rec.isFolder() ? rec : null;
		}

		private Map<String, HFSPlusCatalogRecord> getChildrenByName(
				HFSPlusCatalogRecord folder) {
			Map<String, HFSPlusCatalogRecord> result = new HashMap<>();
			if (folder != null) {
				for (HFSPlusCatalogRecord rec : volume.getChildren(folder.getId())) {
					result.putIfAbsent(rec.getName(), rec);
				}
			}
			return result;
		}

		void indexFolder(long folderId, GFile dirFile, TaskMonitor monitor)
				throws IOException, CancelledException {
			if (!ancestors.add(folderId)) {
				return; // directory hard link loop
			}
			for (HFSPlusCatalogRecord rec : volume.getChildren(folderId)) {
				monitor.checkCancelled();
				monitor.incrementProgress();
				String name = rec.getName();
				if (name.isEmpty() || ".".equals(name) || "..".equals(name) ||
					rec == privateDataFolder || rec == privateDirFolder) {
					continue;
				}
				if (rec.isFolder()) {
					GFile subDir = fsIndex.storeFileWithParent(name, dirFile, -1, true, 0,
						new HFSPlusEntry(volume, rec, null, null));
					indexFolder(rec.getId(), subDir, monitor);
				}
				else if (rec.isDirHardLink()) {
					indexDirHardLink(rec, dirFile, monitor);
				}
				else {
					indexFile(rec, dirFile);
				}
			}
			ancestors.remove(folderId);
		}

		/// Indexes a directory hard link.  The first link to a directory is indexed as a copy
		/// of the directory, later links to the same directory are indexed as symlinks to the
		/// first copy, so that directories that are linked many times (eg. in Time Machine
		/// backups) are only indexed once.
		private void indexDirHardLink(HFSPlusCatalogRecord link, GFile dirFile,
				TaskMonitor monitor) throws IOException, CancelledException {
			HFSPlusCatalogRecord target = dirLinkTargets.get("dir_" + link.getLinkTarget());
			if (target == null || !target.isFolder()) {
				Msg.warn(HFSPlusFileSystem.this, "Missing target of directory hard link %s/%s"
						.formatted(dirFile.getPath(), link.getName()));
				return;
			}
			GFile firstCopy = indexedDirLinkTargets.get(target.getId());
			if (firstCopy != null) {
				String dest = firstCopy.getPath();
				fsIndex.storeSymlinkWithParent(link.getName(), dirFile, -1, dest, dest.length(),
					new HFSPlusEntry(volume, target, link, null));
				return;
			}
			GFile subDir = fsIndex.storeFileWithParent(link.getName(), dirFile, -1, true, 0,
				new HFSPlusEntry(volume, target, link, null));
			indexedDirLinkTargets.put(target.getId(), subDir);
			indexFolder(target.getId(), subDir, monitor);
		}

		private void indexFile(HFSPlusCatalogRecord rec, GFile dirFile) throws IOException {
			String name = rec.getName();
			HFSPlusCatalogRecord target = rec;
			HFSPlusCatalogRecord link = null;
			if (rec.isFileHardLink()) {
				HFSPlusCatalogRecord inode = fileLinkTargets.get("iNode" + rec.getLinkTarget());
				if (inode != null && !inode.isFolder()) {
					target = inode;
					link = rec;
				}
				else {
					Msg.warn(HFSPlusFileSystem.this, "Missing target of hard link %s/%s"
							.formatted(dirFile.getPath(), name));
				}
			}
			if (target.isSymlink()) {
				String dest = readSymlink(target);
				fsIndex.storeSymlinkWithParent(name, dirFile, -1, dest, dest.length(),
					new HFSPlusEntry(volume, target, link, null));
				return;
			}
			Header decmpfsHeader = target.isCompressed() ? getDecmpfsHeader(target) : null;
			long size = decmpfsHeader != null
					? decmpfsHeader.uncompressedSize()
					: target.getDataFork().logicalSize();
			fsIndex.storeFileWithParent(name, dirFile, -1, false, size,
				new HFSPlusEntry(volume, target, link, decmpfsHeader));
		}

		private String readSymlink(HFSPlusCatalogRecord rec) {
			HFSPlusFork fork = rec.getDataFork();
			try (ByteProvider bp = volume.getForkProvider(rec.getId(), HFSPlusVolume.DATA_FORK,
				fork, null)) {
				byte[] bytes = bp.readBytes(0, Math.min(bp.length(), MAX_SYMLINK_LENGTH));
				return new String(bytes, StandardCharsets.UTF_8);
			}
			catch (IOException e) {
				Msg.warn(HFSPlusFileSystem.this,
					"Unable to read symlink target of file " + rec.getId(), e);
				return "";
			}
		}

		private Header getDecmpfsHeader(HFSPlusCatalogRecord rec) {
			try {
				return Decmpfs.parseHeader(volume.getDecmpfsAttribute(rec.getId()));
			}
			catch (IOException e) {
				Msg.warn(HFSPlusFileSystem.this,
					"Unable to read decmpfs header for file " + rec.getId(), e);
				return null;
			}
		}
	}

	@Override
	public ByteProvider getByteProvider(GFile file, TaskMonitor monitor)
			throws IOException, CancelledException {
		GFile resolvedFile = fsIndex.resolveSymlinks(file);
		HFSPlusEntry entry = resolvedFile != null ? fsIndex.getMetadata(resolvedFile) : null;
		if (entry == null) {
			return null;
		}
		if (entry.isVolumeRoot() || entry.record().isFolder()) {
			throw new IOException(file.getName() + " is a directory");
		}
		HFSPlusVolume volume = entry.volume();
		HFSPlusCatalogRecord rec = entry.record();
		if (rec.isSymlink()) {
			throw new IOException("Unable to resolve symlink " + file.getPath());
		}
		if (entry.isCompressed()) {
			Decmpfs decmpfs = new Decmpfs(entry.decmpfsHeader(),
				() -> volume.getForkProvider(rec.getId(), HFSPlusVolume.RESOURCE_FORK,
					rec.getResourceFork(), null),
				resolvedFile.getPath());
			String derivedName =
				"hfsplus_decmpfs_vol%d_file%d".formatted(volumes.indexOf(volume), rec.getId());
			return fsService.getDerivedByteProviderPush(fsFSRL.getContainer(),
				resolvedFile.getFSRL(), derivedName, resolvedFile.getLength(),
				os -> decmpfs.decompress(os, monitor), monitor);
		}
		return volume.getForkProvider(rec.getId(), HFSPlusVolume.DATA_FORK, rec.getDataFork(),
			resolvedFile.getFSRL());
	}

	@Override
	public FileType getFileType(GFile file, TaskMonitor monitor) {
		if (fsIndex.getRootDir().equals(file)) {
			return FileType.DIRECTORY;
		}
		HFSPlusEntry entry = fsIndex.getMetadata(file);
		return entry != null ? getFileType(file, entry) : FileType.UNKNOWN;
	}

	private FileType getFileType(GFile file, HFSPlusEntry entry) {
		if (fsIndex.getSymlinkPath(file) != null) {
			return FileType.SYMBOLIC_LINK;
		}
		HFSPlusCatalogRecord rec = entry.record();
		if (rec == null || rec.isFolder()) {
			return FileType.DIRECTORY;
		}
		if (rec.isSymlink()) {
			return FileType.SYMBOLIC_LINK;
		}
		if (rec.isRegularFile()) {
			return FileType.FILE;
		}
		return FileType.OTHER;
	}

	@Override
	public FileAttributes getFileAttributes(GFile file, TaskMonitor monitor) {
		FileAttributes result = new FileAttributes();
		if (fsIndex.getRootDir().equals(file)) {
			result.add("Volume Count", volumes.size());
			return result;
		}
		HFSPlusEntry entry = fsIndex.getMetadata(file);
		if (entry == null) {
			return result;
		}
		result.add(NAME_ATTR, file.getName());
		result.add(PATH_ATTR, FilenameUtils.getFullPathNoEndSeparator(file.getPath()));
		result.add(FILE_TYPE_ATTR, getFileType(file, entry));

		HFSPlusVolume volume = entry.volume();
		if (entry.isVolumeRoot()) {
			result.add("Volume Name", volume.getName());
			result.add("Format", volume.isHFSX() ? "HFSX" : "HFS+");
			result.add("Version", volume.getVersion());
			result.add("Case Sensitive", volume.isCaseSensitive());
			result.add("Journaled", volume.isJournaled());
			if (volume.isJournalDirty()) {
				result.add("Journal Dirty", true);
			}
			if (volume.getDamagedRecordCount() > 0) {
				result.add("Damaged Records Skipped", volume.getDamagedRecordCount());
			}
			result.add("Block Size", volume.getBlockSize());
			result.add("Total Blocks", volume.getTotalBlocks());
			result.add("Free Blocks", volume.getFreeBlocks());
			result.add("File Count", volume.getFileCount());
			result.add("Folder Count", volume.getFolderCount());
			result.add(CREATE_DATE_ATTR, volume.getCreateDate());
			result.add(MODIFIED_DATE_ATTR, volume.getModifiedDate());
			return result;
		}

		HFSPlusCatalogRecord rec = entry.record();
		if (rec.isFolder()) {
			result.add("Item Count", rec.getValence());
		}
		else {
			result.add(SIZE_ATTR, file.getLength());
			long rsrcSize = rec.getResourceFork().logicalSize();
			if (rsrcSize > 0 && !entry.isCompressed()) {
				result.add("Resource Fork Size", rsrcSize);
			}
			result.add("Type/Creator", rec.getTypeAndCreator());
		}
		if (entry.isCompressed()) {
			result.add("Compression Type", entry.decmpfsHeader().compressionType());
		}
		String symlinkDest = fsIndex.getSymlinkPath(file);
		if (symlinkDest != null) {
			result.add(SYMLINK_DEST_ATTR, symlinkDest);
		}
		if (entry.isHardLink()) {
			result.add("Hard Link Target", entry.linkRecord().getLinkTarget());
		}
		result.add(CREATE_DATE_ATTR, rec.getCreateDate());
		result.add(MODIFIED_DATE_ATTR, rec.getModifiedDate());
		result.add(ACCESSED_DATE_ATTR, rec.getAccessDate());
		if (rec.hasFileMode()) {
			result.add(USER_ID_ATTR, rec.getOwnerId());
			result.add(GROUP_ID_ATTR, rec.getGroupId());
			result.add(UNIX_ACL_ATTR, (long) (rec.getFileMode() & 0xfff));
		}
		result.add("Catalog Node Id", rec.getId());
		return result;
	}

	@Override
	public String getName() {
		return fsFSRL.getContainer().getName();
	}

	@Override
	public boolean isClosed() {
		return volumeProviders == null;
	}

	@Override
	public void close() throws IOException {
		refManager.onClose();
		fsIndex.clear();
		for (HFSPlusVolume volume : volumes) {
			volume.clear();
		}
		volumes.clear();
		if (volumeProviders != null) {
			volumeProviders.forEach(bp -> FSUtilities.uncheckedClose(bp, null));
			volumeProviders = null;
		}
		extraProviders.forEach(bp -> FSUtilities.uncheckedClose(bp, null));
		extraProviders.clear();
	}
}
