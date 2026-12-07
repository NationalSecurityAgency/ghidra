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

import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.*;

import java.io.IOException;
import java.util.*;

import org.apache.commons.io.FilenameUtils;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.file.formats.apple.apfs.APFSVolume.DirRecord;
import ghidra.file.formats.apple.apfs.APFSVolume.Xattr;
import ghidra.file.formats.apple.decmpfs.Decmpfs;
import ghidra.file.formats.apple.decmpfs.Decmpfs.Header;
import ghidra.file.formats.apple.xattr.XattrConstants;
import ghidra.formats.gfilesystem.*;
import ghidra.formats.gfilesystem.annotations.FileSystemInfo;
import ghidra.formats.gfilesystem.fileinfo.FileAttributes;
import ghidra.formats.gfilesystem.fileinfo.FileType;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/// A read-only file system that lists and extracts the files found in the volumes of an
/// APFS container.
///
/// The container can be a raw APFS container, a disk image with a GPT partition table, or a
/// UDIF (.dmg) disk image (see [APFSFileSystemFactory]).
///
/// Each volume in the container is presented as a top-level directory, named after the volume.
///
/// Encrypted volumes, snapshots and extended attributes are not supported.
//@formatter:off
@FileSystemInfo(
	type = "apfs",
	description = "APFS",
	factory = APFSFileSystemFactory.class,
	priority = FileSystemInfo.PRIORITY_HIGH
)
//@formatter:on
public class APFSFileSystem extends AbstractFileSystem<APFSEntry> {

	private ByteProvider provider;
	private List<ByteProvider> extraProviders;
	private APFSContainer container;
	private List<APFSVolume> volumes = new ArrayList<>();

	/// Creates a new instance.  Call [#mount(TaskMonitor)] before using.
	///
	/// @param fsFSRL [FSRLRoot] of this file system
	/// @param provider [ByteProvider] containing the APFS container, owned by this instance
	/// @param extraProviders other [ByteProvider]s to close when this file system is closed
	/// @param fsService [FileSystemService]
	public APFSFileSystem(FSRLRoot fsFSRL, ByteProvider provider,
			List<ByteProvider> extraProviders, FileSystemService fsService) {
		super(fsFSRL, fsService);
		this.provider = provider;
		this.extraProviders = new ArrayList<>(extraProviders);
	}

	/// Reads the container and its volumes and indexes all files.
	///
	/// @param monitor [TaskMonitor]
	/// @throws IOException if error or bad data
	/// @throws CancelledException if cancelled
	public void mount(TaskMonitor monitor) throws IOException, CancelledException {
		container = new APFSContainer(provider);
		container.mount(monitor);

		List<Long> volumeOids = container.getVolumeOids();
		Set<String> usedNames = new HashSet<>();
		for (int i = 0; i < volumeOids.size(); i++) {
			monitor.checkCancelled();
			APFSVolume volume;
			try {
				volume = new APFSVolume(container, i, volumeOids.get(i));
			}
			catch (IOException e) {
				Msg.warn(this, "Unable to read APFS volume %d in %s: %s".formatted(i,
					fsFSRL.getContainer(), e.getMessage()));
				continue;
			}
			if (volume.isEncrypted()) {
				Msg.warn(this, "Skipping encrypted APFS volume '%s' in %s"
						.formatted(volume.getName(), fsFSRL.getContainer()));
				continue;
			}
			volume.load(monitor);
			volumes.add(volume);

			String volName = uniqueName(volume.getName(), i, usedNames);
			GFile volDir = fsIndex.storeFileWithParent(volName, fsIndex.getRootDir(), -1, true,
				0, new APFSEntry(volume, null, null));
			monitor.setMessage("Indexing APFS volume " + volName);
			indexDirectory(volume, APFSVolume.ROOT_DIR_INO_NUM, volDir, new HashSet<>(),
				monitor);
			volume.clearIndexOnlyRecords();
		}
		if (volumes.isEmpty()) {
			throw new IOException("No readable volumes found in APFS container");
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

	private void indexDirectory(APFSVolume volume, long dirId, GFile dirFile, Set<Long> visited,
			TaskMonitor monitor) throws IOException, CancelledException {
		if (!visited.add(dirId)) {
			return; // shouldn't happen, but avoid loops
		}
		for (DirRecord drec : volume.getDirRecords(dirId)) {
			monitor.checkCancelled();
			String name = drec.name();
			if (name.isEmpty() || ".".equals(name) || "..".equals(name) || name.contains("/")) {
				continue;
			}
			APFSInode inode = volume.getInode(drec.fileId());
			if (inode == null) {
				Msg.warn(this, "Missing inode %d for %s/%s".formatted(drec.fileId(),
					dirFile.getPath(), name));
				continue;
			}
			if (inode.isDir()) {
				GFile subDir = fsIndex.storeFileWithParent(name, dirFile, -1, true, 0,
					new APFSEntry(volume, inode, null));
				indexDirectory(volume, inode.getId(), subDir, visited, monitor);
			}
			else if (inode.isSymLink()) {
				String target = volume.getSymlinkTarget(inode);
				if (target == null) {
					target = "";
				}
				fsIndex.storeSymlinkWithParent(name, dirFile, -1, target, target.length(),
					new APFSEntry(volume, inode, null));
			}
			else {
				Header decmpfsHeader = getDecmpfsHeader(volume, inode);
				long size = decmpfsHeader != null
						? decmpfsHeader.uncompressedSize()
						: inode.getDataStreamSize();
				fsIndex.storeFileWithParent(name, dirFile, -1, false, size,
					new APFSEntry(volume, inode, decmpfsHeader));
			}
			monitor.incrementProgress();
		}
	}

	private Header getDecmpfsHeader(APFSVolume volume, APFSInode inode) {
		if (!inode.isCompressed()) {
			return null;
		}
		try {
			Xattr xattr = volume.getXattr(inode.getId(), XattrConstants.DECMPFS_XATTR_NAME);
			return xattr != null ? Decmpfs.parseHeader(volume.getXattrBytes(xattr)) : null;
		}
		catch (IOException e) {
			Msg.warn(this, "Unable to read decmpfs header for inode " + inode.getId(), e);
			return null;
		}
	}

	@Override
	public ByteProvider getByteProvider(GFile file, TaskMonitor monitor)
			throws IOException, CancelledException {
		GFile resolvedFile = fsIndex.resolveSymlinks(file);
		APFSEntry entry = resolvedFile != null ? fsIndex.getMetadata(resolvedFile) : null;
		if (entry == null) {
			return null;
		}
		if (entry.isVolumeRoot() || entry.inode().isDir()) {
			throw new IOException(file.getName() + " is a directory");
		}
		APFSVolume volume = entry.volume();
		APFSInode inode = entry.inode();
		if (inode.isSymLink()) {
			throw new IOException("Unable to resolve symlink " + file.getPath());
		}
		if (entry.isCompressed()) {
			Decmpfs decmpfs = new Decmpfs(entry.decmpfsHeader(),
				() -> getResourceFork(volume, inode), "inode " + inode.getId());
			String derivedName = "apfs_decmpfs_vol%d_ino%d".formatted(volume.getVolumeIndex(),
				inode.getId());
			return fsService.getDerivedByteProviderPush(fsFSRL.getContainer(),
				resolvedFile.getFSRL(), derivedName, resolvedFile.getLength(),
				os -> decmpfs.decompress(os, monitor), monitor);
		}
		return volume.getDataStreamProvider(inode.getPrivateId(), inode.getDataStreamSize(),
			resolvedFile.getFSRL());
	}

	private static ByteProvider getResourceFork(APFSVolume volume, APFSInode inode)
			throws IOException {
		Xattr xattr = volume.getXattr(inode.getId(), XattrConstants.RESOURCE_XATTR_NAME);
		if (xattr == null) {
			return null;
		}
		if (xattr.embeddedData() != null) {
			return new ByteArrayProvider(xattr.embeddedData());
		}
		return volume.getDataStreamProvider(xattr.dstreamId(), xattr.dstreamSize(), null);
	}

	@Override
	public FileType getFileType(GFile file, TaskMonitor monitor) {
		if (fsIndex.getRootDir().equals(file)) {
			return FileType.DIRECTORY;
		}
		APFSEntry entry = fsIndex.getMetadata(file);
		return entry != null ? getFileType(entry) : FileType.UNKNOWN;
	}

	private static FileType getFileType(APFSEntry entry) {
		APFSInode inode = entry.inode();
		if (inode == null || inode.isDir()) {
			return FileType.DIRECTORY;
		}
		if (inode.isSymLink()) {
			return FileType.SYMBOLIC_LINK;
		}
		if (inode.isFile()) {
			return FileType.FILE;
		}
		return FileType.OTHER;
	}

	@Override
	public FileAttributes getFileAttributes(GFile file, TaskMonitor monitor) {
		FileAttributes result = new FileAttributes();
		if (fsIndex.getRootDir().equals(file)) {
			if (container != null) {
				result.add("Container UUID", container.getUuid());
				result.add("Block Size", container.getBlockSize());
				result.add("Block Count", container.getBlockCount());
				result.add("Transaction Id", container.getXid());
				result.add("Volume Count", volumes.size());
			}
			return result;
		}
		APFSEntry entry = fsIndex.getMetadata(file);
		if (entry == null) {
			return result;
		}
		result.add(NAME_ATTR, file.getName());
		result.add(PATH_ATTR, FilenameUtils.getFullPathNoEndSeparator(file.getPath()));
		result.add(FILE_TYPE_ATTR, getFileType(entry));

		APFSVolume volume = entry.volume();
		if (entry.isVolumeRoot()) {
			result.add("Volume Name", volume.getName());
			result.add("Volume UUID", volume.getUuid());
			result.add("Volume Role", "0x%x".formatted(volume.getRole()));
			result.add("Formatted By", volume.getFormattedBy());
			result.add("Case Insensitive", volume.isCaseInsensitive());
			result.add("Sealed", volume.isSealed());
			result.add("File Count", volume.getNumFiles());
			result.add("Directory Count", volume.getNumDirectories());
			result.add("Symlink Count", volume.getNumSymlinks());
			result.add(MODIFIED_DATE_ATTR, volume.getLastModifiedDate());
			return result;
		}

		APFSInode inode = entry.inode();
		if (!inode.isDir()) {
			result.add(SIZE_ATTR, file.getLength());
			result.add("Link Count", inode.getNChildrenOrNLink());
		}
		if (entry.isCompressed()) {
			result.add("Compression Type", entry.decmpfsHeader().compressionType());
		}
		if (inode.isSymLink()) {
			result.add(SYMLINK_DEST_ATTR, fsIndex.getSymlinkPath(file));
		}
		result.add(CREATE_DATE_ATTR, inode.getCreateDate());
		result.add(MODIFIED_DATE_ATTR, inode.getModifiedDate());
		result.add(ACCESSED_DATE_ATTR, inode.getAccessDate());
		result.add(USER_ID_ATTR, Integer.toUnsignedLong(inode.getOwner()));
		result.add(GROUP_ID_ATTR, Integer.toUnsignedLong(inode.getGroup()));
		result.add(UNIX_ACL_ATTR, (long) (inode.getMode() & 0xfff));
		result.add("Inode", inode.getId());
		return result;
	}

	@Override
	public String getName() {
		return fsFSRL.getContainer().getName();
	}

	@Override
	public boolean isClosed() {
		return provider == null;
	}

	@Override
	public void close() throws IOException {
		refManager.onClose();
		fsIndex.clear();
		for (APFSVolume volume : volumes) {
			volume.clear();
		}
		volumes.clear();
		if (provider != null) {
			FSUtilities.uncheckedClose(provider, null);
			provider = null;
		}
		for (ByteProvider bp : extraProviders) {
			FSUtilities.uncheckedClose(bp, null);
		}
		extraProviders.clear();
	}
}
