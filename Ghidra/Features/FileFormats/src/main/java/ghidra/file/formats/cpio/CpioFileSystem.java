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
package ghidra.file.formats.cpio;

import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.*;

import java.io.EOFException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;

import org.apache.commons.compress.archivers.cpio.CpioArchiveEntry;
import org.apache.commons.compress.archivers.cpio.CpioArchiveInputStream;
import org.apache.commons.compress.archivers.cpio.CpioConstants;

import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.*;
import ghidra.formats.gfilesystem.annotations.FileSystemInfo;
import ghidra.formats.gfilesystem.fileinfo.FileAttributes;
import ghidra.formats.gfilesystem.fileinfo.FileType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

@FileSystemInfo(
	type = "cpio",
	description = "CPIO",
	factory = CpioFileSystemFactory.class,
	extensions = { "cpio" }
)
public class CpioFileSystem extends AbstractFileSystem<CpioArchiveEntry> {
	private static final int MAX_SANE_SYMLINK = 64 * 1024;

	private ByteProvider provider;
	private Map<String, CpioArchiveEntry> hardLinkDataEntries = new HashMap<>();

	public CpioFileSystem(FSRLRoot fsFSRL, ByteProvider provider, FileSystemService fsService,
			TaskMonitor monitor) throws IOException {
		super(fsFSRL, fsService);

		monitor.setMessage("Opening CPIO...");
		this.provider = provider;

		int fileNum = 0;
		List<CpioArchiveEntry> emptyHardLinks = new ArrayList<>();
		try (CpioArchiveInputStream cpioInputStream =
			new CpioArchiveInputStream(provider.getInputStream(0))) {
			CpioArchiveEntry entry;
			while ((entry = cpioInputStream.getNextEntry()) != null) {
				monitor.setMessage(entry.getName());
				if (entry.isSymbolicLink()) {
					String linkDest = entry.getSize() < MAX_SANE_SYMLINK
							? new String(cpioInputStream.readAllBytes(), StandardCharsets.UTF_8)
							: "???badsymlink???";
					fsIndex.storeSymlink(entry.getName(), fileNum++, linkDest, entry.getSize(),
						entry);
				}
				else if (isNewFormatHardLink(entry) && entry.getSize() == 0) {
					// the data is stored with a later entry, add this file when its size is known
					emptyHardLinks.add(entry);
				}
				else {
					if (isNewFormatHardLink(entry)) {
						hardLinkDataEntries.put(getInodeKey(entry), entry);
					}
					fsIndex.storeFile(entry.getName(), fileNum++, entry.isDirectory(),
						entry.getSize(), entry);
				}
			}
		}
		catch (EOFException e) {
			// silently ignore EOFExceptions
		}
		catch (IOException e) {
			throw e;
		}
		catch (Exception e) {
			throw new IOException(e);
		}
		for (CpioArchiveEntry entry : emptyHardLinks) {
			fsIndex.storeFile(entry.getName(), fileNum++, false, getDataEntry(entry).getSize(),
				entry);
		}
	}

	/**
	 * {@return true if the entry is one of several names of the same file, in a format that stores
	 * the file's data with only one of those names}
	 * @param entry cpio entry
	 */
	private static boolean isNewFormatHardLink(CpioArchiveEntry entry) {
		return (entry.getFormat() & CpioConstants.FORMAT_NEW_MASK) != 0 &&
			entry.isRegularFile() && entry.getNumberOfLinks() > 1;
	}

	private static String getInodeKey(CpioArchiveEntry entry) {
		return "%d:%d:%d".formatted(entry.getDeviceMaj(), entry.getDeviceMin(), entry.getInode());
	}

	private CpioArchiveEntry getDataEntry(CpioArchiveEntry entry) {
		return isNewFormatHardLink(entry) && entry.getSize() == 0
				? hardLinkDataEntries.getOrDefault(getInodeKey(entry), entry)
				: entry;
	}

	@Override
	public void close() throws IOException {
		refManager.onClose();
		fsIndex.clear();
		if (provider != null) {
			provider.close();
			provider = null;
		}
	}

	@Override
	public boolean isClosed() {
		return provider == null;
	}

	@Override
	public FileAttributes getFileAttributes(GFile file, TaskMonitor monitor) {
		FileAttributes result = new FileAttributes();
		CpioArchiveEntry entry = fsIndex.getMetadata(file);
		if (entry != null) {
			result.add(NAME_ATTR, entry.getName());
			result.add(SIZE_ATTR, getDataEntry(entry).getSize());
			result.add(MODIFIED_DATE_ATTR, entry.getLastModifiedDate());
			result.add(USER_ID_ATTR, entry.getUID());
			result.add(GROUP_ID_ATTR, entry.getGID());
			result.add(FILE_TYPE_ATTR, getFileType(entry));
			result.add(SYMLINK_DEST_ATTR, fsIndex.getSymlinkPath(file));
			result.add("Mode", Long.toHexString(entry.getMode()));
			result.add("Inode", Long.toHexString(entry.getInode()));
			result.add("Format", Long.toHexString(entry.getFormat()));
			try {
				result.add("Device ID", Long.toHexString(entry.getDevice()));
				result.add("Remote Device", Long.toHexString(entry.getRemoteDevice()));
			}
			catch (Exception e) {
				// ignore old format missing exception
			}
			try {
				result.add("Checksum", Long.toHexString(entry.getChksum()));
			}
			catch (Exception e) {
				// ignore new format missing exception
			}
		}

		return result;
	}

	@Override
	public FileType getFileType(GFile f, TaskMonitor monitor) {
		CpioArchiveEntry entry = fsIndex.getMetadata(f);
		return entry != null ? getFileType(entry) : FileType.UNKNOWN;
	}

	@Override
	public ByteProvider getByteProvider(GFile file, TaskMonitor monitor)
			throws IOException, CancelledException {
		file = fsIndex.resolveSymlinks(file);
		CpioArchiveEntry targetEntry = fsIndex.getMetadata(file);
		if (targetEntry == null) {
			return null;
		}
		if (!targetEntry.isRegularFile()) {
			throw new IOException("CPIO entry " + file.getName() + " is not a regular file.");
		}
		CpioArchiveEntry dataEntry = getDataEntry(targetEntry);
		try (CpioArchiveInputStream cpioInputStream =
			new CpioArchiveInputStream(provider.getInputStream(0))) {

			CpioArchiveEntry currentEntry;
			while ((currentEntry = cpioInputStream.getNextEntry()) != null) {
				if (currentEntry.equals(dataEntry)) {
					ByteProvider bp =
						fsService.getDerivedByteProvider(provider.getFSRL(), file.getFSRL(),
							file.getPath(), currentEntry.getSize(), () -> cpioInputStream, monitor);
					return bp;
				}
			}
		}
		catch (IllegalArgumentException e) {
			throw new IOException(e);
		}
		throw new IOException("Unable to seek to entry: " + file.getName());
	}

	private FileType getFileType(CpioArchiveEntry entry) {
		if (entry.isSymbolicLink()) {
			return FileType.SYMBOLIC_LINK;
		}
		else if (entry.isDirectory()) {
			return FileType.DIRECTORY;
		}
		else if (entry.isRegularFile()) {
			return FileType.FILE;
		}
		else {
			return FileType.OTHER;
		}
	}
}
