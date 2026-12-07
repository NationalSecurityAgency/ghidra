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
import java.util.Arrays;
import java.util.Date;

import ghidra.app.util.bin.BinaryReader;

/// A file or folder record from the catalog file of an HFS+ volume.
/// ```
/// HFSPlusCatalogFolder / HFSPlusCatalogFile {   // big endian
///    0  int16   recordType;                 // 1 folder, 2 file
///    2  uint16  flags;                      // kHFSHasLinkChainMask, ...
///    4  uint32  valence;                    // folders: number of children
///    8  uint32  folderID / fileID;
///   12  uint32  createDate;
///   16  uint32  contentModDate;
///   20  uint32  attributeModDate;
///   24  uint32  accessDate;
///   28  uint32  backupDate;
///   32  HFSPlusBSDInfo {
///         0  uint32  ownerID;
///         4  uint32  groupID;
///         8  uint8   adminFlags;
///         9  uint8   ownerFlags;           // UF_COMPRESSED, ...
///        10  uint16  fileMode;
///        12  uint32  special;              // iNodeNum (hard links), linkCount, rawDevice
///       } permissions;
///   48  FileInfo / FolderInfo {            // Finder info
///         0  uint32  fileType;             // files only
///         4  uint32  fileCreator;          // files only
///            ...
///       } userInfo;
///   64  uint8   finderInfo[16];
///   80  uint32  textEncoding;
///   84  uint32  reserved;
///   88  HFSPlusForkData dataFork;          // files only
///  168  HFSPlusForkData resourceFork;      // files only
/// }
/// ```
/// Dates are seconds since 1904-01-01 GMT.
public class HFSPlusCatalogRecord {
	/// Record type of a folder record.
	public static final int FOLDER_RECORD = 1;
	/// Record type of a file record.
	public static final int FILE_RECORD = 2;
	/// Record type of a folder thread record.
	public static final int FOLDER_THREAD_RECORD = 3;
	/// Record type of a file thread record.
	public static final int FILE_THREAD_RECORD = 4;

	private static final int FOLDER_RECORD_SIZE = 88;
	private static final int FILE_RECORD_SIZE = 248;

	private static final int S_IFMT = 0xf000;
	private static final int S_IFREG = 0x8000;
	private static final int S_IFLNK = 0xa000;
	private static final int UF_COMPRESSED = 0x20;

	private static final byte[] HARD_LINK_FILE_TYPE = { 'h', 'l', 'n', 'k' };
	private static final byte[] HARD_LINK_CREATOR = { 'h', 'f', 's', '+' };
	private static final byte[] DIR_HARD_LINK_FILE_TYPE = { 'f', 'd', 'r', 'p' };
	private static final byte[] DIR_HARD_LINK_CREATOR = { 'M', 'A', 'C', 'S' };
	private static final byte[] NO_FOUR_CC = new byte[4];
	private static final int HAS_LINK_CHAIN_FLAG = 0x20; // kHFSHasLinkChainMask

	/// Seconds between 1904-01-01 (the HFS epoch) and 1970-01-01.
	private static final long HFS_EPOCH_OFFSET = 2082844800L;

	private final int recordType;
	private final int flags;
	private final long parentId;
	private final String name;
	private final long cnid;
	private final long valence;
	private final long createDate;
	private final long contentModDate;
	private final long accessDate;
	private final long ownerId;
	private final long groupId;
	private final int ownerFlags;
	private final int fileMode;
	private final long special;
	private final byte[] fileType;
	private final byte[] fileCreator;
	private final HFSPlusFork dataFork;
	private final HFSPlusFork resourceFork;

	/// Reads a folder or file record.
	///
	/// @param reader big endian [BinaryReader] containing the record
	/// @param offset offset of the record data
	/// @param limit end of the record
	/// @param parentId parent folder id, from the record's key
	/// @param name name of the file or folder, from the record's key
	/// @throws IOException if error or bad data
	public HFSPlusCatalogRecord(BinaryReader reader, long offset, long limit, long parentId,
			String name) throws IOException {
		this.parentId = parentId;
		this.name = name;
		this.recordType = reader.readShort(offset); // recordType
		if (recordType != FOLDER_RECORD && recordType != FILE_RECORD) {
			throw new IOException("Not a file or folder catalog record: " + recordType);
		}
		long size = recordType == FOLDER_RECORD ? FOLDER_RECORD_SIZE : FILE_RECORD_SIZE;
		if (offset + size > limit) {
			throw new IOException("Truncated catalog record for " + name);
		}
		this.flags = reader.readUnsignedShort(offset + 2); // flags
		this.valence = reader.readUnsignedInt(offset + 4); // valence
		this.cnid = reader.readUnsignedInt(offset + 8); // folderID / fileID
		this.createDate = reader.readUnsignedInt(offset + 12); // createDate
		this.contentModDate = reader.readUnsignedInt(offset + 16); // contentModDate
		this.accessDate = reader.readUnsignedInt(offset + 24); // accessDate
		this.ownerId = reader.readUnsignedInt(offset + 32); // permissions.ownerID
		this.groupId = reader.readUnsignedInt(offset + 36); // permissions.groupID
		this.ownerFlags = reader.readUnsignedByte(offset + 41); // permissions.ownerFlags
		this.fileMode = reader.readUnsignedShort(offset + 42); // permissions.fileMode
		this.special = reader.readUnsignedInt(offset + 44); // permissions.special
		if (recordType == FILE_RECORD) {
			this.fileType = reader.readByteArray(offset + 48, 4); // userInfo.fileType
			this.fileCreator = reader.readByteArray(offset + 52, 4); // userInfo.fileCreator
			this.dataFork = HFSPlusFork.read(reader, offset + 88); // dataFork
			this.resourceFork = HFSPlusFork.read(reader, offset + 168); // resourceFork
		}
		else {
			this.fileType = NO_FOUR_CC;
			this.fileCreator = NO_FOUR_CC;
			this.dataFork = HFSPlusFork.EMPTY;
			this.resourceFork = HFSPlusFork.EMPTY;
		}
	}

	/// {@return the catalog node id of the file or folder}
	public long getId() {
		return cnid;
	}

	/// {@return the id of the parent folder}
	public long getParentId() {
		return parentId;
	}

	/// {@return the name of the file or folder}
	public String getName() {
		return name;
	}

	/// {@return true if this is a folder record}
	public boolean isFolder() {
		return recordType == FOLDER_RECORD;
	}

	/// {@return true if this is a file record for a symbolic link}
	public boolean isSymlink() {
		return recordType == FILE_RECORD && (fileMode & S_IFMT) == S_IFLNK;
	}

	/// {@return true if this is a file record for a regular file, or a file record that has
	/// no BSD file type}
	public boolean isRegularFile() {
		int type = fileMode & S_IFMT;
		return recordType == FILE_RECORD && (type == S_IFREG || type == 0);
	}

	/// {@return true if this is a file hard link, which refers to an "iNode<n>" file in the
	/// volume's private metadata folder}
	public boolean isFileHardLink() {
		return recordType == FILE_RECORD && Arrays.equals(fileType, HARD_LINK_FILE_TYPE) &&
			Arrays.equals(fileCreator, HARD_LINK_CREATOR);
	}

	/// {@return true if this is a directory hard link, which refers to a "dir_<n>" folder in
	/// the volume's private directory metadata folder}
	///
	/// Finder folder aliases use the same file type and creator, but aren't part of a link
	/// chain.
	public boolean isDirHardLink() {
		return recordType == FILE_RECORD && Arrays.equals(fileType, DIR_HARD_LINK_FILE_TYPE) &&
			Arrays.equals(fileCreator, DIR_HARD_LINK_CREATOR) &&
			(flags & HAS_LINK_CHAIN_FLAG) != 0;
	}

	/// {@return true if the file's contents are stored using HFS+ transparent compression}
	public boolean isCompressed() {
		return recordType == FILE_RECORD && (ownerFlags & UF_COMPRESSED) != 0;
	}

	/// {@return the inode number of the target of a hard link}
	public long getLinkTarget() {
		return special;
	}

	/// {@return the number of items in a folder}
	public long getValence() {
		return valence;
	}

	/// {@return the BSD file mode (type and permission bits)}
	public int getFileMode() {
		return fileMode;
	}

	/// {@return true if the BSD file mode has a type, i.e. the permissions are valid}
	public boolean hasFileMode() {
		return (fileMode & S_IFMT) != 0;
	}

	/// {@return the owner's user id}
	public long getOwnerId() {
		return ownerId;
	}

	/// {@return the owner's group id}
	public long getGroupId() {
		return groupId;
	}

	/// {@return the BSD owner flags}
	public int getOwnerFlags() {
		return ownerFlags;
	}

	/// {@return the data fork of a file}
	public HFSPlusFork getDataFork() {
		return dataFork;
	}

	/// {@return the resource fork of a file}
	public HFSPlusFork getResourceFork() {
		return resourceFork;
	}

	/// {@return the creation date, or null if not set}
	public Date getCreateDate() {
		return toDate(createDate);
	}

	/// {@return the content modification date, or null if not set}
	public Date getModifiedDate() {
		return toDate(contentModDate);
	}

	/// {@return the last access date, or null if not set}
	public Date getAccessDate() {
		return toDate(accessDate);
	}

	/// {@return the classic Mac OS file type and creator codes (eg. "TEXT/ttxt"), or null if
	/// neither is set}
	public String getTypeAndCreator() {
		if (Arrays.equals(fileType, NO_FOUR_CC) && Arrays.equals(fileCreator, NO_FOUR_CC)) {
			return null;
		}
		return fourCC(fileType) + "/" + fourCC(fileCreator);
	}

	private static String fourCC(byte[] value) {
		StringBuilder sb = new StringBuilder(value.length);
		for (byte b : value) {
			int ch = b & 0xff;
			sb.append(ch >= 0x20 && ch < 0x7f ? (char) ch : '.');
		}
		return sb.toString();
	}

	/// {@return a [Date] for an HFS+ timestamp, or null if the timestamp is 0}
	///
	/// @param hfsTime seconds since 1904-01-01 GMT
	public static Date toDate(long hfsTime) {
		return hfsTime != 0 ? new Date((hfsTime - HFS_EPOCH_OFFSET) * 1000) : null;
	}

	@Override
	public String toString() {
		return "%s[%d, parent: %d, %s]".formatted(isFolder() ? "folder" : "file", cnid,
			parentId, name);
	}
}
