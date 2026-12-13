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
import java.util.Date;

import ghidra.app.util.bin.BinaryReader;

/// An APFS inode record (j_inode_val_t).
/// ```
/// j_inode_val_t {
///    0  uint64    parent_id;
///    8  uint64    private_id;               // id of the inode's data stream
///   16  uint64    create_time;              // nanoseconds since 1970-01-01
///   24  uint64    mod_time;
///   32  uint64    change_time;
///   40  uint64    access_time;
///   48  uint64    internal_flags;
///   56  int32     nchildren / nlink;        // directories: nchildren, files: nlink
///   60  uint32    default_protection_class;
///   64  uint32    write_generation_counter;
///   68  uint32    bsd_flags;                // UF_xxx
///   72  uint32    owner;
///   76  uint32    group;
///   80  uint16    mode;                     // S_IFxxx and permission bits
///   82  uint16    pad1;
///   84  uint64    uncompressed_size;
///   92  xf_blob_t xfields;                  // optional extended fields
/// }
///
/// xf_blob_t {
///    0  uint16    xf_num_exts;
///    2  uint16    xf_used_data;
///    4  x_field_t xf_fields[xf_num_exts];
///       uint8     xf_data[];                // each field's data, padded to 8 bytes
/// }
///
/// x_field_t {
///    0  uint8     x_type;                   // INO_EXT_TYPE_xxx
///    1  uint8     x_flags;
///    2  uint16    x_size;                   // size of the field's data
/// }
///
/// j_dstream_t {                             // data of the INO_EXT_TYPE_DSTREAM field
///    0  uint64    size;
///    8  uint64    alloced_size;
///       ...
/// }
/// ```
public class APFSInode {
	private static final int S_IFMT = 0170000;
	private static final int S_IFDIR = 0040000;
	private static final int S_IFREG = 0100000;
	private static final int S_IFLNK = 0120000;

	private static final int UF_COMPRESSED = 0x20;

	private static final int INODE_VAL_FIXED_SIZE = 92;
	private static final int INO_EXT_TYPE_DSTREAM = 8;

	private final long id;
	private final long parentId;
	private final long privateId;
	private final long createTime;
	private final long modTime;
	private final long changeTime;
	private final long accessTime;
	private final int nchildrenOrNlink;
	private final int bsdFlags;
	private final int owner;
	private final int group;
	private final int mode;
	private final long uncompressedSize;
	private long dstreamSize = -1;
	private long dstreamAllocedSize = -1;

	/// Parses an inode record.
	///
	/// @param id object id of the inode (from the record's key)
	/// @param val little endian [BinaryReader] containing the j_inode_val_t
	/// @throws IOException if error reading
	public APFSInode(long id, BinaryReader val) throws IOException {
		this.id = id;
		this.parentId = val.readLong(0); // parent_id
		this.privateId = val.readLong(8); // private_id
		this.createTime = val.readLong(16); // create_time
		this.modTime = val.readLong(24); // mod_time
		this.changeTime = val.readLong(32); // change_time
		this.accessTime = val.readLong(40); // access_time
		this.nchildrenOrNlink = val.readInt(56); // nchildren / nlink
		this.bsdFlags = val.readInt(68); // bsd_flags
		this.owner = val.readInt(72); // owner
		this.group = val.readInt(76); // group
		this.mode = val.readUnsignedShort(80); // mode
		this.uncompressedSize = val.readLong(84); // uncompressed_size
		if (val.length() > INODE_VAL_FIXED_SIZE + 4) {
			readXFields(val, INODE_VAL_FIXED_SIZE);
		}
	}

	private void readXFields(BinaryReader val, int blobOfs) throws IOException {
		long valLen = val.length();
		int numExts = val.readUnsignedShort(blobOfs); // xf_num_exts
		long dataOfs = blobOfs + 4 + numExts * 4; // xf_data
		for (int i = 0; i < numExts; i++) {
			long fieldOfs = blobOfs + 4 + i * 4; // xf_fields[i]
			if (fieldOfs + 4 > valLen) {
				return;
			}
			int xType = val.readUnsignedByte(fieldOfs); // x_type
			int xSize = val.readUnsignedShort(fieldOfs + 2); // x_size
			if (dataOfs + xSize > valLen) {
				return;
			}
			if (xType == INO_EXT_TYPE_DSTREAM && xSize >= 16) {
				dstreamSize = val.readLong(dataOfs); // j_dstream_t.size
				dstreamAllocedSize = val.readLong(dataOfs + 8); // j_dstream_t.alloced_size
			}
			dataOfs += (xSize + 7) & ~7;
		}
	}

	/// {@return the object id (inode number) of the inode}
	public long getId() {
		return id;
	}

	/// {@return the inode id of the parent directory}
	public long getParentId() {
		return parentId;
	}

	/// {@return the id of the data stream that holds the file's contents}
	public long getPrivateId() {
		return privateId;
	}

	/// {@return the creation time of the inode}
	public Date getCreateDate() {
		return toDate(createTime);
	}

	/// {@return the time the inode's contents were last modified}
	public Date getModifiedDate() {
		return toDate(modTime);
	}

	/// {@return the time the inode's attributes were last changed}
	public Date getChangeDate() {
		return toDate(changeTime);
	}

	/// {@return the time the inode was last accessed}
	public Date getAccessDate() {
		return toDate(accessTime);
	}

	/// {@return number of children (for directories) or number of hard links (for files)}
	public int getNChildrenOrNLink() {
		return nchildrenOrNlink;
	}

	/// {@return the BSD flags of the inode (see UF_xxx constants)}
	public int getBsdFlags() {
		return bsdFlags;
	}

	/// {@return the user id of the inode's owner}
	public int getOwner() {
		return owner;
	}

	/// {@return the group id of the inode}
	public int getGroup() {
		return group;
	}

	/// {@return the file type and permission bits of the inode (see S_IFxxx constants)}
	public int getMode() {
		return mode;
	}

	/// {@return the uncompressed size of the file, as recorded in the inode (not always set)}
	public long getUncompressedSize() {
		return uncompressedSize;
	}

	/// {@return true if the inode has a data stream}
	public boolean hasDataStream() {
		return dstreamSize >= 0;
	}

	/// {@return the logical size of the inode's data stream, or 0 if no data stream}
	public long getDataStreamSize() {
		return Math.max(dstreamSize, 0);
	}

	/// {@return the number of bytes allocated to the inode's data stream}
	public long getDataStreamAllocedSize() {
		return Math.max(dstreamAllocedSize, 0);
	}

	/// {@return true if the inode is a directory}
	public boolean isDir() {
		return (mode & S_IFMT) == S_IFDIR;
	}

	/// {@return true if the inode is a regular file}
	public boolean isFile() {
		return (mode & S_IFMT) == S_IFREG;
	}

	/// {@return true if the inode is a symbolic link}
	public boolean isSymLink() {
		return (mode & S_IFMT) == S_IFLNK;
	}

	/// {@return true if the inode's contents are stored compressed (decmpfs)}
	public boolean isCompressed() {
		return (bsdFlags & UF_COMPRESSED) != 0;
	}

	static Date toDate(long nanos) {
		return new Date(nanos / 1_000_000);
	}
}
