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

import ghidra.app.util.bin.*;
import ghidra.file.formats.apple.xattr.XattrConstants;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/// An APFS volume (apfs_superblock_t) and the file system records needed to list and extract
/// its files.
/// ```
/// apfs_superblock_t {
///     0  obj_phys_t  apfs_o;                // see APFSContainer
///    32  uint32      apfs_magic;            // 'APSB'
///    36  uint32      apfs_fs_index;
///    40  uint64      apfs_features;
///    48  uint64      apfs_readonly_compatible_features;
///    56  uint64      apfs_incompatible_features;   // APFS_INCOMPAT_xxx
///        ...
///    96  wrapped_meta_crypto_state_t apfs_meta_crypto;  // 20 bytes
///   116  uint32      apfs_root_tree_type;
///   120  uint32      apfs_extentref_tree_type;
///   124  uint32      apfs_snap_meta_tree_type;
///   128  oid_t       apfs_omap_oid;         // physical address of the volume object map
///   136  oid_t       apfs_root_tree_oid;    // file system records B-tree
///        ...
///   184  uint64      apfs_num_files;
///   192  uint64      apfs_num_directories;
///   200  uint64      apfs_num_symlinks;
///        ...
///   240  uuid_t      apfs_vol_uuid;         // 16 bytes
///   256  uint64      apfs_last_mod_time;    // nanoseconds since 1970-01-01
///   264  uint64      apfs_fs_flags;         // APFS_FS_xxx
///   272  apfs_modified_by_t apfs_formatted_by;    // 48 bytes, starts with char id[32]
///   320  apfs_modified_by_t apfs_modified_by[8];
///   704  char        apfs_volname[256];
///   960  uint32      apfs_next_doc_id;
///   964  uint16      apfs_role;
///        ...
///  1032  oid_t       apfs_fext_tree_oid;    // file extents B-tree (sealed volumes only)
///  1040  uint32      apfs_fext_tree_type;
///        ...
/// }
/// ```
/// The records in the file system B-tree all start with a common key header, which holds the
/// id of the object the record belongs to and the record type:
/// ```
/// j_key_t {
///    0  uint64  obj_id_and_type;            // low 60 bits: object id, high 4 bits: APFS_TYPE_xxx
/// }
/// ```
/// See the methods that read each type of record for their layout.
public class APFSVolume {
	public static final long ROOT_DIR_INO_NUM = 2;

	public static final String XATTR_SYMLINK = "com.apple.fs.symlink";

	private static final byte[] APFS_MAGIC = { 'A', 'P', 'S', 'B' };
	private static final int APFS_MAGIC_OFFSET = 32;

	private static final long APFS_FS_UNENCRYPTED = 0x1;
	private static final long APFS_INCOMPAT_CASE_INSENSITIVE = 0x1;
	private static final long APFS_INCOMPAT_NORMALIZATION_INSENSITIVE = 0x8;
	private static final long APFS_INCOMPAT_SEALED_VOLUME = 0x20;

	private static final long OBJ_ID_MASK = 0x0fffffffffffffffL;
	private static final int OBJ_TYPE_SHIFT = 60;
	private static final int APFS_TYPE_INODE = 3;
	private static final int APFS_TYPE_XATTR = 4;
	private static final int APFS_TYPE_FILE_EXTENT = 8;
	private static final int APFS_TYPE_DIR_REC = 9;

	private static final long J_FILE_EXTENT_LEN_MASK = 0x00ffffffffffffffL;
	private static final int J_DREC_LEN_MASK = 0x3ff;

	private static final int XATTR_DATA_STREAM = 0x1;
	private static final int XATTR_DATA_EMBEDDED = 0x2;

	private static final Set<String> INTERESTING_XATTRS = Set.of(XATTR_SYMLINK,
		XattrConstants.DECMPFS_XATTR_NAME, XattrConstants.RESOURCE_XATTR_NAME);

	/// A directory entry.
	///
	/// @param name file name
	/// @param fileId inode id of the file
	public record DirRecord(String name, long fileId) {}

	/// A range of a data stream.
	///
	/// @param logicalAddr offset in the data stream
	/// @param length number of bytes
	/// @param physBlock starting physical block, or 0 if sparse
	public record Extent(long logicalAddr, long length, long physBlock) {}

	/// An extended attribute.
	///
	/// @param name name of attribute
	/// @param embeddedData data of the attribute, if stored in the record, otherwise null
	/// @param dstreamId id of the data stream holding the attribute's data, if not embedded
	/// @param dstreamSize size of the data stream
	public record Xattr(String name, byte[] embeddedData, long dstreamId, long dstreamSize) {}

	private final APFSContainer container;
	private final int volumeIndex;
	private String name;
	private String uuid;
	private int role;
	private long fsFlags;
	private long incompatFeatures;
	private long numFiles;
	private long numDirectories;
	private long numSymlinks;
	private long lastModTime;
	private String formattedBy;

	private long omapOid;
	private long rootTreeOid;
	private int rootTreeType;
	private long fextTreeOid;
	private int fextTreeType;

	private Map<Long, APFSInode> inodes = new HashMap<>();
	private Map<Long, List<DirRecord>> dirRecords = new HashMap<>();
	private Map<Long, List<Extent>> extents = new HashMap<>();
	private Map<Long, Map<String, Xattr>> xattrs = new HashMap<>();

	/// Reads the volume superblock.
	///
	/// @param container [APFSContainer]
	/// @param volumeIndex index of the volume in the container
	/// @param volumeOid virtual object id of the volume superblock
	/// @throws IOException if error reading or bad data
	public APFSVolume(APFSContainer container, int volumeIndex, long volumeOid)
			throws IOException {
		this.container = container;
		this.volumeIndex = volumeIndex;

		long addr = container.getObjectMap().lookup(volumeOid);
		if (addr <= 0) {
			throw new IOException("Unable to locate APFS volume 0x%x".formatted(volumeOid));
		}
		BinaryReader sb = container.readBlock(addr);
		if (!Arrays.equals(sb.readByteArray(APFS_MAGIC_OFFSET, APFS_MAGIC.length), APFS_MAGIC)) {
			throw new IOException("Bad APFS volume superblock magic at block " + addr);
		}
		incompatFeatures = sb.readLong(56); // apfs_incompatible_features
		rootTreeType = sb.readInt(116); // apfs_root_tree_type
		omapOid = sb.readLong(128); // apfs_omap_oid
		rootTreeOid = sb.readLong(136); // apfs_root_tree_oid
		numFiles = sb.readLong(184); // apfs_num_files
		numDirectories = sb.readLong(192); // apfs_num_directories
		numSymlinks = sb.readLong(200); // apfs_num_symlinks
		uuid = HexFormat.of().formatHex(sb.readByteArray(240, 16)); // apfs_vol_uuid
		lastModTime = sb.readLong(256); // apfs_last_mod_time
		fsFlags = sb.readLong(264); // apfs_fs_flags
		formattedBy = sb.readUtf8String(272, 32); // apfs_formatted_by.id
		name = sb.readUtf8String(704, 256); // apfs_volname
		role = sb.readUnsignedShort(964); // apfs_role
		fextTreeOid = sb.readLong(1032); // apfs_fext_tree_oid
		fextTreeType = sb.readInt(1040); // apfs_fext_tree_type
	}

	/// Reads all the file system records of the volume.
	///
	/// @param monitor [TaskMonitor]
	/// @throws IOException if error reading or bad data
	/// @throws CancelledException if cancelled
	public void load(TaskMonitor monitor) throws IOException, CancelledException {
		if (isEncrypted()) {
			throw new IOException("APFS volume '%s' is encrypted".formatted(name));
		}
		monitor.setMessage("Reading APFS volume %s object map".formatted(name));
		APFSObjectMap omap =
			new APFSObjectMap(container, omapOid, container.getXid(), monitor);

		monitor.setMessage("Reading APFS volume %s file system records".formatted(name));
		if (!visitTree(rootTreeOid, rootTreeType, omap, this::visitFsRecord, monitor)) {
			throw new IOException("Unable to locate file system tree of volume " + name);
		}

		if ((incompatFeatures & APFS_INCOMPAT_SEALED_VOLUME) != 0 && fextTreeOid != 0) {
			// sealed volumes store file extents in a separate tree
			visitTree(fextTreeOid, fextTreeType, omap, this::visitFextRecord, monitor);
		}
		for (List<Extent> list : extents.values()) {
			list.sort(Comparator.comparingLong(Extent::logicalAddr));
		}
	}

	/// Visits all records of a tree.  If the tree's object type is physical, the tree's root
	/// and child node ids are physical block addresses, otherwise they are virtual object ids
	/// that are resolved using the volume's object map.
	private boolean visitTree(long treeOid, int treeType, APFSObjectMap omap,
			APFSBTree.RecordVisitor visitor, TaskMonitor monitor)
			throws IOException, CancelledException {
		boolean isPhysical = (treeType & APFSContainer.OBJ_PHYSICAL) != 0;
		long rootAddr = isPhysical ? treeOid : omap.lookup(treeOid);
		if (rootAddr <= 0) {
			return false;
		}
		APFSBTree.visitAll(container, rootAddr, treeOid, isPhysical ? null : omap::lookup,
			visitor, monitor);
		return true;
	}

	private void visitFsRecord(BinaryReader key, BinaryReader val) throws IOException {
		long objIdAndType = key.readLong(0); // j_key_t.obj_id_and_type
		long objId = objIdAndType & OBJ_ID_MASK;
		int type = (int) (objIdAndType >>> OBJ_TYPE_SHIFT);
		switch (type) {
			case APFS_TYPE_INODE:
				inodes.put(objId, new APFSInode(objId, val));
				break;
			case APFS_TYPE_DIR_REC:
				DirRecord drec = readDirRecord(key, val);
				dirRecords.computeIfAbsent(objId, k -> new ArrayList<>()).add(drec);
				break;
			case APFS_TYPE_FILE_EXTENT:
				addExtent(objId, key, val);
				break;
			case APFS_TYPE_XATTR:
				readXattr(objId, key, val);
				break;
			default:
				// ignore
		}
	}

	private void visitFextRecord(BinaryReader key, BinaryReader val) throws IOException {
		addExtent(key.readLong(0), key, val); // fext_tree_key_t.private_id
	}

	/// Adds a file extent record (j_file_extent_key_t / j_file_extent_val_t, or the sealed volume
	/// fext_tree_key_t / fext_tree_val_t, which share the same layout for the needed fields).
	/// ```
	/// j_file_extent_key_t {                 // fext_tree_key_t is the same, but with a plain
	///    0  j_key_t hdr;                    // uint64 private_id instead of the j_key_t
	///    8  uint64  logical_addr;           // offset of the extent in the data stream
	/// }
	///
	/// j_file_extent_val_t {                 // fext_tree_val_t has the same first 2 fields
	///    0  uint64  len_and_flags;          // low 56 bits: length in bytes, high 8 bits: flags
	///    8  uint64  phys_block_num;         // 0 if the extent is sparse
	///   16  uint64  crypto_id;
	/// }
	/// ```
	private void addExtent(long dstreamId, BinaryReader key, BinaryReader val)
			throws IOException {
		long logicalAddr = key.readLong(8); // logical_addr
		long len = val.readLong(0) & J_FILE_EXTENT_LEN_MASK; // len_and_flags
		long physBlock = val.readLong(8); // phys_block_num
		extents.computeIfAbsent(dstreamId, k -> new ArrayList<>())
				.add(new Extent(logicalAddr, len, physBlock));
	}

	/// Reads a directory entry record, which uses one of two key layouts.
	/// ```
	/// j_drec_key_t {
	///    0  j_key_t hdr;                    // object id is the id of the parent directory
	///    8  uint16  name_len;               // including the null terminator
	///   10  uint8   name[name_len];         // null terminated UTF-8
	/// }
	///
	/// j_drec_hashed_key_t {                 // used by case or normalization insensitive volumes
	///    0  j_key_t hdr;
	///    8  uint32  name_len_and_hash;      // low 10 bits: name_len, high 22 bits: hash
	///   12  uint8   name[name_len];
	/// }
	///
	/// j_drec_val_t {
	///    0  uint64  file_id;                // inode id of the entry
	///    8  uint64  date_added;
	///   16  uint16  flags;
	///   18  uint8   xfields[];
	/// }
	/// ```
	private DirRecord readDirRecord(BinaryReader key, BinaryReader val) throws IOException {
		int keyLen = (int) key.length();
		String filename;
		// The hashed key (j_drec_hashed_key_t) is used on normalization-insensitive volumes,
		// but double check the length of the key to determine the layout.
		// j_drec_hashed_key_t.name_len_and_hash
		int hashedNameLen = keyLen >= 12 ? key.readInt(8) & J_DREC_LEN_MASK : -1;
		// j_drec_key_t.name_len
		int plainNameLen = keyLen >= 10 ? key.readUnsignedShort(8) : -1;
		boolean hashedFlag = (incompatFeatures &
			(APFS_INCOMPAT_CASE_INSENSITIVE | APFS_INCOMPAT_NORMALIZATION_INSENSITIVE)) != 0;
		boolean hashedFits = hashedNameLen >= 0 && 12 + hashedNameLen == keyLen;
		boolean plainFits = plainNameLen >= 0 && 10 + plainNameLen == keyLen;
		if (hashedFits && (hashedFlag || !plainFits)) {
			filename = key.readUtf8String(12, hashedNameLen); // j_drec_hashed_key_t.name
		}
		else if (plainFits) {
			filename = key.readUtf8String(10, plainNameLen); // j_drec_key_t.name
		}
		else {
			throw new IOException("Bad directory record key");
		}
		return new DirRecord(filename, val.readLong(0)); // file_id
	}

	/// Reads an extended attribute record.  The attribute's data is either embedded in the record,
	/// or stored in a separate data stream.
	/// ```
	/// j_xattr_key_t {
	///    0  j_key_t hdr;
	///    8  uint16  name_len;               // including the null terminator
	///   10  uint8   name[name_len];         // null terminated UTF-8
	/// }
	///
	/// j_xattr_val_t {
	///    0  uint16  flags;                  // XATTR_DATA_xxx
	///    2  uint16  xdata_len;
	///    4  uint8   xdata[xdata_len];       // the data if XATTR_DATA_EMBEDDED,
	/// }                                     // otherwise a j_xattr_dstream_t
	///
	/// j_xattr_dstream_t {
	///    0  uint64      xattr_obj_id;       // id of the data stream
	///    8  j_dstream_t dstream;            // starts with uint64 size
	/// }
	/// ```
	private void readXattr(long objId, BinaryReader key, BinaryReader val) throws IOException {
		int nameLen = key.readUnsignedShort(8); // name_len
		if (10 + nameLen > key.length()) {
			return;
		}
		String xattrName = key.readUtf8String(10, nameLen); // name
		if (!INTERESTING_XATTRS.contains(xattrName)) {
			return;
		}
		int flags = val.readUnsignedShort(0); // flags
		int dataLen = val.readUnsignedShort(2); // xdata_len
		if (4 + dataLen > val.length()) {
			return;
		}
		Xattr xattr = null;
		if ((flags & XATTR_DATA_EMBEDDED) != 0) {
			xattr = new Xattr(xattrName, val.readByteArray(4, dataLen), 0, 0); // xdata
		}
		else if ((flags & XATTR_DATA_STREAM) != 0 && dataLen >= 16) {
			long xattrObjId = val.readLong(4); // xdata.xattr_obj_id
			long size = val.readLong(12); // xdata.dstream.size
			xattr = new Xattr(xattrName, null, xattrObjId, size);
		}
		if (xattr != null) {
			xattrs.computeIfAbsent(objId, k -> new HashMap<>()).put(xattrName, xattr);
		}
	}

	/// {@return a new [ByteProvider] that reads the bytes of the specified data stream}
	///
	/// @param dstreamId id of the data stream
	/// @param size logical size of the data stream
	/// @param fsrl [FSRL] to assign to the new provider
	/// @throws IOException if error
	public ByteProvider getDataStreamProvider(long dstreamId, long size, FSRL fsrl)
			throws IOException {
		RangeMappedByteProvider result =
			new RangeMappedByteProvider(container.getProvider(), fsrl);
		try {
			addDataStreamRanges(result, dstreamId, size);
			return result;
		}
		catch (IOException e) {
			result.close();
			throw e;
		}
	}

	private void addDataStreamRanges(RangeMappedByteProvider result, long dstreamId, long size)
			throws IOException {
		ByteProvider provider = container.getProvider();
		long blockSize = container.getBlockSize();
		for (Extent extent : extents.getOrDefault(dstreamId, List.of())) {
			long current = result.length();
			if (current >= size) {
				break;
			}
			if (extent.logicalAddr() < current) {
				throw new IOException("Overlapping file extents in data stream " + dstreamId);
			}
			if (extent.logicalAddr() > current) {
				result.addSparseRange(Math.min(extent.logicalAddr(), size) - current);
				current = result.length();
				if (current >= size) {
					break;
				}
			}
			long len = Math.min(extent.length(), size - current);
			if (extent.physBlock() == 0) {
				result.addSparseRange(len);
			}
			else {
				long physOfs = extent.physBlock() * blockSize;
				if (physOfs < 0 || physOfs + len > provider.length()) {
					throw new IOException(
						"File extent out of range in data stream " + dstreamId);
				}
				result.addRange(physOfs, len);
			}
		}
		if (result.length() < size) {
			result.addSparseRange(size - result.length());
		}
	}

	/// {@return the bytes of an extended attribute}
	///
	/// @param xattr [Xattr]
	/// @throws IOException if error reading
	public byte[] getXattrBytes(Xattr xattr) throws IOException {
		if (xattr.embeddedData() != null) {
			return xattr.embeddedData();
		}
		if (xattr.dstreamSize() > Integer.MAX_VALUE) {
			throw new IOException("Extended attribute too large: " + xattr.name());
		}
		try (ByteProvider bp = getDataStreamProvider(xattr.dstreamId(), xattr.dstreamSize(),
			null)) {
			return bp.readBytes(0, bp.length());
		}
	}

	/// {@return the target path of a symlink inode, or null if not present}
	///
	/// @param inode [APFSInode]
	/// @throws IOException if error reading
	public String getSymlinkTarget(APFSInode inode) throws IOException {
		Xattr xattr = getXattr(inode.getId(), XATTR_SYMLINK);
		if (xattr == null) {
			return null;
		}
		byte[] bytes = getXattrBytes(xattr);
		return new BinaryReader(new ByteArrayProvider(bytes), true).readUtf8String(0,
			bytes.length);
	}

	/// {@return the specified extended attribute of an object, or null if not present}
	///
	/// @param objId id of inode
	/// @param xattrName name of attribute (only symlink, decmpfs and resource fork attributes
	/// are retained)
	public Xattr getXattr(long objId, String xattrName) {
		Map<String, Xattr> map = xattrs.get(objId);
		return map != null ? map.get(xattrName) : null;
	}

	/// {@return the specified inode, or null if not found}  Only available until
	/// [#clearIndexOnlyRecords()] is called.
	///
	/// @param id inode id
	public APFSInode getInode(long id) {
		return inodes.get(id);
	}

	/// {@return the entries of the specified directory, or an empty list}  Only available until
	/// [#clearIndexOnlyRecords()] is called.
	///
	/// @param parentId inode id of the directory
	public List<DirRecord> getDirRecords(long parentId) {
		return dirRecords.getOrDefault(parentId, List.of());
	}

	/// {@return the index of this volume in its container}
	public int getVolumeIndex() {
		return volumeIndex;
	}

	/// {@return the name of the volume}
	public String getName() {
		return name;
	}

	/// {@return the uuid of the volume, as a hex string}
	public String getUuid() {
		return uuid;
	}

	/// {@return the role of the volume (system, data, preboot, etc), or 0 if none}
	public int getRole() {
		return role;
	}

	/// {@return true if the volume is encrypted}
	public boolean isEncrypted() {
		return (fsFlags & APFS_FS_UNENCRYPTED) == 0;
	}

	/// {@return true if file names in the volume are case insensitive}
	public boolean isCaseInsensitive() {
		return (incompatFeatures & APFS_INCOMPAT_CASE_INSENSITIVE) != 0;
	}

	/// {@return true if the volume is a sealed (signed, read-only) system volume}
	public boolean isSealed() {
		return (incompatFeatures & APFS_INCOMPAT_SEALED_VOLUME) != 0;
	}

	/// {@return the number of regular files in the volume}
	public long getNumFiles() {
		return numFiles;
	}

	/// {@return the number of directories in the volume}
	public long getNumDirectories() {
		return numDirectories;
	}

	/// {@return the number of symbolic links in the volume}
	public long getNumSymlinks() {
		return numSymlinks;
	}

	/// {@return the time the volume was last modified}
	public Date getLastModifiedDate() {
		return APFSInode.toDate(lastModTime);
	}

	/// {@return the name and version of the software that created the volume}
	public String getFormattedBy() {
		return formattedBy;
	}

	/// Releases the records that are only needed while building the file system index
	/// (directory records and the inode lookup table).  Data stream extents and extended
	/// attributes are retained.
	public void clearIndexOnlyRecords() {
		inodes.clear();
		dirRecords.clear();
	}

	/// Releases the records read by [#load(TaskMonitor)].
	public void clear() {
		clearIndexOnlyRecords();
		extents.clear();
		xattrs.clear();
	}
}
