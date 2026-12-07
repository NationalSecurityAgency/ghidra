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
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.*;

import ghidra.app.util.bin.*;
import ghidra.file.formats.apple.hfsplus.HFSPlusFork.HFSPlusExtent;
import ghidra.file.formats.apple.xattr.XattrConstants;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/// An HFS+ or HFSX volume.
///
/// Reads the volume header and the extents overflow, catalog and attributes B-tree files.
/// ```
/// HFSPlusVolumeHeader {                     // big endian, at offset 1024 of the volume
///    0  uint16  signature;                  // 'H+' or 'HX'
///    2  uint16  version;                    // 4 (HFS+) or 5 (HFSX)
///    4  uint32  attributes;
///    8  uint32  lastMountedVersion;
///   12  uint32  journalInfoBlock;
///   16  uint32  createDate;                 // local time
///   20  uint32  modifyDate;
///   24  uint32  backupDate;
///   28  uint32  checkedDate;
///   32  uint32  fileCount;
///   36  uint32  folderCount;
///   40  uint32  blockSize;
///   44  uint32  totalBlocks;
///   48  uint32  freeBlocks;
///       ...
///  112  HFSPlusForkData allocationFile;
///  192  HFSPlusForkData extentsFile;
///  272  HFSPlusForkData catalogFile;
///  352  HFSPlusForkData attributesFile;
///  432  HFSPlusForkData startupFile;
/// }
/// ```
/// An HFS+ volume can also be embedded in a classic HFS "wrapper" volume, see
/// [#locate(ByteProvider, long, long)].
public class HFSPlusVolume {
	/// Offset of the volume header from the start of the volume.
	public static final int VOLUME_HEADER_OFFSET = 1024;
	private static final int VOLUME_HEADER_SIZE = 512;

	private static final byte[] SIG_HFS_PLUS = { 'H', '+' };
	private static final byte[] SIG_HFSX = { 'H', 'X' };
	private static final byte[] SIG_HFS = { 'B', 'D' };
	private static final int VERSION_HFS_PLUS = 4;
	private static final int VERSION_HFSX = 5;

	private static final int ATTR_JOURNALED = 1 << 13; // kHFSVolumeJournaledBit

	/// Catalog node id of the root folder.
	public static final long ROOT_FOLDER_ID = 2;
	private static final long EXTENTS_FILE_ID = 3;
	private static final long CATALOG_FILE_ID = 4;
	private static final long ATTRIBUTES_FILE_ID = 8;

	/// Fork type of a data fork.
	public static final int DATA_FORK = 0;
	/// Fork type of a resource fork.
	public static final int RESOURCE_FORK = 0xff;

	private static final int ATTR_INLINE_DATA = 0x10; // kHFSPlusAttrInlineData
	private static final int ATTR_FORK_DATA = 0x20; // kHFSPlusAttrForkData
	private static final int ATTR_EXTENTS = 0x30; // kHFSPlusAttrExtents

	private static final int JOURNAL_IN_FS = 1; // kJIJournalInFSMask
	private static final int JOURNAL_MAGIC = 0x4a4e4c78; // 'JNLx'

	private static final int MAX_NAME_LENGTH = 255;

	/// Location of an HFS+ volume.
	///
	/// @param offset offset of the volume
	/// @param length length of the volume
	public record Location(long offset, long length) {}

	private record AttributeValue(byte[] inlineData, HFSPlusFork fork) {}

	private final ByteProvider provider;

	private byte[] signature;
	private int version;
	private long attributes;
	private long createDate;
	private long modifyDate;
	private long fileCount;
	private long folderCount;
	private long blockSize;
	private long totalBlocks;
	private long freeBlocks;
	private boolean caseSensitive;
	private String name;
	private long journalInfoBlock;
	private boolean journalDirty;
	private int damagedRecordCount;

	// key: fileId << 8 | forkType, value: extent records keyed by their first file block
	private Map<Long, TreeMap<Long, List<HFSPlusExtent>>> overflowExtents = new HashMap<>();
	private Map<Long, List<HFSPlusCatalogRecord>> children = new HashMap<>();
	private Map<Long, AttributeValue> decmpfsAttributes = new HashMap<>();
	// key: fileId, value: extent records of fork-based decmpfs attributes, keyed by their
	// first attribute block
	private Map<Long, TreeMap<Long, List<HFSPlusExtent>>> decmpfsOverflowExtents =
		new HashMap<>();

	/// {@return the [Location] of an HFS+ volume (possibly embedded in an HFS wrapper volume)
	/// that starts at the specified offset, or null if there isn't one}
	///
	/// The classic HFS master directory block of a wrapper volume describes the embedded
	/// volume:
	/// ```
	/// HFSMasterDirectoryBlock {                 // big endian, at offset 1024 of the volume
	///    0  uint16  drSigWord;                  // 'BD'
	///       ...
	///   20  uint32  drAlBlkSiz;                 // allocation block size
	///       ...
	///   28  uint16  drAlBlSt;                   // first allocation block, in 512 byte sectors
	///       ...
	///  124  uint16  drEmbedSigWord;             // 'H+'
	///  126  uint16  drEmbedExtent.startBlock;
	///  128  uint16  drEmbedExtent.blockCount;
	/// }
	/// ```
	///
	/// @param provider [ByteProvider]
	/// @param offset offset of the (possible) volume
	/// @param length length of the (possible) volume
	public static Location locate(ByteProvider provider, long offset, long length) {
		try {
			if (!fitsVolumeHeader(provider, offset, length)) {
				return null;
			}
			BinaryReader br = new BinaryReader(provider, false);
			long hdr = offset + VOLUME_HEADER_OFFSET;
			byte[] sig = br.readByteArray(hdr, 2); // signature
			if (isVolumeSignature(sig, br.readUnsignedShort(hdr + 2))) { // version
				return new Location(offset, length);
			}
			if (!Arrays.equals(sig, SIG_HFS) ||
				!Arrays.equals(br.readByteArray(hdr + 124, 2), SIG_HFS_PLUS)) { // drEmbedSigWord
				return null;
			}
			long allocBlockSize = br.readUnsignedInt(hdr + 20); // drAlBlkSiz
			long firstAllocSector = br.readUnsignedShort(hdr + 28); // drAlBlSt
			long embedStart = br.readUnsignedShort(hdr + 126); // drEmbedExtent.startBlock
			long embedCount = br.readUnsignedShort(hdr + 128); // drEmbedExtent.blockCount
			if (allocBlockSize == 0 || allocBlockSize % 512 != 0) {
				return null;
			}
			long embedOfs = firstAllocSector * 512 + embedStart * allocBlockSize;
			long embedLen = Math.min(embedCount * allocBlockSize, length - embedOfs);
			long embedHdr = offset + embedOfs + VOLUME_HEADER_OFFSET;
			if (embedLen <= 0 || !fitsVolumeHeader(provider, offset + embedOfs, embedLen) ||
				!isVolumeSignature(br.readByteArray(embedHdr, 2),
					br.readUnsignedShort(embedHdr + 2))) {
				return null;
			}
			return new Location(offset + embedOfs, embedLen);
		}
		catch (IOException e) {
			return null;
		}
	}

	private static boolean fitsVolumeHeader(ByteProvider provider, long offset, long length) {
		return offset >= 0 && length >= VOLUME_HEADER_OFFSET + VOLUME_HEADER_SIZE &&
			offset + VOLUME_HEADER_OFFSET + VOLUME_HEADER_SIZE <= provider.length();
	}

	private static boolean isVolumeSignature(byte[] sig, int version) {
		return (Arrays.equals(sig, SIG_HFS_PLUS) || Arrays.equals(sig, SIG_HFSX)) &&
			(version == VERSION_HFS_PLUS || version == VERSION_HFSX);
	}

	/// Creates a new instance.  Call [#mount(TaskMonitor)] before using.
	///
	/// @param provider [ByteProvider] containing the volume (starting at the beginning of the
	/// volume, not the volume header), not owned by this instance
	public HFSPlusVolume(ByteProvider provider) {
		this.provider = provider;
	}

	/// Reads the volume header and the B-tree files.
	///
	/// @param monitor [TaskMonitor]
	/// @throws IOException if error or bad data
	/// @throws CancelledException if cancelled
	public void mount(TaskMonitor monitor) throws IOException, CancelledException {
		BinaryReader br = new BinaryReader(provider, false);
		long hdr = VOLUME_HEADER_OFFSET;
		signature = br.readByteArray(hdr, 2); // signature
		version = br.readUnsignedShort(hdr + 2); // version
		if (!isVolumeSignature(signature, version)) {
			throw new IOException("Not an HFS+ volume");
		}
		attributes = br.readUnsignedInt(hdr + 4); // attributes
		journalInfoBlock = br.readUnsignedInt(hdr + 12); // journalInfoBlock
		createDate = br.readUnsignedInt(hdr + 16); // createDate
		modifyDate = br.readUnsignedInt(hdr + 20); // modifyDate
		fileCount = br.readUnsignedInt(hdr + 32); // fileCount
		folderCount = br.readUnsignedInt(hdr + 36); // folderCount
		blockSize = br.readUnsignedInt(hdr + 40); // blockSize
		totalBlocks = br.readUnsignedInt(hdr + 44); // totalBlocks
		freeBlocks = br.readUnsignedInt(hdr + 48); // freeBlocks
		if (blockSize < 512 || Long.bitCount(blockSize) != 1) {
			throw new IOException("Bad HFS+ block size " + blockSize);
		}
		HFSPlusFork extentsFork = HFSPlusFork.read(br, hdr + 192); // extentsFile
		HFSPlusFork catalogFork = HFSPlusFork.read(br, hdr + 272); // catalogFile
		HFSPlusFork attributesFork = HFSPlusFork.read(br, hdr + 352); // attributesFile
		journalDirty = readJournalDirty();

		monitor.setMessage("Reading HFS+ extents overflow file");
		readExtentsOverflow(extentsFork, monitor);
		monitor.setMessage("Reading HFS+ catalog");
		readCatalog(catalogFork, monitor);
		if (attributesFork.logicalSize() > 0) {
			monitor.setMessage("Reading HFS+ attributes");
			readAttributes(attributesFork, monitor);
		}
	}

	/// Reads the extents overflow file.
	/// ```
	/// HFSPlusExtentKey {
	///    0  uint16  keyLength;
	///    2  uint8   forkType;                   // 0 data, 0xff resource
	///    3  uint8   pad;
	///    4  uint32  fileID;
	///    8  uint32  startBlock;                 // first file block covered by the record
	/// }
	/// data: HFSPlusExtentRecord (8 HFSPlusExtentDescriptors)
	/// ```
	private void readExtentsOverflow(HFSPlusFork extentsFork, TaskMonitor monitor)
			throws IOException, CancelledException {
		if (extentsFork.logicalSize() == 0) {
			return;
		}
		try (ByteProvider bp = getForkProvider(EXTENTS_FILE_ID, DATA_FORK, extentsFork, null)) {
			HFSPlusBTree tree = new HFSPlusBTree(bp, "Extents overflow");
			damagedRecordCount += tree.forEachLeafRecord((node, keyOfs, dataOfs, recEnd) -> {
				if (node.readUnsignedShort(keyOfs) < 10 || dataOfs + 64 > recEnd) {
					throw new IOException("Bad extents overflow record");
				}
				int forkType = node.readUnsignedByte(keyOfs + 2); // forkType
				long fileId = node.readUnsignedInt(keyOfs + 4); // fileID
				long startBlock = node.readUnsignedInt(keyOfs + 8); // startBlock
				List<HFSPlusExtent> extents = HFSPlusFork.readExtents(node, dataOfs);
				if (!extents.isEmpty()) {
					overflowExtents.computeIfAbsent(overflowKey(fileId, forkType),
						k -> new TreeMap<>()).put(startBlock, extents);
				}
			}, monitor);
		}
	}

	/// Reads the catalog file, remembering the file and folder records and the volume name.
	/// ```
	/// HFSPlusCatalogKey {
	///    0  uint16  keyLength;
	///    2  uint32  parentID;
	///    6  HFSUniStr255 nodeName;              // uint16 length, followed by UTF-16BE chars
	/// }
	///
	/// HFSPlusCatalogThread {                    // record data of a thread record
	///    0  int16   recordType;                 // 3 folder thread, 4 file thread
	///    2  int16   reserved;
	///    4  uint32  parentID;
	///    8  HFSUniStr255 nodeName;
	/// }
	/// ```
	/// The key of the root folder's thread record has the root folder's id as its parent id,
	/// and the record's name is the volume name.
	private void readCatalog(HFSPlusFork catalogFork, TaskMonitor monitor)
			throws IOException, CancelledException {
		try (ByteProvider bp = getForkProvider(CATALOG_FILE_ID, DATA_FORK, catalogFork, null)) {
			HFSPlusBTree tree = new HFSPlusBTree(bp, "Catalog");
			caseSensitive = isHFSX() &&
				tree.getKeyCompareType() == HFSPlusBTree.KEY_COMPARE_BINARY;
			monitor.initialize(tree.getLeafRecordCount(), "Reading HFS+ catalog");
			damagedRecordCount += tree.forEachLeafRecord((node, keyOfs, dataOfs, recEnd) -> {
				monitor.incrementProgress();
				if (node.readUnsignedShort(keyOfs) < 6) { // keyLength
					throw new IOException("Bad catalog key");
				}
				long parentId = node.readUnsignedInt(keyOfs + 2); // parentID
				int recordType = node.readShort(dataOfs); // recordType
				switch (recordType) {
					case HFSPlusCatalogRecord.FOLDER_RECORD:
					case HFSPlusCatalogRecord.FILE_RECORD:
						String recName = readName(node, keyOfs + 6, dataOfs); // nodeName
						HFSPlusCatalogRecord rec =
							new HFSPlusCatalogRecord(node, dataOfs, recEnd, parentId, recName);
						children.computeIfAbsent(parentId, k -> new ArrayList<>()).add(rec);
						break;
					case HFSPlusCatalogRecord.FOLDER_THREAD_RECORD:
						if (parentId == ROOT_FOLDER_ID) {
							name = readName(node, dataOfs + 8, recEnd); // nodeName
						}
						break;
					default:
						break;
				}
			}, monitor);
		}
	}

	/// Reads the "com.apple.decmpfs" extended attributes from the attributes file.  Other
	/// attributes are ignored.
	/// ```
	/// HFSPlusAttrKey {
	///    0  uint16  keyLength;
	///    2  uint16  pad;
	///    4  uint32  fileID;
	///    8  uint32  startBlock;
	///   12  uint16  attrNameLen;
	///   14  uint16  attrName[attrNameLen];      // UTF-16BE
	/// }
	///
	/// HFSPlusAttrData {                         // record data, recordType 0x10
	///    0  uint32  recordType;
	///    4  uint32  reserved[2];
	///   12  uint32  attrSize;
	///   16  uint8   attrData[attrSize];
	/// }
	///
	/// HFSPlusAttrForkData {                     // record data, recordType 0x20
	///    0  uint32  recordType;
	///    4  uint32  reserved;
	///    8  HFSPlusForkData theFork;
	/// }
	///
	/// HFSPlusAttrExtents {                      // record data, recordType 0x30, holds the
	///    0  uint32  recordType;                 // extents of a fork data attribute past the
	///    4  uint32  reserved;                   // first 8, starting at the key's startBlock
	///    8  HFSPlusExtentRecord extents;
	/// }
	/// ```
	private void readAttributes(HFSPlusFork attributesFork, TaskMonitor monitor)
			throws IOException, CancelledException {
		try (ByteProvider bp =
			getForkProvider(ATTRIBUTES_FILE_ID, DATA_FORK, attributesFork, null)) {
			HFSPlusBTree tree = new HFSPlusBTree(bp, "Attributes");
			damagedRecordCount += tree.forEachLeafRecord((node, keyOfs, dataOfs, recEnd) -> {
				if (node.readUnsignedShort(keyOfs) < 12) { // keyLength
					throw new IOException("Bad attributes key");
				}
				long fileId = node.readUnsignedInt(keyOfs + 4); // fileID
				String attrName = readName(node, keyOfs + 12, dataOfs); // attrNameLen, attrName
				if (!XattrConstants.DECMPFS_XATTR_NAME.equals(attrName)) {
					return;
				}
				int recordType = node.readInt(dataOfs); // recordType
				if (recordType == ATTR_INLINE_DATA) {
					long size = node.readUnsignedInt(dataOfs + 12); // attrSize
					if (dataOfs + 16 + size > recEnd) {
						throw new IOException("Bad inline attribute size");
					}
					byte[] data = node.readByteArray(dataOfs + 16, (int) size); // attrData
					decmpfsAttributes.put(fileId, new AttributeValue(data, null));
				}
				else if (recordType == ATTR_FORK_DATA) {
					HFSPlusFork fork = HFSPlusFork.read(node, dataOfs + 8); // theFork
					decmpfsAttributes.put(fileId, new AttributeValue(null, fork));
				}
				else if (recordType == ATTR_EXTENTS) {
					long startBlock = node.readUnsignedInt(keyOfs + 8); // startBlock
					List<HFSPlusExtent> extents = HFSPlusFork.readExtents(node, dataOfs + 8);
					if (!extents.isEmpty()) {
						decmpfsOverflowExtents.computeIfAbsent(fileId, k -> new TreeMap<>())
								.put(startBlock, extents);
					}
				}
			}, monitor);
		}
	}

	/// {@return the HFSUniStr255 read from a B-tree record, converted to a file name}
	///
	/// The name is converted to NFC (HFS+ stores names decomposed), and '/' characters are
	/// converted to ':', which is how they are presented to POSIX apps.
	///
	/// @param node [BinaryReader] containing the node
	/// @param offset offset of the HFSUniStr255
	/// @param limit end of the area that may contain the string
	/// @throws IOException if error or bad data
	private static String readName(BinaryReader node, long offset, long limit)
			throws IOException {
		int length = node.readUnsignedShort(offset);
		if (length > MAX_NAME_LENGTH || offset + 2 + length * 2L > limit) {
			throw new IOException("Bad HFS+ name length " + length);
		}
		String s = new String(node.readByteArray(offset + 2, length * 2),
			StandardCharsets.UTF_16BE);
		return Normalizer.normalize(s, Normalizer.Form.NFC).replace('/', ':');
	}

	private static long overflowKey(long fileId, int forkType) {
		return (fileId << 8) | forkType;
	}

	/// {@return the file and folder records whose parent is the specified folder}
	///
	/// Only valid until [#clearIndexOnlyRecords()] is called.
	///
	/// @param folderId id of the parent folder
	public List<HFSPlusCatalogRecord> getChildren(long folderId) {
		return children.getOrDefault(folderId, List.of());
	}

	/// {@return the child of a folder with the specified name, or null if not found}
	///
	/// Only valid until [#clearIndexOnlyRecords()] is called.
	///
	/// @param folderId id of the parent folder
	/// @param childName name of the child
	public HFSPlusCatalogRecord getChild(long folderId, String childName) {
		for (HFSPlusCatalogRecord rec : getChildren(folderId)) {
			if (rec.getName().equals(childName)) {
				return rec;
			}
		}
		return null;
	}

	/// Frees the catalog records that are only needed while the volume's files are indexed.
	public void clearIndexOnlyRecords() {
		children = new HashMap<>();
	}

	/// Frees all memory used by this volume.
	public void clear() {
		children = new HashMap<>();
		overflowExtents = new HashMap<>();
		decmpfsAttributes = new HashMap<>();
		decmpfsOverflowExtents = new HashMap<>();
	}

	/// {@return the bytes of a file's "com.apple.decmpfs" extended attribute, or null if the
	/// file doesn't have one}
	///
	/// @param fileId id of the file
	/// @throws IOException if error reading
	public byte[] getDecmpfsAttribute(long fileId) throws IOException {
		AttributeValue value = decmpfsAttributes.get(fileId);
		if (value == null) {
			return null;
		}
		if (value.inlineData() != null) {
			return value.inlineData();
		}
		HFSPlusFork fork = value.fork();
		if (fork.logicalSize() > Integer.MAX_VALUE) {
			throw new IOException("Extended attribute too large for file " + fileId);
		}
		List<HFSPlusExtent> extents =
			appendOverflowExtents(fork, decmpfsOverflowExtents.get(fileId));
		try (ByteProvider bp = createProvider(extents, fork.logicalSize(), null,
			"attribute of file " + fileId)) {
			return bp.readBytes(0, bp.length());
		}
	}

	/// {@return a [ByteProvider] containing the contents of a fork of a file, not owned by
	/// this volume}
	///
	/// @param fileId id of the file
	/// @param forkType [#DATA_FORK] or [#RESOURCE_FORK]
	/// @param fork [HFSPlusFork] of the file
	/// @param fsrl [FSRL] to assign to the provider, or null
	/// @throws IOException if error or bad data
	public ByteProvider getForkProvider(long fileId, int forkType, HFSPlusFork fork, FSRL fsrl)
			throws IOException {
		List<HFSPlusExtent> extents =
			appendOverflowExtents(fork, overflowExtents.get(overflowKey(fileId, forkType)));
		return createProvider(extents, fork.logicalSize(), fsrl, "file " + fileId);
	}

	/// {@return the extents of a fork: its first extents, followed by the extent records that
	/// continue them}
	///
	/// @param fork [HFSPlusFork]
	/// @param overflow extent records that continue the fork's extents, keyed by the first
	/// block of the fork they cover, or null if none
	private static List<HFSPlusExtent> appendOverflowExtents(HFSPlusFork fork,
			TreeMap<Long, List<HFSPlusExtent>> overflow) {
		List<HFSPlusExtent> result = new ArrayList<>(fork.extents());
		long blocks = countBlocks(result);
		while (overflow != null && blocks < fork.totalBlocks()) {
			List<HFSPlusExtent> next = overflow.get(blocks);
			if (next == null) {
				break;
			}
			result.addAll(next);
			blocks += countBlocks(next);
		}
		return result;
	}

	private static long countBlocks(List<HFSPlusExtent> extents) {
		return extents.stream().mapToLong(HFSPlusExtent::blockCount).sum();
	}

	private ByteProvider createProvider(List<HFSPlusExtent> extents, long size, FSRL fsrl,
			String description) throws IOException {
		RangeMappedByteProvider result = new RangeMappedByteProvider(provider, fsrl);
		long remaining = size;
		for (HFSPlusExtent extent : extents) {
			if (remaining <= 0) {
				break;
			}
			long offset = extent.startBlock() * blockSize;
			long length = Math.min(extent.blockCount() * blockSize, remaining);
			if (offset + length > provider.length()) {
				result.close();
				throw new IOException("Extent of %s is past the end of the volume"
						.formatted(description));
			}
			result.addRange(offset, length);
			remaining -= length;
		}
		if (remaining > 0) {
			result.close();
			throw new IOException("Missing extents for " + description);
		}
		return result;
	}

	/// {@return the volume name, or null if not found}
	public String getName() {
		return name;
	}

	/// {@return true if the volume is HFSX (signature 'HX')}
	public boolean isHFSX() {
		return Arrays.equals(signature, SIG_HFSX);
	}

	/// {@return true if file names are case sensitive (HFSX with binary name comparison)}
	public boolean isCaseSensitive() {
		return caseSensitive;
	}

	/// {@return true if the volume is journaled}
	public boolean isJournaled() {
		return (attributes & ATTR_JOURNALED) != 0;
	}

	/// {@return true if the volume's journal has transactions that haven't been written to the
	/// volume, which means that recently changed files may be missing or out of date}
	///
	/// The journal is not replayed.
	public boolean isJournalDirty() {
		return journalDirty;
	}

	/// {@return the number of damaged B-tree records and nodes that were skipped while reading
	/// the volume}
	public int getDamagedRecordCount() {
		return damagedRecordCount;
	}

	/// {@return true if the journal is in this volume and its header says it has transactions
	/// that haven't been written to the volume}
	/// ```
	/// JournalInfoBlock {                        // big endian, at block journalInfoBlock
	///    0  uint32  flags;                      // kJIJournalInFSMask, ...
	///    4  uint32  device_signature[8];
	///   36  uint64  offset;                     // offset of the journal header in the volume
	///   44  uint64  size;
	/// }
	///
	/// journal_header {                          // endianness of the machine that wrote it
	///    0  uint32  magic;                      // 'JNLx'
	///    4  uint32  endian;
	///    8  uint64  start;                      // offset of the first transaction
	///   16  uint64  end;                        // offset past the last transaction
	///       ...
	/// }
	/// ```
	private boolean readJournalDirty() {
		if (!isJournaled() || journalInfoBlock == 0) {
			return false;
		}
		try {
			BinaryReader jib = new BinaryReader(provider, false);
			long jibOfs = journalInfoBlock * blockSize;
			if ((jib.readUnsignedInt(jibOfs) & JOURNAL_IN_FS) == 0) { // flags
				return false; // journal is on another device, can't check it
			}
			long jhdrOfs = jib.readLong(jibOfs + 36); // offset
			int magic = jib.readInt(jhdrOfs); // magic
			boolean littleEndian;
			if (magic == JOURNAL_MAGIC) {
				littleEndian = false;
			}
			else if (Integer.reverseBytes(magic) == JOURNAL_MAGIC) {
				littleEndian = true;
			}
			else {
				return false;
			}
			BinaryReader jhdr = new BinaryReader(provider, littleEndian);
			return jhdr.readLong(jhdrOfs + 8) != jhdr.readLong(jhdrOfs + 16); // start, end
		}
		catch (IOException e) {
			return false;
		}
	}

	/// {@return the volume format version}
	public int getVersion() {
		return version;
	}

	/// {@return the allocation block size}
	public long getBlockSize() {
		return blockSize;
	}

	/// {@return the number of allocation blocks in the volume}
	public long getTotalBlocks() {
		return totalBlocks;
	}

	/// {@return the number of free allocation blocks}
	public long getFreeBlocks() {
		return freeBlocks;
	}

	/// {@return the number of files in the volume, according to the volume header}
	public long getFileCount() {
		return fileCount;
	}

	/// {@return the number of folders in the volume (not counting the root folder), according
	/// to the volume header}
	public long getFolderCount() {
		return folderCount;
	}

	/// {@return the creation date of the volume, or null if not set}
	///
	/// Unlike other HFS+ dates, this date is stored in local time.
	public Date getCreateDate() {
		return HFSPlusCatalogRecord.toDate(createDate);
	}

	/// {@return the last modification date of the volume, or null if not set}
	public Date getModifiedDate() {
		return HFSPlusCatalogRecord.toDate(modifyDate);
	}
}
