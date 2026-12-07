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
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/// An APFS container (nx_superblock_t), which holds one or more [volumes][APFSVolume].
///
/// All APFS structures are little endian.  Offsets below are decimal byte offsets.  Structure and
/// field names are from the
/// [Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf).
///
/// Every APFS object (superblocks, B-tree nodes, object maps, etc) starts with a common header:
/// ```
/// obj_phys_t {                 // 32 bytes
///    0  uint64  o_cksum;       // fletcher-64 checksum of bytes 8..end of the block
///    8  uint64  o_oid;         // object id
///   16  uint64  o_xid;         // transaction id of the most recent modification
///   24  uint32  o_type;        // low 16 bits: object type (OBJECT_TYPE_xxx), high bits: flags
///   28  uint32  o_subtype;
/// }
/// ```
/// The container superblock is stored in block 0.  Newer copies of it are stored in the
/// checkpoint descriptor area, and the copy with the highest transaction id is used:
/// ```
/// nx_superblock_t {
///    0  obj_phys_t  nx_o;
///   32  uint32      nx_magic;               // 'NXSB'
///   36  uint32      nx_block_size;
///   40  uint64      nx_block_count;
///   48  uint64      nx_features;
///   56  uint64      nx_readonly_compatible_features;
///   64  uint64      nx_incompatible_features;
///   72  uuid_t      nx_uuid;                // 16 bytes
///   88  oid_t       nx_next_oid;
///   96  xid_t       nx_next_xid;
///  104  uint32      nx_xp_desc_blocks;      // high bit set if the area is not contiguous
///  108  uint32      nx_xp_data_blocks;
///  112  paddr_t     nx_xp_desc_base;        // first block of the checkpoint descriptor area
///       ...
///  160  oid_t       nx_omap_oid;            // physical address of the container object map
///  168  oid_t       nx_reaper_oid;
///  176  uint32      nx_test_type;
///  180  uint32      nx_max_file_systems;
///  184  oid_t       nx_fs_oid[100];         // virtual oids of the volume superblocks
///       ...
/// }
/// ```
public class APFSContainer {
	public static final byte[] NX_MAGIC = { 'N', 'X', 'S', 'B' };
	public static final int NX_MAGIC_OFFSET = 32;
	private static final int NX_BLOCK_SIZE_OFFSET = 36;

	public static final int OBJECT_TYPE_MASK = 0x0000ffff;
	public static final int OBJECT_TYPE_NX_SUPERBLOCK = 0x1;
	public static final int OBJECT_TYPE_OMAP = 0xb;
	public static final int OBJ_PHYSICAL = 0x40000000;

	private static final int MIN_BLOCK_SIZE = 4096;
	private static final int MAX_BLOCK_SIZE = 65536;
	private static final int NX_MAX_FILE_SYSTEMS = 100;
	private static final int NX_FS_OID_OFFSET = 184;

	/// {@return true if the specified provider starts with an APFS container superblock}
	///
	/// @param provider [ByteProvider]
	public static boolean isContainer(ByteProvider provider) {
		return isContainer(provider, 0);
	}

	/// {@return true if the specified provider has an APFS container superblock at the specified
	/// offset}
	///
	/// @param provider [ByteProvider]
	/// @param offset offset of the container
	public static boolean isContainer(ByteProvider provider, long offset) {
		try {
			if (provider.length() < offset + MIN_BLOCK_SIZE) {
				return false;
			}
			BinaryReader reader = new BinaryReader(provider, true);
			return hasMagic(reader, offset) &&
				isValidBlockSize(reader.readInt(offset + NX_BLOCK_SIZE_OFFSET));
		}
		catch (IOException e) {
			return false;
		}
	}

	private static boolean hasMagic(BinaryReader reader, long offset) throws IOException {
		return Arrays.equals(reader.readByteArray(offset + NX_MAGIC_OFFSET, NX_MAGIC.length),
			NX_MAGIC);
	}

	private static boolean isValidBlockSize(int blockSize) {
		return blockSize >= MIN_BLOCK_SIZE && blockSize <= MAX_BLOCK_SIZE &&
			Integer.bitCount(blockSize) == 1;
	}

	private final ByteProvider provider;
	private int blockSize;
	private long blockCount;
	private long xid;
	private String uuid;
	private APFSObjectMap omap;
	private List<Long> volumeOids = new ArrayList<>();

	/// Creates a container instance for the specified provider.  Call [#mount(TaskMonitor)]
	/// before using.
	///
	/// @param provider [ByteProvider] containing the bytes of the container, not owned
	/// by this instance
	public APFSContainer(ByteProvider provider) {
		this.provider = provider;
	}

	/// Reads the newest valid container superblock and the container's object map.
	///
	/// @param monitor [TaskMonitor]
	/// @throws IOException if error or bad data
	/// @throws CancelledException if cancelled
	public void mount(TaskMonitor monitor) throws IOException, CancelledException {
		if (!isContainer(provider)) {
			throw new IOException("Not an APFS container");
		}
		blockSize = new BinaryReader(provider, true).readInt(NX_BLOCK_SIZE_OFFSET);

		BinaryReader sb = findNewestSuperblock(readBlock(0));

		blockCount = sb.readLong(40); // nx_block_count
		uuid = HexFormat.of().formatHex(sb.readByteArray(72, 16)); // nx_uuid
		xid = sb.readLong(16); // nx_o.o_xid
		long omapOid = sb.readLong(160); // nx_omap_oid
		int maxFileSystems = Math.min(sb.readInt(180), NX_MAX_FILE_SYSTEMS); // nx_max_file_systems

		monitor.setMessage("Reading APFS container object map");
		omap = new APFSObjectMap(this, omapOid, xid, monitor);

		for (int i = 0; i < maxFileSystems; i++) {
			long fsOid = sb.readLong(NX_FS_OID_OFFSET + i * 8); // nx_fs_oid[i]
			if (fsOid != 0) {
				volumeOids.add(fsOid);
			}
		}
	}

	/// {@return the superblock in the checkpoint descriptor area with the highest transaction id
	/// and a valid checksum}  Falls back to the block zero copy of the superblock.
	///
	/// @param block0 the copy of the superblock found in block 0
	/// @throws IOException if error reading block 0
	private BinaryReader findNewestSuperblock(BinaryReader block0) throws IOException {
		BinaryReader best = block0;
		long bestXid = block0.readLong(16); // nx_o.o_xid
		int descBlocks = block0.readInt(104); // nx_xp_desc_blocks
		long descBase = block0.readLong(112); // nx_xp_desc_base
		if ((descBlocks & 0x80000000) != 0 || descBlocks <= 0 || descBlocks > 100_000) {
			// checkpoint descriptor area is not contiguous (or bad), just use block 0
			return best;
		}
		for (int i = 0; i < descBlocks; i++) {
			try {
				BinaryReader block = readBlock(descBase + i);
				// the descriptor area also holds checkpoint maps, only want superblocks
				int type = block.readInt(24) & OBJECT_TYPE_MASK; // o_type
				if (type != OBJECT_TYPE_NX_SUPERBLOCK || !hasMagic(block, 0) ||
					!isChecksumValid(block)) {
					continue;
				}
				long blockXid = block.readLong(16); // o_xid
				if (Long.compareUnsigned(blockXid, bestXid) > 0) {
					best = block;
					bestXid = blockXid;
				}
			}
			catch (IOException e) {
				// skip
			}
		}
		return best;
	}

	/// {@return true if the fletcher-64 checksum stored in the object header of a block matches}
	///
	/// @param block [BinaryReader] containing an object
	/// @throws IOException if error reading
	private static boolean isChecksumValid(BinaryReader block) throws IOException {
		long modValue = 0xffffffffL;
		long sum1 = 0;
		long sum2 = 0;
		// checksum covers everything after the o_cksum field, as a series of uint32s
		for (long i = 8; i + 4 <= block.length(); i += 4) {
			sum1 = (sum1 + block.readUnsignedInt(i)) % modValue;
			sum2 = (sum2 + sum1) % modValue;
		}
		long cksumLow = modValue - ((sum1 + sum2) % modValue);
		long cksumHigh = modValue - ((sum1 + cksumLow) % modValue);
		long cksum = (cksumHigh << 32) | cksumLow;
		return cksum == block.readLong(0); // o_cksum
	}

	/// {@return a little endian [BinaryReader] containing the bytes of the specified block}
	///
	/// The block is read into memory, and offsets used with the reader are relative to the start
	/// of the block.
	///
	/// @param paddr physical block number
	/// @throws IOException if error reading or block is out of range
	public BinaryReader readBlock(long paddr) throws IOException {
		long offset = paddr * blockSize;
		if (paddr < 0 || offset < 0 || offset + blockSize > provider.length()) {
			throw new IOException("Block out of range: " + paddr);
		}
		return new BinaryReader(new ByteArrayProvider(provider.readBytes(offset, blockSize)),
			true);
	}

	/// {@return the byte provider of the container}
	public ByteProvider getProvider() {
		return provider;
	}

	/// {@return block size of the container}
	public int getBlockSize() {
		return blockSize;
	}

	/// {@return number of blocks in the container}
	public long getBlockCount() {
		return blockCount;
	}

	/// {@return transaction id of the superblock being used}
	public long getXid() {
		return xid;
	}

	/// {@return uuid of the container, as a hex string}
	public String getUuid() {
		return uuid;
	}

	/// {@return the container's object map}
	public APFSObjectMap getObjectMap() {
		return omap;
	}

	/// {@return list of the virtual object ids of the container's volumes}
	public List<Long> getVolumeOids() {
		return volumeOids;
	}
}
