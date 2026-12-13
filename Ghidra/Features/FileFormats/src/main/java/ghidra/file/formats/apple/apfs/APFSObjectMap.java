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
import java.util.HashMap;
import java.util.Map;

import ghidra.app.util.bin.BinaryReader;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/// An APFS object map (omap_phys_t), which maps virtual object ids to physical block addresses.
///
/// The entire map is read into memory, keeping only the newest version of each object
/// that is not newer than the requested transaction id.
/// ```
/// omap_phys_t {
///    0  obj_phys_t  om_o;                   // see APFSContainer
///   32  uint32      om_flags;
///   36  uint32      om_snap_count;
///   40  uint32      om_tree_type;
///   44  uint32      om_snapshot_tree_type;
///   48  oid_t       om_tree_oid;            // physical address of the mapping B-tree root
///       ...
/// }
/// ```
/// The mapping B-tree's records (see [APFSBTree]) are:
/// ```
/// omap_key_t {
///    0  oid_t   ok_oid;                     // virtual object id
///    8  xid_t   ok_xid;                     // transaction id of this version of the object
/// }
///
/// omap_val_t {
///    0  uint32  ov_flags;                   // OMAP_VAL_xxx
///    4  uint32  ov_size;
///    8  paddr_t ov_paddr;                   // physical block address of the object
/// }
/// ```
public class APFSObjectMap {
	private static final int OMAP_VAL_DELETED = 0x1;
	private static final int OMAP_VAL_ENCRYPTED = 0x4;

	private record OMapEntry(long xid, int flags, long paddr) {}

	private final Map<Long, OMapEntry> entries = new HashMap<>();

	/// Reads an object map.
	///
	/// @param container [APFSContainer]
	/// @param omapAddr physical block address of the omap_phys_t object
	/// @param maxXid newest transaction id to consider
	/// @param monitor [TaskMonitor]
	/// @throws IOException if error reading
	/// @throws CancelledException if cancelled
	public APFSObjectMap(APFSContainer container, long omapAddr, long maxXid, TaskMonitor monitor)
			throws IOException, CancelledException {
		BinaryReader omap = container.readBlock(omapAddr);
		int type = omap.readInt(24) & APFSContainer.OBJECT_TYPE_MASK; // om_o.o_type
		if (type != APFSContainer.OBJECT_TYPE_OMAP) {
			throw new IOException("Bad object map type 0x%x at block %d".formatted(type, omapAddr));
		}
		long treeAddr = omap.readLong(48); // om_tree_oid
		APFSBTree.visitAll(container, treeAddr, treeAddr, null, (key, val) -> {
			long oid = key.readLong(0); // ok_oid
			long xid = key.readLong(8); // ok_xid
			int flags = val.readInt(0); // ov_flags
			long paddr = val.readLong(8); // ov_paddr
			if (Long.compareUnsigned(xid, maxXid) > 0) {
				return;
			}
			OMapEntry prev = entries.get(oid);
			if (prev == null || Long.compareUnsigned(prev.xid, xid) < 0) {
				entries.put(oid, new OMapEntry(xid, flags, paddr));
			}
		}, monitor);
	}

	/// {@return the physical block address of the specified virtual object, or -1 if not found}
	///
	/// @param oid virtual object id
	public long lookup(long oid) {
		OMapEntry entry = entries.get(oid);
		if (entry == null || (entry.flags & (OMAP_VAL_DELETED | OMAP_VAL_ENCRYPTED)) != 0) {
			return -1;
		}
		return entry.paddr;
	}
}
