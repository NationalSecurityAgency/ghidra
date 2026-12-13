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
import java.util.function.LongUnaryOperator;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProviderWrapper;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/// Walks all the leaf key/value records of an APFS B-tree (btree_node_phys_t).
///
/// Each node occupies one block:
/// ```
/// btree_node_phys_t {
///    0  obj_phys_t  btn_o;                  // see APFSContainer
///   32  uint16      btn_flags;              // BTNODE_xxx
///   34  uint16      btn_level;              // 0 for leaf nodes
///   36  uint32      btn_nkeys;
///   40  nloc_t      btn_table_space;        // location of the table of contents
///   44  nloc_t      btn_free_space;
///   48  nloc_t      btn_key_free_list;
///   52  nloc_t      btn_val_free_list;
///   56  uint8       btn_data[];             // toc, then keys, free space, values
///                                           // and (root node only) a btree_info_t
/// }
///
/// nloc_t {
///    0  uint16  off;
///    2  uint16  len;
/// }
/// ```
/// The table of contents starts at `56 + btn_table_space.off`, and has one entry per key.
/// Key offsets are relative to the end of the table of contents, value offsets are relative
/// (counting backwards) to the end of the value area, which is the end of the block, or the start
/// of the btree_info_t in the root node.
/// ```
/// kvloc_t {                                 // toc entry, variable size keys and values
///    0  nloc_t  k;
///    4  nloc_t  v;                          // v.off is 0xffff if the entry has no value
/// }
///
/// kvoff_t {                                 // toc entry, if BTNODE_FIXED_KV_SIZE
///    0  uint16  k;
///    2  uint16  v;
/// }
///
/// btree_info_t {                            // last 40 bytes of the root node
///    0  uint32  bt_flags;                   // BTREE_xxx
///    4  uint32  bt_node_size;
///    8  uint32  bt_key_size;                // fixed key size, or 0
///   12  uint32  bt_val_size;                // fixed leaf value size, or 0
///   16  uint32  bt_longest_key;
///   20  uint32  bt_longest_val;
///   24  uint64  bt_key_count;
///   32  uint64  bt_node_count;
/// }
/// ```
/// In index (non-leaf) nodes, each value is the oid_t of a child node.
public class APFSBTree {
	private static final int BTNODE_ROOT = 0x1;
	private static final int BTNODE_LEAF = 0x2;
	private static final int BTNODE_FIXED_KV_SIZE = 0x4;

	private static final int BTREE_PHYSICAL = 0x10;
	private static final int BTREE_HASHED = 0x80;

	private static final int BTREE_NODE_HEADER_SIZE = 56; // obj_phys_t + node fields
	private static final int BTREE_INFO_SIZE = 40;
	private static final int OID_SIZE = 8;
	private static final int NO_VALUE_OFFSET = 0xffff;
	private static final int MAX_DEPTH = 64;

	/// Callback for each leaf record found in the tree.
	public interface RecordVisitor {
		/// Called for each leaf record.
		///
		/// @param key little endian [BinaryReader] containing just the bytes of the key
		/// @param value little endian [BinaryReader] containing just the bytes of the value
		/// @throws IOException if error
		void visit(BinaryReader key, BinaryReader value) throws IOException;
	}

	/// Visits every leaf record in the tree.
	///
	/// @param container [APFSContainer] to read nodes from
	/// @param rootAddr physical block address of the root node
	/// @param rootOid object id of the root node (same as rootAddr if a physical tree)
	/// @param virtualResolver maps virtual object ids to physical block addresses, used when the
	/// tree is not a physical tree.  May be null if the tree is known to be physical.
	/// @param visitor [RecordVisitor] callback
	/// @param monitor [TaskMonitor]
	/// @throws IOException if error reading or bad data
	/// @throws CancelledException if cancelled
	public static void visitAll(APFSContainer container, long rootAddr, long rootOid,
			LongUnaryOperator virtualResolver, RecordVisitor visitor, TaskMonitor monitor)
			throws IOException, CancelledException {
		BinaryReader root = container.readBlock(rootAddr);
		int rootFlags = root.readUnsignedShort(32); // btn_flags
		if ((rootFlags & BTNODE_ROOT) == 0) {
			throw new IOException("B-tree root node missing root flag at block " + rootAddr);
		}
		long infoOfs = root.length() - BTREE_INFO_SIZE;
		int btFlags = root.readInt(infoOfs); // bt_flags
		int fixedKeySize = root.readInt(infoOfs + 8); // bt_key_size
		int fixedValSize = root.readInt(infoOfs + 12); // bt_val_size

		LongUnaryOperator childResolver;
		if ((btFlags & BTREE_PHYSICAL) != 0 || virtualResolver == null) {
			childResolver = LongUnaryOperator.identity();
		}
		else if ((btFlags & BTREE_HASHED) != 0) {
			// In hashed trees (found in sealed volumes), child node ids are relative to the
			// virtual object id of the root node
			childResolver = childOid -> virtualResolver.applyAsLong(rootOid + childOid);
		}
		else {
			childResolver = virtualResolver;
		}

		APFSBTree walker =
			new APFSBTree(container, childResolver, fixedKeySize, fixedValSize, visitor, monitor);
		walker.visitNode(root, true, MAX_DEPTH);
	}

	private final APFSContainer container;
	private final LongUnaryOperator childResolver;
	private final int fixedKeySize;
	private final int fixedValSize;
	private final RecordVisitor visitor;
	private final TaskMonitor monitor;

	private APFSBTree(APFSContainer container, LongUnaryOperator childResolver, int fixedKeySize,
			int fixedValSize, RecordVisitor visitor, TaskMonitor monitor) {
		this.container = container;
		this.childResolver = childResolver;
		this.fixedKeySize = fixedKeySize;
		this.fixedValSize = fixedValSize;
		this.visitor = visitor;
		this.monitor = monitor;
	}

	private void visitNode(BinaryReader node, boolean isRoot, int depthRemaining)
			throws IOException, CancelledException {
		monitor.checkCancelled();
		if (depthRemaining <= 0) {
			throw new IOException("B-tree too deep");
		}
		int nodeSize = (int) node.length();
		int flags = node.readUnsignedShort(32); // btn_flags
		int nkeys = node.readInt(36); // btn_nkeys
		int tocOfs = node.readUnsignedShort(40); // btn_table_space.off
		int tocLen = node.readUnsignedShort(42); // btn_table_space.len
		boolean isLeaf = (flags & BTNODE_LEAF) != 0;
		boolean isFixed = (flags & BTNODE_FIXED_KV_SIZE) != 0;

		int tocStart = BTREE_NODE_HEADER_SIZE + tocOfs;
		int keyStart = tocStart + tocLen;
		int valEnd = isRoot ? nodeSize - BTREE_INFO_SIZE : nodeSize;
		int tocEntrySize = isFixed ? 4 : 8;
		if (nkeys < 0 || keyStart > nodeSize || tocStart + (long) nkeys * tocEntrySize > nodeSize) {
			throw new IOException("Bad B-tree node header");
		}

		for (int i = 0; i < nkeys; i++) {
			int entryOfs = tocStart + i * tocEntrySize;
			int kOfs, kLen, vOfs, vLen;
			if (isFixed) {
				kOfs = node.readUnsignedShort(entryOfs); // kvoff_t.k
				vOfs = node.readUnsignedShort(entryOfs + 2); // kvoff_t.v
				kLen = fixedKeySize;
				vLen = isLeaf ? fixedValSize : OID_SIZE;
			}
			else {
				kOfs = node.readUnsignedShort(entryOfs); // kvloc_t.k.off
				kLen = node.readUnsignedShort(entryOfs + 2); // kvloc_t.k.len
				vOfs = node.readUnsignedShort(entryOfs + 4); // kvloc_t.v.off
				vLen = node.readUnsignedShort(entryOfs + 6); // kvloc_t.v.len
			}
			if (vOfs == NO_VALUE_OFFSET) {
				continue; // ghost entry, no value
			}
			int keyPos = keyStart + kOfs;
			int valPos = valEnd - vOfs;
			if (keyPos < keyStart || keyPos + kLen > nodeSize || valPos < keyStart ||
				valPos + vLen > valEnd || vLen < 0) {
				throw new IOException("Bad B-tree key/value location");
			}
			if (isLeaf) {
				visitor.visit(subReader(node, keyPos, kLen), subReader(node, valPos, vLen));
			}
			else {
				if (vLen < OID_SIZE) {
					throw new IOException("Bad B-tree index node value");
				}
				long childOid = node.readLong(valPos); // index node value is a child oid_t
				long childAddr = childResolver.applyAsLong(childOid);
				if (childAddr <= 0) {
					throw new IOException(
						"Unable to resolve B-tree child node 0x%x".formatted(childOid));
				}
				visitNode(container.readBlock(childAddr), false, depthRemaining - 1);
			}
		}
	}

	private static BinaryReader subReader(BinaryReader node, int ofs, int len) {
		return new BinaryReader(new ByteProviderWrapper(node.getByteProvider(), ofs, len),
			node.isLittleEndian());
	}
}
