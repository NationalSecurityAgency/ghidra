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
import java.util.HashSet;
import java.util.Set;

import ghidra.app.util.bin.*;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/// Reads the leaf records of one of the B-tree files of an HFS+ volume (the catalog, extents
/// overflow and attributes files).
///
/// The tree is never searched; instead the leaf nodes are walked in order from the first leaf
/// node, which visits every record without having to implement HFS+ key comparison.
/// ```
/// BTNodeDescriptor {                        // big endian, at the start of every node
///    0  uint32  fLink;                      // next node of the same kind, or 0
///    4  uint32  bLink;
///    8  int8    kind;                       // -1 leaf, 0 index, 1 header, 2 map
///    9  uint8   height;
///   10  uint16  numRecords;
///   12  uint16  reserved;
/// }
///
/// BTHeaderRec {                             // the first record of node 0
///    0  uint16  treeDepth;
///    2  uint32  rootNode;
///    6  uint32  leafRecords;
///   10  uint32  firstLeafNode;
///   14  uint32  lastLeafNode;
///   18  uint16  nodeSize;
///   20  uint16  maxKeyLength;
///   22  uint32  totalNodes;
///   26  uint32  freeNodes;
///       ...
///   37  uint8   keyCompareType;             // HFSX catalog: 0xCF case folding, 0xBC binary
///       ...
/// }
/// ```
/// The offsets of a node's records are stored as uint16s at the end of the node, in
/// reverse order; the entry after the last record's offset is the offset of the free space.
/// Every record starts with a uint16 key length, and the record's data follows the key.
public class HFSPlusBTree {
	private static final int NODE_DESCRIPTOR_SIZE = 14;
	private static final int KIND_LEAF = -1;
	private static final int KIND_HEADER = 1;
	private static final int MIN_NODE_SIZE = 512;
	private static final int MAX_NODE_SIZE = 32768;

	/// Key compare type of an HFSX catalog that uses binary (case sensitive) name comparison.
	public static final int KEY_COMPARE_BINARY = 0xbc;

	/// Receives the leaf records of the tree.
	@FunctionalInterface
	public interface LeafRecordVisitor {
		/// Called for each leaf record.
		///
		/// @param node big endian [BinaryReader] containing the node
		/// @param keyOffset offset of the record's key (its uint16 length field)
		/// @param dataOffset offset of the record's data, which follows the key
		/// @param recordEnd offset of the end of the record
		/// @throws IOException if error or bad data
		void visit(BinaryReader node, int keyOffset, int dataOffset, int recordEnd)
				throws IOException;
	}

	private final ByteProvider provider;
	private final String description;
	private final int nodeSize;
	private final long firstLeafNode;
	private final long totalNodes;
	private final long leafRecords;
	private final int keyCompareType;

	/// Reads the header node of a B-tree file.
	///
	/// @param provider [ByteProvider] containing the B-tree file, not owned by this instance
	/// @param description description of the B-tree file, used in log messages
	/// @throws IOException if error or bad data
	public HFSPlusBTree(ByteProvider provider, String description) throws IOException {
		this.provider = provider;
		this.description = description;
		BinaryReader reader = new BinaryReader(provider, false);
		if (provider.length() < NODE_DESCRIPTOR_SIZE + 106 ||
			reader.readByte(8) != KIND_HEADER) { // kind
			throw new IOException("Bad B-tree header node");
		}
		long hdr = NODE_DESCRIPTOR_SIZE;
		this.leafRecords = reader.readUnsignedInt(hdr + 6); // leafRecords
		this.firstLeafNode = reader.readUnsignedInt(hdr + 10); // firstLeafNode
		this.nodeSize = reader.readUnsignedShort(hdr + 18); // nodeSize
		this.totalNodes = reader.readUnsignedInt(hdr + 22); // totalNodes
		this.keyCompareType = reader.readUnsignedByte(hdr + 37); // keyCompareType
		if (nodeSize < MIN_NODE_SIZE || nodeSize > MAX_NODE_SIZE ||
			Integer.bitCount(nodeSize) != 1) {
			throw new IOException("Bad B-tree node size " + nodeSize);
		}
	}

	/// {@return the number of leaf records in the tree, according to the header}
	public long getLeafRecordCount() {
		return leafRecords;
	}

	/// {@return the key compare type of the tree}
	public int getKeyCompareType() {
		return keyCompareType;
	}

	/// Calls the visitor for every leaf record in the tree, in key order.
	///
	/// Damage is tolerated so that as much of the tree as possible is read: a record that is
	/// malformed (or that the visitor rejects by throwing an [IOException]) is skipped, a node
	/// with a bad record table is skipped, and the walk stops at a bad link to the next leaf
	/// node.  Problems are logged.
	///
	/// @param visitor [LeafRecordVisitor]
	/// @param monitor [TaskMonitor]
	/// @return the number of problems found (skipped records and nodes, and a truncated walk)
	/// @throws CancelledException if cancelled
	public int forEachLeafRecord(LeafRecordVisitor visitor, TaskMonitor monitor)
			throws CancelledException {
		int problems = 0;
		String firstProblem = null;
		Set<Long> visited = new HashSet<>();
		long nodeNum = firstLeafNode;
		while (nodeNum != 0) {
			monitor.checkCancelled();
			String nodeProblem = null;
			BinaryReader node = null;
			if (nodeNum >= totalNodes || !visited.add(nodeNum)) {
				nodeProblem = "bad link to leaf node " + nodeNum;
			}
			else {
				node = readNode(nodeNum);
				if (node == null) {
					nodeProblem = "unable to read node " + nodeNum;
				}
				else if (readKind(node) != KIND_LEAF) {
					nodeProblem = "node %d is not a leaf node".formatted(nodeNum);
				}
			}
			if (nodeProblem != null) {
				// can't trust the link to the next node, stop here
				problems++;
				firstProblem = firstProblem != null ? firstProblem : nodeProblem;
				break;
			}
			try {
				int skipped = visitRecords(node, nodeNum, visitor);
				if (skipped > 0) {
					problems += skipped;
					firstProblem = firstProblem != null ? firstProblem
							: "skipped %d records in node %d".formatted(skipped, nodeNum);
				}
				nodeNum = node.readUnsignedInt(0); // fLink
			}
			catch (IOException e) {
				problems++;
				firstProblem = firstProblem != null ? firstProblem
						: "node %d: %s".formatted(nodeNum, e.getMessage());
				break;
			}
		}
		if (problems > 0) {
			Msg.warn(this, "%s B-tree is damaged, %d problems found (first: %s)"
					.formatted(description, problems, firstProblem));
		}
		return problems;
	}

	private BinaryReader readNode(long nodeNum) {
		long nodeOfs = nodeNum * nodeSize;
		try {
			if (nodeOfs + nodeSize > provider.length()) {
				return null;
			}
			return new BinaryReader(
				new ByteArrayProvider(provider.readBytes(nodeOfs, nodeSize)), false);
		}
		catch (IOException e) {
			return null;
		}
	}

	private static int readKind(BinaryReader node) {
		try {
			return node.readByte(8); // kind
		}
		catch (IOException e) {
			return KIND_HEADER; // can't happen, the node is at least MIN_NODE_SIZE bytes
		}
	}

	/// Calls the visitor for each record of a leaf node.
	///
	/// @return the number of records that were skipped because they are malformed or were
	/// rejected by the visitor
	/// @throws IOException if the node's record table is unreadable
	private int visitRecords(BinaryReader node, long nodeNum, LeafRecordVisitor visitor)
			throws IOException {
		int numRecords = node.readUnsignedShort(10); // numRecords
		if (NODE_DESCRIPTOR_SIZE + (numRecords + 1) * 2 > nodeSize) {
			throw new IOException("bad record count " + numRecords);
		}
		int skipped = 0;
		int offsetTableStart = nodeSize - 2 * (numRecords + 1);
		for (int i = 0; i < numRecords; i++) {
			int recOfs = node.readUnsignedShort(nodeSize - 2 * (i + 1));
			int recEnd = node.readUnsignedShort(nodeSize - 2 * (i + 2));
			if (recOfs < NODE_DESCRIPTOR_SIZE || recEnd < recOfs + 2 ||
				recEnd > offsetTableStart) {
				skipped++;
				continue;
			}
			int keyLen = node.readUnsignedShort(recOfs); // keyLength
			int dataOfs = recOfs + 2 + keyLen;
			if (dataOfs > recEnd) {
				skipped++;
				continue;
			}
			try {
				visitor.visit(node, recOfs, dataOfs, recEnd);
			}
			catch (IOException e) {
				skipped++;
			}
		}
		return skipped;
	}
}
