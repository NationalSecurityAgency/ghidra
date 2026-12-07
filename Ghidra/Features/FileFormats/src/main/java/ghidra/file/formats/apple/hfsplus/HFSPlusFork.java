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
import java.util.ArrayList;
import java.util.List;

import ghidra.app.util.bin.BinaryReader;

/// The size and first extents of a fork (the data or resource fork of a file, or one of the
/// volume's special files).
/// ```
/// HFSPlusForkData {                         // big endian
///    0  uint64  logicalSize;
///    8  uint32  clumpSize;
///   12  uint32  totalBlocks;
///   16  HFSPlusExtentDescriptor extents[8];
/// }
/// ```
/// Extents past the first 8 are stored in the extents overflow file.
///
/// @param logicalSize size of the fork's data, in bytes
/// @param totalBlocks number of allocation blocks used by the fork
/// @param extents the first extents of the fork (empty extents are omitted)
public record HFSPlusFork(long logicalSize, long totalBlocks, List<HFSPlusExtent> extents) {

	/// Size of an HFSPlusForkData structure.
	public static final int SIZE = 80;

	/// Number of extents in an HFSPlusForkData or HFSPlusExtentRecord structure.
	public static final int EXTENT_COUNT = 8;

	/// An empty fork.
	public static final HFSPlusFork EMPTY = new HFSPlusFork(0, 0, List.of());

	/// A contiguous range of allocation blocks.
	/// ```
	/// HFSPlusExtentDescriptor {
	///    0  uint32  startBlock;
	///    4  uint32  blockCount;
	/// }
	/// ```
	///
	/// @param startBlock first allocation block
	/// @param blockCount number of allocation blocks
	public record HFSPlusExtent(long startBlock, long blockCount) {}

	/// {@return the fork read from a HFSPlusForkData structure}
	///
	/// @param reader big endian [BinaryReader]
	/// @param offset offset of the structure
	/// @throws IOException if error reading
	public static HFSPlusFork read(BinaryReader reader, long offset) throws IOException {
		long logicalSize = reader.readLong(offset); // logicalSize
		long totalBlocks = reader.readUnsignedInt(offset + 12); // totalBlocks
		List<HFSPlusExtent> extents = readExtents(reader, offset + 16); // extents
		if (logicalSize < 0) {
			throw new IOException("Bad fork size " + logicalSize);
		}
		return new HFSPlusFork(logicalSize, totalBlocks, extents);
	}

	/// {@return the non-empty extents of a HFSPlusExtentRecord (8 extent descriptors)}
	///
	/// @param reader big endian [BinaryReader]
	/// @param offset offset of the structure
	/// @throws IOException if error reading
	public static List<HFSPlusExtent> readExtents(BinaryReader reader, long offset)
			throws IOException {
		List<HFSPlusExtent> result = new ArrayList<>(EXTENT_COUNT);
		for (int i = 0; i < EXTENT_COUNT; i++) {
			long startBlock = reader.readUnsignedInt(offset + i * 8); // startBlock
			long blockCount = reader.readUnsignedInt(offset + i * 8 + 4); // blockCount
			if (blockCount == 0) {
				break;
			}
			result.add(new HFSPlusExtent(startBlock, blockCount));
		}
		return result;
	}
}
