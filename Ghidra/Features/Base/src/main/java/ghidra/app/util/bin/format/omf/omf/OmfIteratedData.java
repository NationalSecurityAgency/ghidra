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
package ghidra.app.util.bin.format.omf.omf;

import java.io.IOException;
import java.util.ArrayList;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.format.omf.OmfException;
import ghidra.app.util.bin.format.omf.OmfUtils;
import ghidra.program.model.data.DataType;
import ghidra.util.exception.DuplicateNameException;

public class OmfIteratedData extends OmfData {

	public static final int MAX_ITERATED_FILL = 0x100000;	// Maximum number of bytes in expanded form
	private DataBlock[] datablock;

	public OmfIteratedData(BinaryReader reader) throws IOException {
		super(reader);
	}

	@Override
	public void parseData() throws IOException, OmfException {
		boolean hasBigFields = hasBigFields();
		segmentIndex = OmfUtils.readIndex(dataReader);
		dataOffset = OmfUtils.readInt2Or4(dataReader, hasBigFields);
		ArrayList<DataBlock> blocklist = new ArrayList<>();
		while (dataReader.getPointerIndex() < dataEnd) {
			DataBlock block = DataBlock.read(dataReader, hasBigFields, 0);
			blocklist.add(block);
		}
		datablock = new DataBlock[blocklist.size()];
		blocklist.toArray(datablock);
	}

	@Override
	public boolean isAllZeroes() {
		for (int i = 0; i < datablock.length; ++i) {
			if (!datablock[i].isAllZeroes()) {
				return false;
			}
		}
		return true;
	}

	@Override
	public int getLength() {
		long length = 0;
		for (DataBlock block : datablock) {
			length += block.getLength();
		}
		// Don't let a large total wrap around, so getByteArray() can still reject it
		return (int) Math.min(length, Integer.MAX_VALUE);
	}

	@Override
	public byte[] getByteArray(BinaryReader reader) throws IOException {
		int length = getLength();
		if (length > MAX_ITERATED_FILL) {
			throw new IOException("Iterated data-block is too big");
		}
		byte[] buffer = new byte[length];
		int pos = 0;
		for (DataBlock block : datablock) {
			pos = block.fillBuffer(buffer, pos);
		}
		return buffer;
	}

	/**
	 * Contain the definition of one part of a datablock with possible recursion
	 */
	public static class DataBlock {

		private static final int DEPTH_LIMIT = 100;

		private int repeatCount;
		private int blockCount;
		private byte[] simpleBlock = null;
		private DataBlock[] nestedBlock = null;

		public static DataBlock read(BinaryReader reader, boolean hasBigFields, int depth)
				throws IOException {
			if (depth > DEPTH_LIMIT) {
				throw new IOException("DataBlock read exceeded depth limit: " + DEPTH_LIMIT);
			}
			DataBlock subblock = new DataBlock();
			subblock.repeatCount = (int) OmfUtils.readInt2Or4(reader, hasBigFields).value();
			if (subblock.repeatCount < 0) {
				throw new IOException("Iterated block has negative repeat count");
			}
			subblock.blockCount = reader.readNextUnsignedShort();
			if (subblock.blockCount == 0) {
				int size = reader.readNextByte() & 0xff;
				subblock.simpleBlock = new byte[size];
				for (int i = 0; i < size; ++i) {
					subblock.simpleBlock[i] = reader.readNextByte();
				}
			}
			else {
				subblock.nestedBlock = new DataBlock[subblock.blockCount];
				for (int i = 0; i < subblock.blockCount; ++i) {
					subblock.nestedBlock[i] = read(reader, hasBigFields, depth + 1);		// Recursive definition
				}
			}
			return subblock;
		}

		/**
		 * Fill part of the buffer
		 * @param buffer The buffer to fill
		 * @param pos The next position to fill
		 * @return The position after the block
		 */
		public int fillBuffer(byte[] buffer, int pos) {
			for (int i = 0; i < repeatCount; ++i) {
				if (simpleBlock != null) {
					for (byte element : simpleBlock) {
						buffer[pos] = element;
						pos += 1;
					}
				}
				else if (nestedBlock != null) {
					for (DataBlock block : nestedBlock) {
						pos = block.fillBuffer(buffer, pos);
					}
				}
			}
			return pos;
		}

		/**
		 * @return The length of this block
		 */
		public int getLength() {
			long length = 0;
			if (simpleBlock != null) {
				length = simpleBlock.length;
			}
			else if (nestedBlock != null) {
				for (DataBlock block : nestedBlock) {
					length += block.getLength();
					if (length > OmfIteratedData.MAX_ITERATED_FILL) {
						throw new IllegalArgumentException(
							"Iterated block length out of range: " + length);
					}
				}
			}
			long total = length * repeatCount;
			if (total < 0 || total > OmfIteratedData.MAX_ITERATED_FILL) {
				throw new IllegalArgumentException("Iterated block length out of range: " + total);
			}
			return (int) total;
		}

		/**
		 * @return true if this DataBlock only represents zero bytes
		 */
		public boolean isAllZeroes() {
			if (simpleBlock != null) {
				for (byte element : simpleBlock) {
					if (element != 0) {
						return false;
					}
				}
			}
			if (nestedBlock != null) {
				for (int i = 0; i < nestedBlock.length; ++i) {
					if (!nestedBlock[i].isAllZeroes()) {
						return false;
					}
				}
			}
			return true;
		}
	}

	@Override
	public DataType toDataType() throws DuplicateNameException, IOException {
		return OmfUtils.toOmfRecordDataType(this, OmfRecordTypes.getName(recordType));
	}
}
