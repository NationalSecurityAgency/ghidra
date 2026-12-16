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
package ghidra.program.database.mem;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import db.DBRecord;
import db.DBBuffer;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlockException;
import ghidra.program.model.mem.MemoryBlockType;

/**
 * T1 LS-1 C2g (DA188): the original Java algorithms for the five structure operations, restored
 * to the product tree and used <b>only while the native memory switch is off</b>
 * ({@code ghidra.db.nativeMem.enabled=false}).
 * <p>
 * With the switch on, every structure operation goes through the kernel plan/commit/rebuild
 * sequence in {@code MemoryMapDB.tryNativeStructure}, and an unavailable kernel, a latched handle
 * or a missing table projection fails explicitly (DA187 D-2/D-5/D-6). This class is never a
 * switch-on fallback: {@code MemoryMapDB.tryNativeStructure} returns {@code false} for the
 * switch-off case, and only then does {@code MemoryBlockDB} ask
 * {@code MemoryMapDB.requireStructureOracle()} for the Java algorithm.
 * <p>
 * The algorithms and precondition order/messages are the ones C2b moved to the test-tree
 * {@code MemBlockStructureOracle}, which now delegates here.
 */
final class JavaMemBlockStructureOracle implements MemoryMapDB.StructureOracle {

	static final JavaMemBlockStructureOracle INSTANCE = new JavaMemBlockStructureOracle();

	private JavaMemBlockStructureOracle() {
	}

	@Override
	public void delete(MemoryBlockDB block) throws IOException {
		block.detachStructureNativeImage();
		for (SubMemoryBlock subBlock : block.getStructureSubBlocks()) {
			subBlock.delete();
		}
		block.getStructureAdapter().deleteMemoryBlock(block);
		block.invalidateStructureBlock();
	}

	@Override
	public MemoryBlockDB split(MemoryBlockDB block, Address addr)
			throws IOException, MemoryBlockException {
		// Original MemoryMapDB.split preconditions, in their original order and texts.
		if (!block.contains(addr)) {
			throw new IllegalArgumentException("Block must contain split address");
		}
		if (addr.equals(block.getStart())) {
			throw new IllegalArgumentException("Split cannot be done on block start address");
		}
		if (block.isOverlay() && block.getStart().isNonLoadedMemoryAddress()) {
			// impose convention-based restriction
			throw new IllegalArgumentException("Split cannot be done on an OTHER overlay block");
		}
		if (block.isMapped()) {
			if (block.getType() == MemoryBlockType.BIT_MAPPED) {
				throw new IllegalArgumentException("Split cannot be done on a bit-mapped block");
			}
			ByteMappingScheme byteMappingScheme =
				block.getSourceInfos().get(0).getByteMappingScheme().get();
			if (!byteMappingScheme.isOneToOneMapping()) {
				throw new IllegalArgumentException(
					"Split cannot be done on a byte-mapped block with " + byteMappingScheme);
			}
		}
		if (block.getType() == MemoryBlockType.BIT_MAPPED) {
			throw new IllegalArgumentException("Split cannot be done on a bit mapped block");
		}

		MemoryMapDBAdapter adapter = block.getStructureAdapter();
		DBRecord record = block.getStructureRecord();
		List<SubMemoryBlock> subBlocks = block.getStructureSubBlocks();

		block.clearStructureSubBlockCache();
		long offset = addr.subtract(block.getStart());
		long newLength = block.getStructureLength() - offset;

		block.setStructureLength(offset);
		record.setLongValue(MemoryMapDBAdapter.LENGTH_COL, offset);
		adapter.updateBlockRecord(record);

		List<SubMemoryBlock> splitBlocks = new ArrayList<>();
		int index = getIndexOfSubBlockToSplit(subBlocks, offset);
		SubMemoryBlock subMemoryBlock = subBlocks.get(index);
		if (subMemoryBlock.getStartingOffset() == offset) {
			// move the sub blocks after the split point to the new split off memory block
			List<SubMemoryBlock> subList = subBlocks.subList(index, subBlocks.size());
			splitBlocks.addAll(subList);
			subList.clear();
		}
		else {
			SubMemoryBlock split = subMemoryBlock.split(offset);
			splitBlocks.add(split);
			// move the sub blocks after the split point to the new split off memory block
			List<SubMemoryBlock> subList = subBlocks.subList(index + 1, subBlocks.size());
			splitBlocks.addAll(subList);
			subList.clear();
		}
		return adapter.createBlock(block.getName() + ".split", addr, newLength, block.getFlags(),
			splitBlocks);
	}

	private static int getIndexOfSubBlockToSplit(List<SubMemoryBlock> subBlocks, long offset) {
		for (int i = 0; i < subBlocks.size(); i++) {
			if (subBlocks.get(i).contains(offset)) {
				return i;
			}
		}
		throw new IllegalArgumentException("offset " + offset + " not in this block");
	}

	@Override
	public void initializeBlock(MemoryBlockDB block, byte initialValue)
			throws IOException, MemoryBlockException {
		// Original MemoryMapDB.convertToInitialized preconditions.
		if (block.isInitialized()) {
			throw new IllegalArgumentException(
				"Only an Uninitialized Block may be converted to an Initialized Block");
		}
		if (block.getType() != MemoryBlockType.DEFAULT) {
			throw new IllegalArgumentException("Block is of a type that cannot be initialized");
		}
		if (block.getSize() > Memory.MAX_BLOCK_SIZE) {
			throw new MemoryBlockException("Block too large to initialize");
		}

		MemoryMapDBAdapter adapter = block.getStructureAdapter();
		List<SubMemoryBlock> subBlocks = block.getStructureSubBlocks();
		long length = block.getStructureLength();
		block.clearStructureSubBlockCache();
		for (SubMemoryBlock subBlock : subBlocks) {
			subBlock.delete();
		}
		subBlocks.clear();

		int numFullBlocks = (int) (length / Memory.GBYTE);
		int lastSubBlockSize = (int) (length % Memory.GBYTE);
		long blockOffset = 0;
		for (int i = 0; i < numFullBlocks; i++) {
			createBufferSubBlock(block, adapter, subBlocks, initialValue, blockOffset,
				(int) Memory.GBYTE);
			blockOffset += Memory.GBYTE;
		}
		if (lastSubBlockSize > 0) {
			createBufferSubBlock(block, adapter, subBlocks, initialValue, blockOffset,
				lastSubBlockSize);
		}
	}

	private static void createBufferSubBlock(MemoryBlockDB block, MemoryMapDBAdapter adapter,
			List<SubMemoryBlock> subBlocks, byte initialValue, long blockOffset, int size)
			throws IOException {
		DBBuffer buffer = adapter.createBuffer(size, initialValue);
		DBRecord subBlockRecord = adapter.createSubBlockRecord(block.getID(), blockOffset, size,
			MemoryMapDBAdapter.SUB_TYPE_BUFFER, buffer.getId(), 0);
		subBlocks.add(new BufferSubMemoryBlock(adapter, subBlockRecord));
	}

	@Override
	public void join(MemoryBlockDB block, MemoryBlockDB other)
			throws IOException, MemoryBlockException {
		// Original MemoryMapDB.checkPreconditionsForJoining preconditions.
		if (block.isMapped()) {
			throw new IllegalArgumentException("Cannot join mapped blocks");
		}
		if (other.isMapped()) {
			throw new IllegalArgumentException("Cannot join mapped blocks");
		}
		if (block.isInitialized() != other.isInitialized()) {
			throw new MemoryBlockException(
				"Both blocks must be either initialized or uninitialized");
		}
		if (!(block.getEnd().isSuccessor(other.getStart()))) {
			throw new MemoryBlockException("Blocks are not contiguous");
		}

		MemoryMapDBAdapter adapter = block.getStructureAdapter();
		DBRecord record = block.getStructureRecord();
		List<SubMemoryBlock> subBlocks = block.getStructureSubBlocks();
		List<SubMemoryBlock> otherSubBlocks = other.getStructureSubBlocks();

		block.clearStructureSubBlockCache();
		long length = block.getStructureLength() + other.getStructureLength();
		block.setStructureLength(length);
		record.setLongValue(MemoryMapDBAdapter.LENGTH_COL, length);
		int n = subBlocks.size();
		subBlocks.addAll(otherSubBlocks);
		possiblyMergeSubBlocks(subBlocks, n - 1, n);
		sequenceSubBlocks(block, subBlocks);
		other.detachStructureNativeImage();
		adapter.deleteMemoryBlock(other);
		adapter.updateBlockRecord(record);
	}

	private static void sequenceSubBlocks(MemoryBlockDB block, List<SubMemoryBlock> subBlocks)
			throws IOException {
		long startingOffset = 0;
		for (SubMemoryBlock subBlock : subBlocks) {
			subBlock.setParentIdAndStartingOffset(block.getID(), startingOffset);
			startingOffset += subBlock.subBlockLength;
		}
	}

	private static void possiblyMergeSubBlocks(List<SubMemoryBlock> subBlocks, int lastOld,
			int firstNew) throws IOException {
		SubMemoryBlock sub1 = subBlocks.get(lastOld);
		SubMemoryBlock sub2 = subBlocks.get(firstNew);
		if (sub1.join(sub2)) {
			subBlocks.remove(firstNew);
		}
	}

	@Override
	public void uninitializeBlock(MemoryBlockDB block) throws IOException, MemoryBlockException {
		// Original MemoryMapDB.convertToUninitialized preconditions.
		if (!block.isInitialized()) {
			throw new IllegalArgumentException(
				"Only an Initialized Block may be converted to an Uninitialized Block");
		}
		if (block.getType() != MemoryBlockType.DEFAULT) {
			throw new IllegalArgumentException("Block is of a type that cannot be uninitialized");
		}

		MemoryMapDBAdapter adapter = block.getStructureAdapter();
		DBRecord record = block.getStructureRecord();
		List<SubMemoryBlock> subBlocks = block.getStructureSubBlocks();
		long length = block.getStructureLength();

		block.clearStructureSubBlockCache();
		for (SubMemoryBlock subBlock : subBlocks) {
			subBlock.delete();
		}
		subBlocks.clear();
		DBRecord subRecord = adapter.createSubBlockRecord(block.getID(), 0, length,
			MemoryMapDBAdapter.SUB_TYPE_UNINITIALIZED, 0, 0);
		subBlocks.add(new UninitializedSubMemoryBlock(adapter, subRecord));
	}
}
