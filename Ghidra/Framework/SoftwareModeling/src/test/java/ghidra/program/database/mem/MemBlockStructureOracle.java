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

import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlockException;

/**
 * T1 LS-1 C2b (A4), re-baselined by C2g (DA188): the original Java algorithms for the five
 * structure operations now live in the product tree as
 * {@link JavaMemBlockStructureOracle} and are used only while the native memory switch is off.
 * <p>
 * This test-tree singleton delegates to that product implementation and remains the injection
 * point for {@code MemoryMapDB.setStructureOracleForTests}, so the original Java rows, exception
 * texts and event order can still be compared with the kernel result.
 */
final class MemBlockStructureOracle implements MemoryMapDB.StructureOracle {

	static final MemBlockStructureOracle INSTANCE = new MemBlockStructureOracle();

	private MemBlockStructureOracle() {
	}

	@Override
	public void delete(MemoryBlockDB block) throws IOException {
		JavaMemBlockStructureOracle.INSTANCE.delete(block);
	}

	@Override
	public MemoryBlockDB split(MemoryBlockDB block, Address addr)
			throws IOException, MemoryBlockException {
		return JavaMemBlockStructureOracle.INSTANCE.split(block, addr);
	}

	@Override
	public void initializeBlock(MemoryBlockDB block, byte initialValue)
			throws IOException, MemoryBlockException {
		JavaMemBlockStructureOracle.INSTANCE.initializeBlock(block, initialValue);
	}

	@Override
	public void join(MemoryBlockDB block, MemoryBlockDB other)
			throws IOException, MemoryBlockException {
		JavaMemBlockStructureOracle.INSTANCE.join(block, other);
	}

	@Override
	public void uninitializeBlock(MemoryBlockDB block) throws IOException, MemoryBlockException {
		JavaMemBlockStructureOracle.INSTANCE.uninitializeBlock(block);
	}
}
