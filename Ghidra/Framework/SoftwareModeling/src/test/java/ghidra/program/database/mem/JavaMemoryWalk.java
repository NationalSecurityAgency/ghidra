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
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;

/**
 * T1 LS-1 C7: the Java walk over the sub-block objects, moved out of the product tree. The
 * product has no Java read or write fallback any more — a kernel refusal is an explicit failure —
 * so the original walks live here and a comparison test invokes them directly to produce the
 * Java answer for the same rows.
 * <p>
 * The walks are the ones the shell used before C7: the cross-block read loop of
 * {@code MemoryMapDB.getBytes}, the two-pass cross-block write loop of
 * {@code MemoryMapDB.setBytes}, and the per-sub-block single-byte/per-range writes of
 * {@code MemoryBlockDB}. Nothing in {@code src/main} may reference this class (C7 Scope-A gate).
 */
final class JavaMemoryWalk {

	static final JavaMemoryWalk INSTANCE = new JavaMemoryWalk();

	private JavaMemoryWalk() {
	}

	/**
	 * The historical cross-block read loop: block by block from {@code addr}, stopping at the
	 * first block that is not initialized or mapped.
	 * 
	 * @param mem the map to walk
	 * @param addr first address to read
	 * @param dest destination array
	 * @param dIndex destination offset
	 * @param size requested byte count
	 * @return the number of bytes read
	 * @throws MemoryAccessException when nothing could be read
	 */
	public int getBytes(MemoryMapDB mem, Address addr, byte[] dest, int dIndex, int size)
			throws MemoryAccessException {
		int numRead = 0;
		long lastRead = 0;
		while (numRead < size) {
			try {
				addr = addr.addNoWrap(lastRead);
				MemoryBlock block = mem.getBlock(addr);
				if (block == null) {
					break;
				}
				if (block.isInitialized() || block.isMapped()) {
					lastRead = readBlock((MemoryBlockDB) block,
						addr.subtract(block.getStart()), dest, numRead + dIndex, size - numRead);
				}
				else {
					break;
				}
				numRead += lastRead;
			}
			catch (AddressOverflowException e) {
				break;
			}
		}
		if (numRead == 0 && size > 0) {
			throw new MemoryAccessException("Unable to read bytes at " + addr.toString(true));
		}
		return numRead;
	}

	/**
	 * The historical two-pass cross-block write loop: the first pass proves the whole range
	 * exists before any byte is stored, the second stores block by block.
	 * 
	 * @param mem the map to walk
	 * @param address first address to write
	 * @param source source array
	 * @param sIndex source offset
	 * @param size requested byte count
	 * @throws MemoryAccessException when the range does not exist in memory
	 */
	public void setBytes(MemoryMapDB mem, Address address, byte[] source, int sIndex, int size)
			throws MemoryAccessException {
		Address addr = address;
		int n = size;
		while (n > 0) {
			MemoryBlock block = mem.getBlock(addr);
			if (block == null) {
				throw new MemoryAccessException(
					"Address " + addr.toString(true) + " does not exist in memory");
			}
			long advanced = block.getSize() - addr.subtract(block.getStart());
			if (advanced >= n) {
				break;
			}
			n -= advanced;
			try {
				addr = block.getEnd().addNoWrap(1);
			}
			catch (AddressOverflowException e) {
				throw new MemoryAccessException("Attempted to write beyond address space");
			}
		}

		addr = address;
		n = size;
		int offset = sIndex;
		while (n > 0) {
			MemoryBlock block = mem.getBlock(addr);
			int cnt = putBytes((MemoryBlockDB) block, addr.subtract(block.getStart()), source,
				offset, n);
			offset += cnt;
			n -= cnt;
			if (n <= 0) {
				break;
			}
			addr = block.getEnd().add(1);
		}
	}

	/**
	 * The historical sub-block read loop of {@code MemoryBlockDB.getBytes(long,byte[],int,int)}.
	 * 
	 * @param block the block to read
	 * @param offset offset within the block
	 * @param b destination array
	 * @param off destination offset
	 * @param len requested length (already clamped to the block)
	 * @return the number of bytes read
	 * @throws MemoryAccessException when a sub-block refuses the read
	 */
	public int readBlock(MemoryBlockDB block, long offset, byte[] b, int off, int len)
			throws MemoryAccessException {
		// The product's entry checks, mirrored so the oracle answers the same way: the destination
		// must hold off+len bytes and the offset must be inside the block
		// (MemoryBlockDB.getBytes(long,...)).
		if (off < 0 || off + len > b.length) {
			throw new IndexOutOfBoundsException();
		}
		if (offset < 0 || offset >= block.getSize()) {
			throw new IndexOutOfBoundsException();
		}
		// the product clamps the request at the block end before walking the sub-blocks
		len = (int) Math.min(len, block.getSize() - offset);
		if (len == 0) {
			return 0;
		}
		int totalCopied = 0;
		try {
			while (totalCopied < len) {
				SubMemoryBlock subBlock = subBlockAt(block, offset + totalCopied);
				totalCopied += subBlock.getBytes(offset + totalCopied, b, off + totalCopied,
					len - totalCopied);
			}
		}
		catch (IOException e) {
			throw new MemoryAccessException("Unable to read block " + block.getName(), e);
		}
		return totalCopied;
	}

	/**
	 * The historical single-byte write through the sub-block that contains the offset.
	 * 
	 * @param block the block to write
	 * @param offset offset within the block
	 * @param value the byte to store
	 * @throws MemoryAccessException when the sub-block refuses the write
	 */
	public void putByte(MemoryBlockDB block, long offset, byte value) throws MemoryAccessException {
		SubMemoryBlock subBlock = subBlockAt(block, offset);
		try {
			subBlock.putByte(offset, value);
		}
		catch (IOException e) {
			throw new MemoryAccessException("Unable to write block " + block.getName(), e);
		}
	}

	/**
	 * The historical per-sub-block write loop of {@code MemoryBlockDB.putBytes}.
	 * 
	 * @param block the block to write
	 * @param offset offset within the block
	 * @param b source array
	 * @param off source offset
	 * @param len requested length (already clamped to the block)
	 * @return the number of bytes stored
	 * @throws MemoryAccessException when a sub-block refuses the write
	 */
	public int putBytes(MemoryBlockDB block, long offset, byte[] b, int off, int len)
			throws MemoryAccessException {
		int totalCopied = 0;
		try {
			while (totalCopied < len) {
				SubMemoryBlock subBlock = subBlockAt(block, offset + totalCopied);
				totalCopied += subBlock.putBytes(offset + totalCopied, b, off + totalCopied,
					len - totalCopied);
			}
		}
		catch (IOException e) {
			throw new MemoryAccessException("Unable to write block " + block.getName(), e);
		}
		return totalCopied;
	}

	private static SubMemoryBlock subBlockAt(MemoryBlockDB block, long offset) {
		for (SubMemoryBlock subBlock : block.getStructureSubBlocks()) {
			if (subBlock.contains(offset)) {
				return subBlock;
			}
		}
		throw new IllegalArgumentException(
			"offset " + offset + " not in block " + block.getName());
	}
}
