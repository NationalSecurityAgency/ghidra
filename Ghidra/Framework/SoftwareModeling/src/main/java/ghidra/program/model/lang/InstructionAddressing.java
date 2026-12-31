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
package ghidra.program.model.lang;

import java.nio.ByteBuffer;

import ghidra.program.model.address.*;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.*;

public final class InstructionAddressing {
	public static final InstructionAddressing LINEAR = new InstructionAddressing();

	private final AddressSpace space;
	private final int mask;
	private final int maxLength;

	private InstructionAddressing() {
		space = null;
		mask = 0;
		maxLength = 0;
	}

	public InstructionAddressing(AddressSpace space, int bits, int maxLength) {
		if (bits <= 0 || bits >= Integer.SIZE - 1 || bits >= space.getSize() ||
			space.getAddressableUnitSize() != 1 || maxLength <= 0 || maxLength > (1 << bits)) {
			throw new IllegalArgumentException("Invalid instruction bank or maximum length");
		}
		this.space = space;
		this.mask = (1 << bits) - 1;
		this.maxLength = maxLength;
	}

	public boolean isBanked(Address start) {
		return space != null && space.equals(start.getAddressSpace());
	}

	private int pc(Address start) {
		return (int) start.getOffset() & mask;
	}

	private int displacement(Address start, int offset) {
		int low = pc(start);
		return ((low + offset) & mask) - low;
	}

	public Address advance(Address start, int offset) throws AddressOverflowException {
		return start.addNoWrap(isBanked(start) ? displacement(start, offset) : offset);
	}

	public int contiguousLength(Address start, int length) {
		return isBanked(start) ? Math.min(length, mask - pc(start) + 1) : length;
	}

	public AddressRange getWrappedRange(Address start, int length) {
		int remaining = length - contiguousLength(start, length);
		if (remaining <= 0) {
			return null;
		}
		Address base = bankStart(start);
		return new AddressRangeImpl(base, base.add(remaining - 1));
	}

	public Address bankStart(Address address) {
		return isBanked(address) ? address.subtract(pc(address)) : address;
	}

	public AddressRange getPossibleOwnerBank(Address start, Address end) {
		if (!isBanked(end)) {
			return null;
		}
		if (pc(start) >= maxLength - 1 &&
			(start.equals(end) || start.compareTo(bankStart(end)) >= 0)) {
			return null;
		}
		Address base = bankStart(end);
		return new AddressRangeImpl(base, base.add(mask));
	}

	public int readBytes(Memory memory, Address start, byte[] bytes, int offset)
			throws MemoryAccessException {
		if (!isBanked(start)) {
			return memory.getBytes(offset == 0 ? start : start.add(offset), bytes);
		}
		int count = 0;
		while (count < bytes.length) {
			Address at = start.add(displacement(start, offset + count));
			int length = contiguousLength(at, bytes.length - count);
			try {
				int read = memory.getBytes(at, bytes, count, length);
				count += read;
				if (read < length) {
					break;
				}
			}
			catch (MemoryAccessException e) {
				if (count == 0) {
					throw e;
				}
				break;
			}
		}
		return count;
	}

	public MemBuffer getInstructionBuffer(MemBuffer source) {
		if (space == null || !isBanked(source.getAddress()) || source instanceof Instruction ||
			source instanceof FetchBuffer || source instanceof ByteMemBufferImpl ||
			source.getMemory() == null) {
			return source;
		}
		return new FetchBuffer(source);
	}

	private final class FetchBuffer implements MemBufferMixin {
		private final MemBuffer source;

		FetchBuffer(MemBuffer source) {
			this.source = source;
		}

		@Override
		public Address getAddress() {
			return source.getAddress();
		}

		@Override
		public Memory getMemory() {
			return source.getMemory();
		}

		@Override
		public boolean isBigEndian() {
			return source.isBigEndian();
		}

		@Override
		public byte getByte(int offset) throws MemoryAccessException {
			return source.getByte(displacement(getAddress(), offset));
		}

		@Override
		public int getBytes(ByteBuffer buffer, int offset) {
			int count = 0;
			while (buffer.hasRemaining()) {
				try {
					buffer.put(getByte(offset + count));
					count++;
				}
				catch (MemoryAccessException e) {
					break;
				}
			}
			return count;
		}
	}
}
