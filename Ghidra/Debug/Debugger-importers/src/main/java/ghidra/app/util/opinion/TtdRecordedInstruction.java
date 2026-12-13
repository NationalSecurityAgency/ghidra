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
package ghidra.app.util.opinion;

import static ghidra.app.util.opinion.TtdExecutionPacketReader.*;

import java.math.BigInteger;
import java.util.*;

import ghidra.app.util.PseudoDisassemblerContext;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.util.ProgramContextImpl;

/** Disassembles a recorded RIP using code packets at the same counter; never follows branches. */
final class TtdRecordedInstruction {
	private static final int MAX_INSTRUCTION_BYTES = 15;

	record Decoded(byte[] bytes, String text, String flowType, long[] packetOffsets) {}

	private TtdRecordedInstruction() {
	}

	static Decoded decode(Language language, long rip,
			List<TtdExecutionPacketReader.MajorPacket> packets) {
		// The context fields below describe only the observed Windows x64 profile.
		TtdX64RecordedEntryArchitecture.requireSupportedLanguage(language);
		var window = new CodeWindow(rip);
		for (var packet : packets) {
			if (!window.add(packet)) {
				return null;
			}
		}
		return window.decode(language);
	}

	private static final class CodeWindow {
		private final long rip;
		private final byte[] bytes = new byte[MAX_INSTRUCTION_BYTES];
		private final boolean[] present = new boolean[MAX_INSTRUCTION_BYTES];
		private final long[] sources = new long[MAX_INSTRUCTION_BYTES];

		CodeWindow(long rip) {
			this.rip = rip;
		}

		boolean add(TtdExecutionPacketReader.MajorPacket packet) {
			if (packet.type() != TYPE_CODE_CACHE || packet.subType() != 0 ||
				packet.bytes().length != CACHE_PACKET_SIZE ||
				packet.guestAddress() == null) {
				return true; // Non-code packets cannot contribute instruction bytes.
			}
			for (int i = 0; i < CACHE_LINE_SIZE; i++) {
				long delta = packet.guestAddress() + i - rip;
				if (delta < 0 || delta >= bytes.length) {
					continue;
				}
				int at = (int) delta;
				byte value = packet.bytes()[CACHE_BYTES_OFFSET + i];
				if (present[at] && bytes[at] != value) {
					return false;
				}
				present[at] = true;
				bytes[at] = value;
				sources[at] = packet.fileOffset();
			}
			return true;
		}

		Decoded decode(Language language) {
			int available = 0;
			while (available < present.length && present[available]) {
				available++;
			}
			if (available == 0) {
				return null;
			}
			try {
				var space = language.getAddressFactory().getDefaultAddressSpace();
				var defaults = new ProgramContextImpl(language);
				for (var field : Map.of("longMode", 1, "addrsize", 2, "opsize", 1).entrySet()) {
					defaults.setDefaultValue(new RegisterValue(language.getRegister(field.getKey()),
						BigInteger.valueOf(field.getValue())), space.getMinAddress(),
						space.getMaxAddress());
				}
				var context = new PseudoDisassemblerContext(defaults);
				var address = space.getAddress(rip);
				context.flowStart(address);
				var buffer = new ByteMemBufferImpl(address, Arrays.copyOf(bytes, available), false);
				var prototype = language.parse(buffer, context, false);
				int length = prototype.getLength();
				if (length <= 0 || length > available) {
					return null;
				}
				var instruction = new PseudoInstruction(language.getAddressFactory(), address,
					prototype, buffer, context);
				return new Decoded(Arrays.copyOf(bytes, length), instruction.toString(),
					instruction.getFlowType().toString(),
					Arrays.stream(sources, 0, length).distinct().toArray());
			}
			catch (Exception e) {
				// Missing or unsupported bytes must not be replaced with a guessed instruction.
				return null;
			}
		}
	}
}
