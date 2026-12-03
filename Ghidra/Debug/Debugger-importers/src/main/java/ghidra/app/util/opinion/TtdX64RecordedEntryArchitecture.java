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

import static ghidra.app.util.opinion.TtdExecutionPacketReader.REGISTER_DATA_PREFIX_SIZE;
import static ghidra.app.util.opinion.TtdThreadContextReader.*;

import java.io.IOException;
import java.math.BigInteger;
import java.util.*;

import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.program.model.lang.*;
import ghidra.util.LittleEndianDataConverter;

/**
 * The sole supported entry-replay architecture: the observed Windows x64 packet/register profile.
 * Selecting this contract does not identify an arbitrary recording's CPU: no recording-header CPU
 * discriminator is established. Packet layouts remain x64-specific, with no ARM fallback. See
 * ttd/packet-layouts.md for the observed register IDs and supported special-result envelope.
 */
final class TtdX64RecordedEntryArchitecture implements TtdRecordedEntryArchitecture {
	private static final LanguageID LANGUAGE_ID = new LanguageID("x86:LE:64:default");
	private static final int VECTOR_REGISTER_BYTES = 16;
	private static final int ZERO_ID_COUNT_OFFSET = 4;
	private static final int NONZERO_ID_COUNT_OFFSET = 5;
	private static final long FLAG_BIT_MASK = 1;
	private static final List<String> GPRS = List.of("RAX", "RBX", "RCX", "RDX", "RSI",
		"RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15");
	private final Language language;
	private final Register programCounter;
	private final Register stackPointer;

	/** Rejects other language profiles without reading inputs or creating a processor. */
	static void requireSupportedLanguage(Language language) {
		if (!LANGUAGE_ID.equals(language.getLanguageID())) {
			throw new IllegalArgumentException("TTD entry replay supports only " + LANGUAGE_ID);
		}
	}

	/** Binds the observed Windows x64 register profile. */
	TtdX64RecordedEntryArchitecture(Language language) {
		requireSupportedLanguage(language);
		this.language = language;
		programCounter = language.getProgramCounter();
		// Preserve the Language-only cursor API with the existing Windows compiler profile.
		try {
			stackPointer = language.getCompilerSpecByID(new CompilerSpecID("windows"))
					.getStackPointer();
		}
		catch (CompilerSpecNotFoundException e) {
			throw new IllegalArgumentException("TTD entry replay requires the Windows x64 profile",
				e);
		}
	}

	@Override
	public long getProgramCounter(Map<String, Long> values, long fallback) {
		return values.getOrDefault(programCounter.getName(), fallback);
	}

	@Override
	public long getStackPointer(Map<String, Long> values) {
		return values.get(stackPointer.getName());
	}

	@Override
	public long getFlags(Map<String, Long> values, long fallback) {
		return values.getOrDefault("RFLAGS", fallback);
	}

	@Override
	public void seedState(PcodeThread<byte[]> thread, Map<String, Long> values,
			Set<String> zeroVectors, long threadBase) throws IOException {
		applyValues(thread, values);
		for (String name : zeroVectors) {
			Register register = language.getRegister(name);
			if (register == null || register.getMinimumByteSize() != VECTOR_REGISTER_BYTES) {
				throw new IOException("x86-64 language lacks recorded vector register " + name);
			}
			thread.getState().setRegisterValue(new RegisterValue(register, BigInteger.ZERO));
		}
		Register gsOffset = language.getRegister("GS_OFFSET");
		if (gsOffset == null) {
			throw new IOException("x86-64 language lacks GS_OFFSET");
		}
		setValue(thread, gsOffset, threadBase);
	}

	@Override
	public Map<String, Long> readRegisters(PcodeThread<byte[]> thread, long pc, long flags) {
		Map<String, Long> registers = new LinkedHashMap<>();
		for (String name : GPRS) {
			byte[] value = thread.getState().getVar(language.getRegister(name), Reason.INSPECT);
			// Preserve the cursor's original pad/truncate-to-64-bit observation semantics.
			registers.put(name, LittleEndianDataConverter.INSTANCE.getValue(
				Arrays.copyOf(value, Long.BYTES), Long.BYTES));
		}
		registers.put(programCounter.getName(), pc);
		// Sleigh updates individual condition registers. Retain unmodeled entry flag bits.
		long stepFlags = flags;
		for (Map.Entry<String, Integer> bit : TtdThreadContextReader.FLAG_BITS.entrySet()) {
			byte[] value =
				thread.getState().getVar(language.getRegister(bit.getKey()), Reason.INSPECT);
			long flag = Byte.toUnsignedInt(value[0]) & FLAG_BIT_MASK;
			stepFlags =
				(stepFlags & ~(FLAG_BIT_MASK << bit.getValue())) | (flag << bit.getValue());
		}
		registers.put("RFLAGS", stepFlags);
		return registers;
	}

	@Override
	public Map<String, Long> decodeSpecial(TtdExecutionPacketReader.MajorPacket packet)
			throws IOException {
		byte[] bytes = packet.bytes();
		int length = packet.parameter();
		if (bytes.length < REGISTER_DATA_PREFIX_SIZE ||
			(long) REGISTER_DATA_PREFIX_SIZE + length > bytes.length || packet.subType() != 0) {
			return null;
		}
		int zero = Byte.toUnsignedInt(bytes[ZERO_ID_COUNT_OFFSET]);
		int nonzero = Byte.toUnsignedInt(bytes[NONZERO_ID_COUNT_OFFSET]);
		if (zero + nonzero > length) {
			return null;
		}
		TtdPageFileReader.RegisterDataCandidate data =
			new TtdPageFileReader.RegisterDataCandidate(packet.fileOffset(), 0,
				Arrays.copyOfRange(bytes, REGISTER_DATA_PREFIX_SIZE,
					REGISTER_DATA_PREFIX_SIZE + zero),
				Arrays.copyOfRange(bytes, REGISTER_DATA_PREFIX_SIZE + zero,
					REGISTER_DATA_PREFIX_SIZE + zero + nonzero),
				Arrays.copyOfRange(bytes, REGISTER_DATA_PREFIX_SIZE + zero + nonzero,
					REGISTER_DATA_PREFIX_SIZE + length));
		// Only core scalar changes and recorder-private 0x73 are supported by this narrow path.
		for (int i = REGISTER_DATA_PREFIX_SIZE; i < REGISTER_DATA_PREFIX_SIZE + zero +
			nonzero; i++) {
			int id = Byte.toUnsignedInt(bytes[i]);
			if (id != RECORDER_PRIVATE_ID && (id < FIRST_GPR_ID || id > RFLAGS_ID)) {
				return null;
			}
		}
		return TtdThreadContextReader.decodePartial(data);
	}

	@Override
	public String getSpecialKind(byte[] opcode, Map<String, Long> values,
			boolean completeSingleStep) {
		if (Arrays.equals(opcode, new byte[] { 0x0f, 5 }) && completeSingleStep) {
			return "SYSCALL";
		}
		if (Arrays.equals(opcode, new byte[] { 0x0f, (byte) 0xa2 }) &&
			values.keySet().equals(Set.of("RAX", "RBX", "RCX", "RDX"))) {
			return "CPUID";
		}
		return null;
	}

	@Override
	public void applyValues(PcodeThread<byte[]> thread, Map<String, Long> values) {
		// Omitted scalar fields retain their prior values as a replay hypothesis.
		for (Map.Entry<String, Long> value : values.entrySet()) {
			Register register = language.getRegister(
				value.getKey().equals("RFLAGS") ? "rflags" : value.getKey());
			if (register == null) {
				throw new IllegalStateException("Missing core register " + value.getKey());
			}
			setValue(thread, register, value.getValue());
		}
		if (values.containsKey("RFLAGS")) {
			for (Map.Entry<String, Integer> bit : TtdThreadContextReader.FLAG_BITS.entrySet()) {
				setValue(thread, language.getRegister(bit.getKey()),
					(values.get("RFLAGS") >>> bit.getValue()) & FLAG_BIT_MASK);
			}
		}
	}

	private void setValue(PcodeThread<byte[]> thread, Register register, long value) {
		thread.getState()
				.setRegisterValue(new RegisterValue(register,
					new BigInteger(Long.toUnsignedString(value))));
	}

	@Override
	public boolean isLockMarker(String opName) {
		return opName.equals("LOCK") || opName.equals("UNLOCK");
	}
}
