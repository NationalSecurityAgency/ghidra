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
package ghidra.app.plugin.processors.sleigh;

import java.util.ArrayList;
import java.util.List;

import ghidra.app.plugin.processors.sleigh.FfiDisassemblerBackend.FfiDecodedResult;
import ghidra.app.plugin.processors.sleigh.FfiDisassemblerBackend.FfiPcodeOp;
import ghidra.app.plugin.processors.sleigh.FfiDisassemblerBackend.FfiVarnode;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.InstructionContext;
import ghidra.program.model.lang.ProcessorContextView;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOverride;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;

/**
 * N1 stage-1 FFI-backed prototype.
 *
 * <p>Constructed with the exact same Java constructor and {@code cacheInfo()} call
 * as the pure-Java path (so hashCode/equals and instructProtoMap keys stay
 * identical), then overrides the native-owned getters with the decoded
 * {@link FfiDecodedResult} values. Operand rendering remains Java.</p>
 */
public class FfiBackedInstructionPrototype extends SleighInstructionPrototype {

	private static final Address[] EMPTY_FLOWS = new Address[0];

	private final FfiDecodedResult nativeResult;
	private final int nativeLength;
	private final String nativeMnemonic;
	private final FlowType nativeFlowType;
	private final Address[] nativeFlows;
	private final PcodeOp[] nativePcode;

	public FfiBackedInstructionPrototype(SleighLanguage lang, MemBuffer buf,
			ProcessorContextView context, ContextCache cache, boolean inDelaySlot,
			SleighDebugLogger debug, FfiDecodedResult nativeResult)
			throws UnknownInstructionException, MemoryAccessException {
		super(lang, buf, context, cache, inDelaySlot, debug);
		this.nativeResult = nativeResult;
		this.nativeLength = nativeResult.length;
		// The native mnemonic field carries the full printAssembly() text (e.g.
		// "MOV EBX,ECX"). The listing face exposes only the first whitespace
		// delimited token (e.g. "MOV") so it matches Java getMnemonicString()
		// semantics; operand formatting stays in the Java display path.
		String nativeAssembly = nativeResult.mnemonic;
		this.nativeMnemonic =
			(nativeAssembly == null) ? null : nativeAssembly.trim().split("\\s+")[0];
		this.nativeFlowType = mapFlowType(nativeResult.flowType);
		this.nativeFlows = mapFlows(nativeResult, lang, buf);
		this.nativePcode = mapPcode(nativeResult.pcode, buf.getAddress(), lang);
	}

	/** The native result that drives this prototype's overridden getters. */
	public FfiDecodedResult getNativeResult() {
		return nativeResult;
	}

	@Override
	public int getLength() {
		return nativeLength;
	}

	@Override
	public String getMnemonic(InstructionContext context) {
		return nativeMnemonic;
	}

	@Override
	public FlowType getFlowType(InstructionContext context) {
		return nativeFlowType;
	}

	@Override
	public Address[] getFlows(InstructionContext context) {
		return nativeFlows;
	}

	/**
	 * Return the native p-code array converted in the constructor.
	 * {@link PcodeOverride} is ignored in stage 2; Java slicing/override remains
	 * a later-stage concern.
	 */
	@Override
	public PcodeOp[] getPcode(InstructionContext context, PcodeOverride override) {
		return nativePcode;
	}

	/**
	 * Map the native flow_type byte (DA12: RefType byte value) back to a FlowType
	 * constant. Unknown values fall back to RefType.INVALID so a bad native value
	 * is visible instead of silently treated as fall-through.
	 */
	private static FlowType mapFlowType(int value) {
		return switch (value) {
			case 0 -> RefType.FALL_THROUGH;
			case 1 -> RefType.UNCONDITIONAL_JUMP;
			case 2 -> RefType.CONDITIONAL_JUMP;
			case 3 -> RefType.UNCONDITIONAL_CALL;
			case 4 -> RefType.CONDITIONAL_CALL;
			case 5 -> RefType.TERMINATOR;
			case 6 -> RefType.COMPUTED_JUMP;
			case 7 -> RefType.COMPUTED_CALL_TERMINATOR;
			case 8 -> RefType.COMPUTED_CALL;
			case 9 -> RefType.CONDITIONAL_TERMINATOR;
			case 10 -> RefType.CALL_TERMINATOR;
			case 11 -> RefType.CONDITIONAL_CALL_TERMINATOR;
			case 12 -> RefType.CONDITIONAL_COMPUTED_CALL;
			case 13 -> RefType.CONDITIONAL_COMPUTED_JUMP;
			case 14 -> RefType.JUMP_TERMINATOR;
			default -> RefType.INVALID;
		};
	}

	/**
	 * Native flows are absolute offsets in the instruction's address space.
	 * Build Address values via the language's AddressFactory (the same factory
	 * used by super's Java getFlows path).
	 */
	private static Address[] mapFlows(FfiDecodedResult r, SleighLanguage lang, MemBuffer buf) {
		List<Long> flows = r.flows;
		if (flows == null || flows.isEmpty()) {
			return EMPTY_FLOWS;
		}
		AddressSpace space = buf.getAddress().getAddressSpace();
		Address[] result = new Address[flows.size()];
		for (int i = 0; i < flows.size(); i++) {
			result[i] = space.getAddress(flows.get(i));
		}
		return result;
	}

	/**
	 * Convert the flat native p-code ops into Ghidra PcodeOp objects. Sequence
	 * order is the list index i (not seqOffset/seqIndex). Conversion failures
	 * propagate out of the constructor so SleighLanguage.parse's catch(Throwable)
	 * falls back to the Java prototype without polluting the cache.
	 */
	private static PcodeOp[] mapPcode(List<FfiPcodeOp> ops, Address instrAddr,
			SleighLanguage lang) {
		if (ops == null || ops.isEmpty()) {
			return new PcodeOp[0];
		}
		AddressSpace defaultSpace = lang.getDefaultSpace();
		AddressSpace constSpace = lang.getAddressFactory().getConstantSpace();
		AddressSpace uniqueSpace = lang.getAddressFactory().getUniqueSpace();
		AddressSpace registerSpace = lang.getAddressFactory().getRegisterSpace();
		PcodeOp[] result = new PcodeOp[ops.size()];
		for (int i = 0; i < ops.size(); i++) {
			FfiPcodeOp op = ops.get(i);
			Varnode outvn = null;
			if (op.output != null) {
				outvn = new Varnode(mapSpace(op.output.spaceId, defaultSpace,
					constSpace, uniqueSpace, registerSpace).getAddress(op.output.offset),
					op.output.size);
			}
			Varnode[] invn = new Varnode[op.inputs == null ? 0 : op.inputs.size()];
			for (int j = 0; j < invn.length; j++) {
				FfiVarnode v = op.inputs.get(j);
				invn[j] = new Varnode(mapSpace(v.spaceId, defaultSpace,
					constSpace, uniqueSpace, registerSpace).getAddress(v.offset), v.size);
			}
			result[i] = new PcodeOp(instrAddr, i, op.opcode, invn, outvn);
		}
		return result;
	}

	private static AddressSpace mapSpace(int spaceId, AddressSpace defaultSpace,
			AddressSpace constSpace, AddressSpace uniqueSpace,
			AddressSpace registerSpace) {
		switch (spaceId) {
			case 0:
				return constSpace;
			case 2:
				return uniqueSpace;
			case 4:
				return registerSpace;
			case 1:
			case 3:
				return defaultSpace;
			default:
				throw new IllegalArgumentException("Unsupported native p-code spaceId: " + spaceId);
		}
	}
}
