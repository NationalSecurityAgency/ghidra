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
package ghidra.program.model.pcode;

import java.util.*;

import ghidra.pcode.utils.Utils;
import ghidra.program.model.address.*;

/**
 * Definitions and uses describe SSA values. Reads and writes require a LOAD or STORE.
 * @param symbol the referenced symbol
 * @param op the operation containing the reference
 * @param type the role of the reference
 * @param varnode SSA value, displacement constant, or memory address operand
 * @param offset byte offset into the symbol, or -1 if unknown
 * @param size number of bytes accessed, or zero for an address reference
 */
public record HighSymbolReference(HighSymbol symbol, PcodeOpAST op, Type type, Varnode varnode,
		int offset, int size) {

	public enum Type {
		DEFINITION, USE, ADDRESS, READ, WRITE
	}

	private record Target(HighSymbol symbol, int offset, AddressSpace space) {
	}

	/**
	 * Unannotated stack addresses require a unique function-wide mapping.
	 * @param function the decompiled function
	 * @return local and global references in sequence number order
	 */
	public static List<HighSymbolReference> getReferences(HighFunction function) {
		List<HighSymbolReference> result = new ArrayList<>();
		Map<Varnode, Target> targets = findTargets(function);
		var iter = function.getPcodeOps();
		while (iter.hasNext()) {
			PcodeOpAST op = iter.next();
			addValue(result, op, op.getOutput(), -1);
			int opcode = op.getOpcode();
			Target address = opcode == PcodeOp.PTRSUB || opcode == PcodeOp.PTRADD
					? targets.get(op.getOutput())
					: null;
			for (int i = 0; i < op.getNumInputs(); i++) {
				Varnode input = op.getInput(i);
				if (i == 1 && address != null) {
					result.add(new HighSymbolReference(address.symbol(), op, Type.ADDRESS, input,
						address.offset(), 0));
				}
				else {
					addValue(result, op, input, i);
				}
			}
			if (opcode == PcodeOp.LOAD || opcode == PcodeOp.STORE) {
				Varnode pointer = op.getInput(1);
				Target target = targets.get(pointer);
				if (target == null || target.offset() < 0 ||
					!op.getInput(0).isConstant() ||
					op.getInput(0).getOffset() != target.space().getSpaceID()) {
					continue;
				}
				boolean read = opcode == PcodeOp.LOAD;
				int size = (read ? op.getOutput() : op.getInput(2)).getSize();
				if (size > 0 && size <= target.symbol().getSize() - target.offset()) {
					result.add(new HighSymbolReference(target.symbol(), op, read ? Type.READ : Type.WRITE,
						pointer, target.offset(), size));
				}
			}
		}
		return result;
	}

	private static HighSymbol getSymbol(Varnode vn) {
		return vn == null || vn.getHigh() == null ? null : vn.getHigh().getSymbol();
	}

	private static void addValue(List<HighSymbolReference> result, PcodeOpAST op, Varnode vn,
			int slot) {
		HighSymbol symbol = getSymbol(vn);
		if (symbol != null && (slot < 0 || op.getSlot(vn) == slot)) {
			Type type = slot < 0 ? Type.DEFINITION : Type.USE;
			int offset = vn.getHigh().getOffset();
			if (offset == -1 && symbol.entryList != null && vn.getSize() == symbol.getSize()) {
				offset = 0;
			}
			result.add(new HighSymbolReference(symbol, op, type, vn, offset, vn.getSize()));
		}
	}

	private static AddressSet getStackOverlaps(HighFunction function) {
		AddressSet seen = new AddressSet();
		AddressSet overlaps = new AddressSet();
		var symbols = function.getLocalSymbolMap().getSymbols();
		while (symbols.hasNext()) {
			HighSymbol symbol = symbols.next();
			if (symbol.entryList == null) {
				continue;
			}
			for (SymbolEntry entry : symbol.entryList) {
				if (!(entry instanceof MappedEntry)) {
					continue;
				}
				for (Varnode piece : entry.getStorage().getVarnodes()) {
					Address start = piece.getAddress();
					if (!start.isStackAddress()) {
						continue;
					}
					Address end = start.add(piece.getSize() - 1);
					overlaps.add(seen.intersectRange(start, end));
					seen.add(start, end);
				}
			}
		}
		return overlaps;
	}

	private static Target getTarget(HighFunction function, PcodeOp op, AddressSet overlaps) {
		Varnode base = op.getInput(0);
		Varnode offset = op.getInput(1);
		if (base == null || offset == null || !offset.isConstant() ||
			base.getSize() != op.getOutput().getSize() || offset.getSize() != base.getSize() ||
			base.getSize() > Long.BYTES) {
			return null;
		}
		HighSymbol symbol = getSymbol(offset);
		boolean inferred = symbol == null;
		AddressSpace space;
		if (base.isRegister() && base.isInput()) {
			var sp = function.getCompilerSpec().getStackPointer();
			if (sp == null || !base.getAddress().equals(sp.getAddress())) {
				return null;
			}
			space = function.getCompilerSpec().getStackBaseSpace();
		}
		else if (base.isConstant() && base.getOffset() == 0 && !inferred) {
			space = function.getAddressFactory().getDefaultAddressSpace();
		}
		else {
			return null;
		}
		if (space == null || space.isOverlaySpace() || space.getSize() != base.getSize() * 8 ||
			(offset.getOffset() & ~Utils.calc_mask(offset.getSize())) != 0) {
			return null;
		}
		Address address =
			HighFunctionDBUtil.getSpacebaseReferenceAddress(function.getAddressFactory(), op);
		if (address == null) {
			return null;
		}
		if (inferred) {
			symbol = function.getMappedSymbol(address, null);
		}
		if (symbol == null || symbol.entryList == null ||
			!(symbol.getFirstWholeMap() instanceof MappedEntry)) {
			return null;
		}
		var storage = symbol.getStorage();
		if (storage == null || storage.isCompoundStorage() ||
			!(storage.isStackStorage() || storage.isMemoryStorage())) {
			return null;
		}
		Address start = storage.getFirstVarnode().getAddress();
		if (!address.getAddressSpace().equals(start.getAddressSpace()) ||
			!start.getAddressSpace().isValidRange(start.getOffset(), storage.size())) {
			return null;
		}
		if (space.getAddressableUnitSize() != 1 || symbol.entryList.length != 1 ||
			symbol.getPCAddress() != null) {
			return inferred ? null : new Target(symbol, -1, space);
		}
		if (inferred && (!address.equals(start) ||
			overlaps.intersects(start, start.add(storage.size() - 1)))) {
			return null;
		}
		long delta = address.subtract(start);
		return delta >= 0 && delta < storage.size() ? new Target(symbol, (int) delta, space) : null;
	}

	private static Map<Varnode, Target> findTargets(HighFunction function) {
		Map<Varnode, Target> targets = new IdentityHashMap<>();
		AddressSet overlaps = null;
		var iter = function.getPcodeOps();
		while (iter.hasNext()) {
			PcodeOp op = iter.next();
			if (op.getOpcode() != PcodeOp.PTRSUB || op.getOutput() == null) {
				continue;
			}
			Varnode base = op.getInput(0);
			if (overlaps == null && base != null && base.isRegister() &&
				getSymbol(op.getInput(1)) == null) {
				overlaps = getStackOverlaps(function);
			}
			Target target = getTarget(function, op, overlaps);
			if (target != null) {
				targets.put(op.getOutput(), target);
			}
		}
		Deque<Varnode> pending = new ArrayDeque<>(targets.keySet());
		while (!pending.isEmpty()) {
			Varnode pointer = pending.remove();
			Target target = targets.get(pointer);
			if (target.offset() < 0) {
				continue;
			}
			var uses = pointer.getDescendants();
			while (uses.hasNext()) {
				PcodeOp op = uses.next();
				Varnode out = op.getOutput();
				if (out == null || out.getSize() != pointer.getSize() || targets.containsKey(out)) {
					continue;
				}
				Target next = follow(target, op, targets);
				if (next != null) {
					targets.put(out, next);
					pending.add(out);
				}
			}
		}
		return targets;
	}

	private static Target follow(Target target, PcodeOp op, Map<Varnode, Target> targets) {
		int opcode = op.getOpcode();
		if (opcode == PcodeOp.COPY || opcode == PcodeOp.CAST) {
			return target;
		}
		if (opcode == PcodeOp.MULTIEQUAL) {
			for (int i = 0; i < op.getNumInputs(); i++) {
				if (!target.equals(targets.get(op.getInput(i)))) {
					return null;
				}
			}
			return target;
		}
		if (opcode != PcodeOp.PTRADD && opcode != PcodeOp.PTRSUB && opcode != PcodeOp.INT_ADD) {
			return null;
		}
		Varnode index = op.getInput(1);
		if (opcode == PcodeOp.INT_ADD && op.getInput(0).isConstant()) {
			index = op.getInput(0);
		}
		if (!index.isConstant() || index.getSize() <= 0 || index.getSize() > op.getOutput().getSize()) {
			return null;
		}
		long scale = 1;
		if (opcode == PcodeOp.PTRADD) {
			Varnode stride = op.getInput(2);
			if (!stride.isConstant() || stride.getSize() <= 0 || stride.getSize() > Long.BYTES) {
				return null;
			}
			scale = stride.getOffset() & Utils.calc_mask(stride.getSize());
		}
		long displacement = Utils.sign_extend(index.getOffset(), index.getSize(), Long.BYTES);
		int offset = target.offset();
		if (scale <= 0 || displacement < -offset / scale ||
			displacement > (target.symbol().getSize() - 1 - offset) / scale) {
			return null;
		}
		return new Target(target.symbol(), offset + (int) (displacement * scale), target.space());
	}
}
