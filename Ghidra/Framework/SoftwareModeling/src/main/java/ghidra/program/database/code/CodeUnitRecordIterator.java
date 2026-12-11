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
package ghidra.program.database.code;

import java.util.Iterator;
import java.util.List;

import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;

/**
 * Combines an Instruction iterator and Data iterator into a code unit iterator
 */

class CodeUnitRecordIterator implements CodeUnitIterator {
	private CodeManager codeMgr;
	private InstructionIterator instIt;
	private DataIterator dataIt;
	private AddressIterator addrIt;
	private boolean forward;

	private Address nextAddr;
	private Instruction nextInst;
	private Data nextData;
	private CodeUnit nextCu;

	// DA126 merged path (forward only): the kernel's merged start rows
	// replace the two defined-stream iterators. Address-set membership
	// still comes from addrIt below, and objects (hence extents) still
	// come from the cache, so the walk in findNextMerged replays the
	// legacy contains/undefined semantics over the merged heads.
	private final List<NativeCodeAdapter.MergedRow> mergedRows;
	private int mergedIndex;

	/**
	 * Constructs a new CodeUnitRecordIterator
	 * @param codeMgr the code manager
	 * @param instIt the instruction iterator
	 * @param dataIt the data iterator
	 * @param set the address set (required)
	 * @param forward the iterator direction
	 */
	CodeUnitRecordIterator(CodeManager codeMgr, InstructionIterator instIt, DataIterator dataIt,
			AddressSetView set, boolean forward) {
		this.codeMgr = codeMgr;
		this.instIt = instIt;
		this.dataIt = dataIt;
		this.forward = forward;
		this.mergedRows = null;
		addrIt = set.getAddresses(forward);
		nextAddr = addrIt.next();
		nextData = dataIt.next();
		nextInst = instIt.next();

	}

	/**
	 * Constructs a merged-rows iterator (DA126, forward only): the defined
	 * streams come from the native merge (single ordering in the kernel),
	 * while address-set membership and object construction stay Java.
	 * @param codeMgr the code manager
	 * @param mergedRows key-sorted merged start rows covering the set range
	 * @param set the address set (required)
	 */
	CodeUnitRecordIterator(CodeManager codeMgr, List<NativeCodeAdapter.MergedRow> mergedRows,
			AddressSetView set) {
		this.codeMgr = codeMgr;
		this.forward = true;
		this.mergedRows = mergedRows;
		this.mergedIndex = 0;
		addrIt = set.getAddresses(true);
		nextAddr = addrIt.next();
	}

	@Override
	public void remove() {
		throw new UnsupportedOperationException();
	}

	@Override
	public boolean hasNext() {
		if (nextCu == null) {
			findNext();
		}
		return nextCu != null;
	}

	@Override
	public CodeUnit next() {
		if (hasNext()) {
			CodeUnit ret = nextCu;
			nextCu = null;
			return ret;
		}
		return null;
	}

	private void findNext() {
		if (mergedRows != null) {
			findNextMerged();
			return;
		}
		while (nextAddr != null && nextCu == null) {
			CodeUnit nextDefined = null;

			if (nextInst == null) {
				nextDefined = nextData;
			}
			else if (nextData == null) {
				nextDefined = nextInst;
			}
			else {
				int c = nextInst.getMinAddress().compareTo(nextData.getMinAddress());
				c = forward ? c : -c;
				nextDefined = (c < 0) ? (CodeUnit) nextInst : (CodeUnit) nextData;
			}
			if (nextDefined != null && !nextDefined.contains(nextAddr)) {
				nextDefined = null;
			}
			if (nextDefined != null) {
				if (nextDefined == nextInst) {
					nextInst = instIt.next();
				}
				else {
					nextData = dataIt.next();
				}
			}
			else {
				nextDefined = codeMgr.getUndefinedAt(nextAddr);
			}
			nextAddr = getNextAddr(nextAddr, nextDefined);
			nextCu = nextDefined;
		}
	}

	/**
	 * The merged-rows walk (DA126): a replay of the legacy findNext loop
	 * with the merged head row in place of the inst/data head merge.
	 * Memory rows name segment starts only; set membership still comes
	 * from addrIt, so they never emit a unit here. A row whose object has
	 * vanished from the cache is skipped and the peek retries, mirroring
	 * an iterator that already moved past it. The contains rule (do not
	 * advance the head on a miss) and the cached-undefined fallback are
	 * byte-for-byte the legacy semantics.
	 */
	private void findNextMerged() {
		while (nextAddr != null && nextCu == null) {
			CodeUnit nextDefined = null;
			while (mergedIndex < mergedRows.size()) {
				NativeCodeAdapter.MergedRow row = mergedRows.get(mergedIndex);
				if (row.kind() == NativeCodeAdapter.MERGE_KIND_MEMORY) {
					mergedIndex++;
					continue;
				}
				Address rowAddr = codeMgr.getAddressMap().decodeAddress(row.key());
				nextDefined = row.kind() == NativeCodeAdapter.MERGE_KIND_INST
						? codeMgr.getInstructionAt(rowAddr)
						: codeMgr.getDataAt(rowAddr);
				if (nextDefined == null) {
					mergedIndex++; // raced deletion: peek the next row instead
					continue;
				}
				break;
			}
			if (nextDefined != null && !nextDefined.contains(nextAddr)) {
				nextDefined = null;
			}
			if (nextDefined != null) {
				mergedIndex++;
			}
			else {
				nextDefined = codeMgr.getUndefinedAt(nextAddr);
			}
			nextAddr = getNextAddr(nextAddr, nextDefined);
			nextCu = nextDefined;
		}
	}

	private Address getNextAddr(Address addr, CodeUnit cu) {
		if (cu == null) {
			return addrIt.next();
		}
		if (forward) {
			Address end = cu.getMaxAddress();
			while (addr != null && addr.compareTo(end) <= 0) {
				addr = addrIt.next();
			}
		}
		else {
			Address start = cu.getMinAddress();
			while (addr != null && addr.compareTo(start) >= 0) {
				addr = addrIt.next();
			}
		}
		return addr;
	}

	@Override
	public Iterator<CodeUnit> iterator() {
		return this;
	}

}
