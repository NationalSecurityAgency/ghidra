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
package ghidra.app.plugin.exceptionhandlers.gcc.structures.gccexcepttable;

import java.util.*;

import ghidra.app.plugin.exceptionhandlers.gcc.GccAnalysisUtils;
import ghidra.app.util.bin.LEB128Info;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * The chains of action records that the call sites of one LSDA refer to, as offsets into the
 * action table.
 * <p>
 * An LSDA does not store the length of its action table. The table ends after the last record
 * that a chain reaches, so the chains are read before {@link LSDAActionTable} creates any data.
 * Reading them does not change the program.
 * <p>
 * The C++ runtime decodes a record at any offset. {@link LSDAActionTable} decodes the table from
 * its start, one record after another, so a chain is accepted only if each of its offsets is the
 * start of a record in that sequence. A malformed chain does not affect the other call sites.
 */
class LSDAActionChains {

	/**
	 * Where one action record leads: the offset of the next record in its chain, which has no
	 * meaning for the last one, and the offset where the record itself ends.
	 */
	private record Link(boolean isLast, long next, long end) {}

	private final TaskMonitor monitor;
	private final Program program;
	private final Address tableAddress;

	private final Map<LSDACallSiteRecord, List<Integer>> chains = new HashMap<>();
	private final Map<LSDACallSiteRecord, String> errors = new LinkedHashMap<>();

	// the sequential decode advances only as far as the chains need
	private final Set<Long> recordStarts = new HashSet<>();
	private long decodedEnd = 0;

	/**
	 * Reads the chain of every call site that has an action.
	 * @param monitor task monitor to see if the user has cancelled analysis
	 * @param program the program containing the LSDA
	 * @param tableAddress the start of the action table
	 * @param callSites the call site records of the LSDA
	 * @throws CancelledException if the user cancelled
	 */
	LSDAActionChains(TaskMonitor monitor, Program program, Address tableAddress,
			List<LSDACallSiteRecord> callSites) throws CancelledException {
		this.monitor = monitor;
		this.program = program;
		this.tableAddress = tableAddress;

		for (LSDACallSiteRecord callSite : callSites) {
			if (callSite.getActionOffset() == LSDAActionRecord.NO_ACTION) {
				continue;
			}
			// call site records store 1 + the byte offset, as an unsigned value
			long offset = Integer.toUnsignedLong(callSite.getActionOffset()) - 1;
			try {
				chains.put(callSite, readChain(offset));
			}
			catch (MemoryAccessException | AddressOutOfBoundsException e) {
				errors.put(callSite, e.getMessage());
			}
		}
	}

	private List<Integer> readChain(long offset) throws MemoryAccessException, CancelledException {
		Set<Integer> chain = new LinkedHashSet<>();
		while (chain.add(checkRange(offset))) {
			Link link = readLink(offset);
			if (!isRecordStart(offset)) {
				throw new AddressOutOfBoundsException(
					"offset " + offset + " is not the start of an action record");
			}
			if (link.isLast()) {
				break;
			}
			offset = link.next();
		}
		return List.copyOf(chain);
	}

	private static int checkRange(long offset) {
		if (offset < 0 || offset > Integer.MAX_VALUE) {
			throw new AddressOutOfBoundsException("action record offset " + offset +
				" is before the action table or too far from its start");
		}
		return (int) offset;
	}

	private boolean isRecordStart(long offset) throws MemoryAccessException, CancelledException {
		while (decodedEnd <= offset) {
			long end = readLink(decodedEnd).end();
			recordStarts.add(decodedEnd);
			decodedEnd = end;
		}
		return recordStarts.contains(offset);
	}

	private Link readLink(long offset) throws MemoryAccessException, CancelledException {
		monitor.checkCancelled();
		long displacementOffset = offset + readSLEB128(offset).getLength();
		LEB128Info displacement = readSLEB128(displacementOffset);
		// the displacement is relative to its own field, not to the record
		return new Link(displacement.asLong() == 0, displacementOffset + displacement.asLong(),
			displacementOffset + displacement.getLength());
	}

	private LEB128Info readSLEB128(long offset) throws MemoryAccessException {
		return GccAnalysisUtils.readSLEB128Info(program, tableAddress.add(offset));
	}

	/**
	 * @return true if no call site has a valid chain
	 */
	boolean isEmpty() {
		return chains.isEmpty();
	}

	/**
	 * @return false if every chain is malformed, which leaves nothing to tell where the table ends
	 */
	boolean isTableEndKnown() {
		return errors.isEmpty() || !chains.isEmpty();
	}

	/**
	 * @return the largest record offset in any valid chain
	 */
	int getLastRecordOffset() {
		return chains.values().stream().flatMap(List::stream).max(Integer::compare).orElseThrow();
	}

	/**
	 * @param callSite a call site record
	 * @return the record offsets in chain order, or an empty list if there is no valid chain
	 */
	List<Integer> getRecordOffsets(LSDACallSiteRecord callSite) {
		return chains.getOrDefault(callSite, List.of());
	}

	/**
	 * @param callSite a call site record
	 * @return the reason why its chain is malformed, or null if it is not
	 */
	String getError(LSDACallSiteRecord callSite) {
		return errors.get(callSite);
	}

	/**
	 * Logs all malformed chains in one warning.
	 * @param lsdaAddress the start of the LSDA
	 */
	void logErrors(Address lsdaAddress) {
		if (errors.isEmpty()) {
			return;
		}
		StringBuilder message = new StringBuilder("LSDA @ " + lsdaAddress + ": the action " +
			"record chains of these call sites cannot be followed and get no catch types:");
		errors.forEach((callSite, reason) -> message.append(
			"\n  call site @ " + callSite.getCallSite().getMinAddress() + ": " + reason));
		Msg.warn(this, message.toString());
	}
}
