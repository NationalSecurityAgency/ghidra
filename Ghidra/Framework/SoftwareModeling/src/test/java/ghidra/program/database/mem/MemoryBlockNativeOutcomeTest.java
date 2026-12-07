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

import static org.junit.Assert.*;

import org.junit.Test;

import db.NativeMemoryView;

/**
 * Tests the rule that decides what a kernel read result means
 * ({@link MemoryBlockDB#nativeOutcome(int, int)}).
 * <p>
 * The rule is the only defence against a kernel that reports a successful call while writing
 * fewer bytes than were requested: accepting such a result would hand the caller less than the
 * Java path guarantees. A real kernel is never asked for a short read in the integration tests,
 * so the rule is pinned directly here, without needing the native kernel at all.
 */
public class MemoryBlockNativeOutcomeTest {

	@Test
	public void testFullReadIsServed() {
		assertEquals(MemoryBlockDB.NATIVE_OUTCOME_SERVED, MemoryBlockDB.nativeOutcome(16, 16));
		assertEquals(MemoryBlockDB.NATIVE_OUTCOME_SERVED, MemoryBlockDB.nativeOutcome(1, 1));
	}

	@Test
	public void testShortReadIsAFault() {
		// the kernel wrote fewer bytes than were asked for, so nothing may be accepted and the
		// block has to be latched after one warning
		assertEquals(MemoryBlockDB.NATIVE_OUTCOME_FAULT, MemoryBlockDB.nativeOutcome(0, 16));
		assertEquals(MemoryBlockDB.NATIVE_OUTCOME_FAULT, MemoryBlockDB.nativeOutcome(15, 16));
	}

	@Test
	public void testExpectedGapIsNotAFault() {
		assertEquals(MemoryBlockDB.NATIVE_OUTCOME_GAP,
			MemoryBlockDB.nativeOutcome(NativeMemoryView.GN_MEM_NOT_IN_BLOCK, 16));
	}

	@Test
	public void testOtherNegativeCodesAreFaults() {
		assertEquals(MemoryBlockDB.NATIVE_OUTCOME_FAULT,
			MemoryBlockDB.nativeOutcome(NativeMemoryView.GN_MEM_UNAVAILABLE, 16));
		assertEquals(MemoryBlockDB.NATIVE_OUTCOME_FAULT,
			MemoryBlockDB.nativeOutcome(NativeMemoryView.GN_MEM_BAD_HANDLE, 16));
		assertEquals(MemoryBlockDB.NATIVE_OUTCOME_FAULT,
			MemoryBlockDB.nativeOutcome(NativeMemoryView.GN_MEM_ILLEGAL_ARG, 16));
	}

	@Test
	public void testOnlyTheExactLengthIsAccepted() {
		// a degraded "any non-negative count is fine" rule would call these two served
		assertNotEquals(MemoryBlockDB.NATIVE_OUTCOME_SERVED, MemoryBlockDB.nativeOutcome(0, 16));
		assertNotEquals(MemoryBlockDB.NATIVE_OUTCOME_SERVED, MemoryBlockDB.nativeOutcome(15, 16));
		// a short read is a fault, not the expected gap
		assertNotEquals(MemoryBlockDB.NATIVE_OUTCOME_GAP, MemoryBlockDB.nativeOutcome(15, 16));
		// an over-long report is a fault as well, never an accepted read
		assertEquals(MemoryBlockDB.NATIVE_OUTCOME_FAULT, MemoryBlockDB.nativeOutcome(17, 16));
	}
}
