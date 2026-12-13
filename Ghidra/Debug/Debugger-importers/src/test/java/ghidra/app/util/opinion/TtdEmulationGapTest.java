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

import static org.junit.Assert.*;

import java.util.Map;

import org.junit.Test;

/** Checks omitted thread-local ticks independently of packed snapshot distances. */
public class TtdEmulationGapTest {
	@Test
	public void testCountsLocalTicksAcrossNonconsecutiveMajorsNotPackedKeys() {
		var spans = Map.of(10L, new TtdEmulationGap.Span(2, 100, 20, 13L, 200L, true),
			13L, new TtdEmulationGap.Span(2, 200, 8, 17L, 300L, true));
		var count = TtdEmulationGap.count(2, 10, 7, 17L, 3, spans);
		assertTrue(count.known());
		assertEquals(24, count.ticks()); // (20-7) + 8 + 3; majors 11,12,14..16 are not counted.
	}

	@Test
	public void testUnknownOrMissingIntervalsDoNotProduceAnExactCount() {
		var span = new TtdEmulationGap.Span(2, 100, 20, 13L, 200L, false);
		var unsupported = TtdEmulationGap.count(2, 10, 7, 17L, 0, Map.of(10L, span));
		assertFalse(unsupported.known());
		assertEquals(13, unsupported.ticks());
		var wrongThread = TtdEmulationGap.count(3, 10, 7, 17L, 0, Map.of(10L, span));
		assertFalse(wrongThread.known());
		assertEquals(0, wrongThread.ticks());
		var missing = TtdEmulationGap.count(2, 10, 7, 17L, 0, Map.of());
		assertFalse(missing.known());
		assertEquals(0, missing.ticks());
	}
}
