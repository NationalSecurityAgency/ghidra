/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package db;

import static org.junit.Assert.*;

import org.junit.Test;

import generic.test.AbstractGenericTest;

/**
 * The allocation counters are a measurement surface, so what they owe is arithmetic and a log
 * form - not a number. The tests assert that a counted event moves exactly one counter (never
 * another) and that the summary names all three, which is what the {@code L1-B1} dispose line
 * relies on when a gate run reads them back.
 */
public class NativeAllocCountersTest extends AbstractGenericTest {

	@Test
	public void eachCounterCountsOnlyItsOwnEvent() {
		long segments = NativeAllocCounters.segmentViews();
		long wrappers = NativeAllocCounters.bufferWrappers();
		long nodes = NativeAllocCounters.nodeObjects();

		NativeAllocCounters.countSegmentView();
		assertEquals(segments + 1, NativeAllocCounters.segmentViews());
		assertEquals(wrappers, NativeAllocCounters.bufferWrappers());
		assertEquals(nodes, NativeAllocCounters.nodeObjects());

		NativeAllocCounters.countBufferWrapper();
		assertEquals(segments + 1, NativeAllocCounters.segmentViews());
		assertEquals(wrappers + 1, NativeAllocCounters.bufferWrappers());
		assertEquals(nodes, NativeAllocCounters.nodeObjects());

		NativeAllocCounters.countNodeObject();
		assertEquals(segments + 1, NativeAllocCounters.segmentViews());
		assertEquals(wrappers + 1, NativeAllocCounters.bufferWrappers());
		assertEquals(nodes + 1, NativeAllocCounters.nodeObjects());
	}

	@Test
	public void summaryNamesAllThreeCounters() {
		String text = NativeAllocCounters.summary();
		assertTrue(text, text.contains("segmentViews="));
		assertTrue(text, text.contains("bufferWrappers="));
		assertTrue(text, text.contains("nodeObjects="));
	}
}
