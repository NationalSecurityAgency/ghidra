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
package db;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * Unit test for {@link NativeWriteCounters}.
 */
public class NativeWriteCountersTest {

	@Test
	public void summaryNamesEveryCounter() {
		String line = NativeWriteCounters.summary();
		for (String key : new String[] { "fileBytesCreate=", "fileBytesBytes=", "fileBytesBuffers=",
			"fileBytesLayered=", "fileBytesRefresh=", "fileBytesInvalidated=",
			"fileBytesDelete=" }) {
			assertTrue("missing " + key + " in: " + line, line.contains(key));
		}
	}

	@Test
	public void hooksMoveOnlyTheirOwnCounter() {
		String before = NativeWriteCounters.summary();
		NativeWriteCounters.recordCreate(4096, 2, 3);
		NativeWriteCounters.recordRefresh();
		NativeWriteCounters.recordRefreshInvalidate();
		NativeWriteCounters.recordDelete();
		String after = NativeWriteCounters.summary();
		assertTrue("create counter did not move", !before.equals(after));
		assertEquals("create calls must move by exactly one",
			value(before, "fileBytesCreate=") + 1, value(after, "fileBytesCreate="));
		assertEquals("create bytes must move by the argument",
			value(before, "fileBytesBytes=") + 4096, value(after, "fileBytesBytes="));
		assertEquals("refresh calls must move by exactly one",
			value(before, "fileBytesRefresh=") + 1, value(after, "fileBytesRefresh="));
		assertEquals("invalidate must move by exactly one",
			value(before, "fileBytesInvalidated=") + 1, value(after, "fileBytesInvalidated="));
		assertEquals("delete calls must move by exactly one",
			value(before, "fileBytesDelete=") + 1, value(after, "fileBytesDelete="));
	}

	private static long value(String line, String key) {
		int start = line.indexOf(key) + key.length();
		int end = start;
		while (end < line.length() && Character.isDigit(line.charAt(end))) {
			end++;
		}
		return Long.parseLong(line.substring(start, end));
	}
}
