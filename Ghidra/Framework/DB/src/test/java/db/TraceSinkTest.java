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

import static org.junit.Assert.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.After;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/**
 * Tests the trace sink itself: format, escaping, the disabled path, and the promise that a
 * sink which cannot write never breaks the operation being traced.
 */
public class TraceSinkTest {

	@Rule
	public TemporaryFolder folder = new TemporaryFolder();

	@After
	public void tearDown() {
		TraceSink.configureForTest(false, null);
	}

	@Test
	public void testDisabledSinkWritesNothing() throws Exception {
		Path path = folder.getRoot().toPath().resolve("none.jsonl");
		TraceSink.configureForTest(false, path.toString());

		assertFalse(TraceSink.isEnabled());
		TraceSink.event("put", "Memory Blocks", 7, 12);

		assertFalse(Files.exists(path));
	}

	@Test
	public void testEventsAreOneJsonLineEach() throws Exception {
		Path path = folder.getRoot().toPath().resolve("trace.jsonl");
		TraceSink.configureForTest(true, path.toString());
		assertTrue(TraceSink.isEnabled());

		TraceSink.beginTransaction();
		TraceSink.event("getKey", "Memory Blocks", 9, 0);
		TraceSink.event("put", "Memory Blocks", 9, 48);
		TraceSink.event("delete", "Sub \"quoted\" Blocks", 3, 0);
		TraceSink.event("rebuild", "Memory Blocks", TraceSink.NO_KEY, 0);
		TraceSink.endTransaction(true);
		TraceSink.close();

		List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
		assertEquals(6, lines.size());
		for (String line : lines) {
			assertTrue(line, line.startsWith("{") && line.endsWith("}"));
		}
		assertEquals("{\"t\":\"txnBegin\",\"table\":null,\"key\":null,\"len\":0,\"txn\":1}",
			lines.get(0));
		assertTrue(lines.get(1), lines.get(1).contains("\"t\":\"getKey\""));
		assertTrue(lines.get(1), lines.get(1).contains("\"key\":9"));
		assertTrue(lines.get(2), lines.get(2).contains("\"len\":48"));
		assertTrue(lines.get(3), lines.get(3).contains("Sub \\\"quoted\\\" Blocks"));
		assertTrue(lines.get(4), lines.get(4).contains("\"key\":null"));
		assertTrue(lines.get(5), lines.get(5).contains("\"t\":\"txnEnd\""));
	}

	@Test
	public void testUnwritableTargetDoesNotThrow() throws Exception {
		Path path = folder.getRoot().toPath().resolve("blocked").resolve("x.jsonl");
		// a directory where the file must go, so the open fails
		Files.createDirectories(path);
		TraceSink.configureForTest(true, path.toString());

		TraceSink.event("put", "Memory Blocks", 1, 4);
		TraceSink.event("put", "Memory Blocks", 2, 4);
		TraceSink.close();

		assertTrue(Files.isDirectory(path));
	}
}