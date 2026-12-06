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

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import db.buffers.BufferFile;
import db.buffers.BufferMgr;
import db.buffers.DataBuffer;
import db.buffers.LocalBufferFile;
import ghidra.util.UniversalIdGenerator;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** Regression tests for the test-only physical ChainedBuffer evidence gate. */
public class BTreePhysicalDumpTest {
	private static final String TABLE = "IndexedVariable";
	private static final Schema SCHEMA = new Schema(0, LongField.INSTANCE, "Key",
		new Field[] { StringField.INSTANCE, BinaryField.INSTANCE },
		new String[] { "text", "bytes" });
	private static final int BUFFER_SIZE = 1019; // Recommended plane for a 1024-byte request.
	private static final int INDEXED_PAYLOAD_SIZE = BUFFER_SIZE - 1;
	private static final int INDEX_HEADER_SIZE = 9;
	private static final int INDEXES_PER_BUFFER = (BUFFER_SIZE - INDEX_HEADER_SIZE) / 4;
	private static final Pattern CHAIN_ID = Pattern.compile("\"chainId\":(\\d+)");

	@Rule
	public TemporaryFolder temporary = new TemporaryFolder();

	private String oldBufferMgr;
	private String oldManaged;
	private String oldTable;

	@Before
	public void selectJavaBackend() {
		oldBufferMgr = System.getProperty("ghidra.db.nativeBufferMgr.enabled");
		oldManaged = System.getProperty("ghidra.db.nativeManaged.enabled");
		oldTable = System.getProperty("ghidra.db.nativeTable.enabled");
		System.setProperty("ghidra.db.nativeBufferMgr.enabled", "false");
		System.setProperty("ghidra.db.nativeManaged.enabled", "false");
		System.setProperty("ghidra.db.nativeTable.enabled", "false");
		UniversalIdGenerator.initialize();
	}

	@After
	public void restoreBackendProperties() {
		restore("ghidra.db.nativeBufferMgr.enabled", oldBufferMgr);
		restore("ghidra.db.nativeManaged.enabled", oldManaged);
		restore("ghidra.db.nativeTable.enabled", oldTable);
	}

	@Test
	public void indexedChainEvidenceContainsIndexAndDataBufferIds() throws Exception {
		String dump = dump(createFixture(4096));
		String chains = chainSection(dump);
		assertTrue("indexed chain must contain a type-8 index node", chains.contains("\"type\":8"));
		assertTrue("indexed chain must contain type-9 data nodes", chains.contains("\"type\":9"));
		Matcher ids = Pattern.compile("\"dataBufferIds\":\\[([^]]+)]").matcher(chains);
		assertTrue("index evidence must capture dataBufferIds", ids.find());
		String[] dataIds = ids.group(1).split(",");
		assertEquals("index evidence must capture every physical slot", INDEXES_PER_BUFFER, dataIds.length);
		for (int slot = 0; slot < 5; slot++) {
			int id = Integer.parseInt(dataIds[slot].trim());
			assertTrue("required data slot must have a nonnegative id", id >= 0);
			assertTrue("captured data id must have a type-9 evidence node",
				chains.contains("\"id\":" + id + ",\"type\":9"));
		}
	}

	@Test
	public void missingRequiredZeroFilledDataSlotIsRejected() throws Exception {
		Path store = createFixture(4096);
		int chainId = chainId(dump(store));
		Path corrupted = mutateIndex(store, chainId, (index, bytes) -> putInt(bytes, 13, -1));
		assertDumpRejected(corrupted, "required data-buffer slot 1");
	}

	@Test
	public void duplicateRequiredZeroFilledDataIdIsRejected() throws Exception {
		Path store = createFixture(4096);
		int chainId = chainId(dump(store));
		Path corrupted = mutateIndex(store, chainId, (index, bytes) -> {
			int duplicate = intAt(bytes, 13);
			putInt(bytes, 17, duplicate);
		});
		assertDumpRejected(corrupted, "duplicate ChainedBuffer data id");
	}

	@Test
	public void cyclicRequiredIndexChainIsRejected() throws Exception {
		int size = INDEXED_PAYLOAD_SIZE * INDEXES_PER_BUFFER + 1;
		Path store = createFixture(size);
		int chainId = chainId(dump(store));
		Path corrupted = mutateIndex(store, chainId, (index, bytes) -> {
			assertEquals("index data buffer must retain its chain id", chainId, index.getId());
			putInt(bytes, 5, chainId);
		});
		assertDumpRejected(corrupted, "ChainedBuffer index cycle");
	}

	@Test
	public void unusedDataSlotsAreIgnoredLikeJavaEvenWhenTheyContainExcessData() throws Exception {
		int size = INDEXED_PAYLOAD_SIZE * INDEXES_PER_BUFFER + 1;
		Path store = createFixture(size);
		int chainId = chainId(dump(store));
		try (Session session = Session.open(store, false)) {
			long tx = session.db.startTransaction();
			try {
				BufferMgr mgr = session.db.getBufferMgr();
				assertEquals("fixture must use the expected buffer size", BUFFER_SIZE, mgr.getBufferSize());
				DataBuffer first = mgr.getBuffer(chainId);
				int secondId;
				try { secondId = first.getInt(5); }
				finally { mgr.releaseBuffer(first); }
				assertTrue("fixture must force a second index node", secondId >= 0);
				DataBuffer excess = mgr.createBuffer();
				int excessId = excess.getId();
				try {
					excess.putByte(0, (byte) 9);
					byte[] payload = new byte[BUFFER_SIZE - 1];
					Arrays.fill(payload, (byte) 0x6b);
					excess.put(1, payload);
				}
				finally { mgr.releaseBuffer(excess); }
				DataBuffer second = mgr.getBuffer(secondId);
				try {
					assertEquals("only slot 0 of the second index is required", 1,
						size - INDEXED_PAYLOAD_SIZE * INDEXES_PER_BUFFER);
					second.putInt(INDEX_HEADER_SIZE + 4, excessId);
				}
				finally { mgr.releaseBuffer(second); }
			}
			finally { session.db.endTransaction(tx, true); }
			store = store.resolveSibling("mutated.bf");
			session.db.saveAs(store.toFile(), false, null);
		}
		String dump = dump(store);
		assertTrue(dump.contains("\"invariantsPass\":true"));
	}

	private Path createFixture(int binaryLength) throws Exception {
		Path store = temporary.newFolder("store-" + binaryLength).toPath().resolve("fixture.bf");
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			assertEquals("fixture must use the expected buffer size", BUFFER_SIZE, db.getBufferSize());
			long tx = db.startTransaction();
			try { db.createTable(TABLE, SCHEMA); }
			finally { db.endTransaction(tx, true); }
			DBRecord record = SCHEMA.createRecord(1);
			record.setString(0, "x");
			record.setBinaryData(1, new byte[binaryLength]);
			tx = db.startTransaction();
			try { db.getTable(TABLE).putRecord(record); }
			finally { db.endTransaction(tx, true); }
			db.saveAs(store.toFile(), true, null);
		}
		finally { db.close(); }
		return store;
	}

	private String dump(Path store) throws Exception {
		Path output = temporary.newFile("dump-" + temporary.getRoot().list().length + ".json").toPath();
		BTreePhysicalDump.main(new String[] { store.toString(), TABLE, "java", output.toString() });
		return Files.readString(output, StandardCharsets.UTF_8);
	}

	private void assertDumpRejected(Path store, String message) throws Exception {
		try {
			dump(store);
		}
		catch (AssertionError expected) {
			assertTrue("wrong physical dump rejection: " + expected,
				expected.getMessage().contains(message));
			return;
		}
		fail("physical dump accepted invalid chain: " + message);
	}

	private Path mutateIndex(Path store, int chainId, ChainMutation mutation) throws Exception {
		Path corrupted = store.resolveSibling("mutated.bf");
		byte[] expectedBytes;
		try (Session session = Session.open(store, false)) {
			long tx = session.db.startTransaction();
			try {
				DataBuffer index = session.db.getBufferMgr().getBuffer(chainId);
				try {
					assertEquals("fixture root must be an index node", 8, index.getByte(0));
					assertEquals("index plane length", BUFFER_SIZE, index.length());
					expectedBytes = index.get(0, index.length());
					mutation.apply(index, expectedBytes);
					index.put(0, expectedBytes);
				}
				finally { session.db.getBufferMgr().releaseBuffer(index); }
			}
			finally { session.db.endTransaction(tx, true); }
			session.db.saveAs(corrupted.toFile(), false, null);
		}
		try (Session savedSession = Session.open(corrupted, true)) {
			DataBuffer saved = savedSession.db.getBufferMgr().getBuffer(chainId);
			try { assertArrayEquals("saveAs must persist the malformed index", expectedBytes,
				saved.get(0, saved.length())); }
			finally { savedSession.db.getBufferMgr().releaseBuffer(saved); }
		}
		return corrupted;
	}

	private static int chainId(String dump) {
		Matcher matcher = CHAIN_ID.matcher(dump);
		assertTrue("dump must capture the indirect record chain id", matcher.find());
		return Integer.parseInt(matcher.group(1));
	}

	private static String chainSection(String dump) {
		int start = dump.indexOf("\"chains\":[");
		int end = dump.indexOf("],\"invariants\":", start);
		assertTrue("dump must contain chain evidence", start >= 0 && end > start);
		return dump.substring(start, end);
	}

	private static int intAt(byte[] bytes, int offset) {
		return ByteBuffer.wrap(bytes).getInt(offset);
	}

	private static void putInt(byte[] bytes, int offset, int value) {
		ByteBuffer.wrap(bytes).putInt(offset, value);
	}

	private static void restore(String name, String value) {
		if (value == null) System.clearProperty(name);
		else System.setProperty(name, value);
	}

	@FunctionalInterface
	private interface ChainMutation {
		void apply(DataBuffer index, byte[] bytes) throws Exception;
	}

	private static final class Session implements AutoCloseable {
		private final DBHandle db;
		private final BufferFile file;

		private Session(DBHandle db, BufferFile file) {
			this.db = db;
			this.file = file;
		}

		static Session open(Path path, boolean readOnly) throws Exception {
			LocalBufferFile file = new LocalBufferFile(path.toFile(), readOnly);
			return new Session(new DBHandle(file), file);
		}

		@Override
		public void close() throws Exception {
			try { db.close(); }
			finally { file.close(); }
		}
	}
}
