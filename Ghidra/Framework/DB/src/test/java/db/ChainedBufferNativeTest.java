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

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.util.Arrays;
import java.util.Random;

import org.junit.*;

import db.buffers.BufferMgr;
import ghidra.util.exception.AssertException;

/**
 * Runs the shared {@link AbstractChainedBufferTest} case set against the kernel chained
 * buffer, then covers the paths which only exist in native mode: two objects over one
 * chain, handle expiry after undo, delete of a chain that still has owners, and the handle
 * that has to survive every structural operation.
 * <p>
 * The test selects the native buffer manager with the pre-existing
 * {@code ghidra.db.nativeBufferMgr.enabled} switch; it never introduces a switch of its
 * own. Every test asserts that the native manager was actually selected, so a build-id
 * mismatch (which makes the kernel silently degrade to Java) fails the test instead of
 * quietly passing on the Java implementation.
 */
public class ChainedBufferNativeTest extends AbstractChainedBufferTest {

	/** Implementation selector of the buffer manager; pre-existing, never new. */
	static final String NATIVE_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	/** DLL override of the buffer manager; pre-existing, never new. */
	static final String DLL_PROPERTY = "ghidra.db.nativeBufferMgr.dll";

	static final String DLL_NAME = "ghidra_native.dll";

	private static final int BUFFER_SIZE = 256;
	private static final int CACHE_SIZE = 4 * 1024 * 1024;

	private static String savedSwitch;
	private static String savedDll;

	public ChainedBufferNativeTest() {
		super(false, null, -1);
	}

	/**
	 * Turn the kernel on before the first buffer manager of this class is created.
	 */
	@BeforeClass
	public static void enableNativeImplementation() {
		savedSwitch = System.getProperty(NATIVE_SWITCH);
		savedDll = System.getProperty(DLL_PROPERTY);

		File dll = findNativeDll();
		Assume.assumeTrue(
			"native kernel DLL not found - build it with " +
				"'cargo build --release --offline --target-dir target-l1table' and install it " +
				"with the dsh-db-native-init.gradle init script",
			dll != null);

		System.setProperty(NATIVE_SWITCH, "true");
		System.setProperty(DLL_PROPERTY, dll.getAbsolutePath());
	}

	@AfterClass
	public static void restoreProperties() {
		restore(NATIVE_SWITCH, savedSwitch);
		restore(DLL_PROPERTY, savedDll);
	}

	private static void restore(String name, String value) {
		if (value == null) {
			System.clearProperty(name);
		}
		else {
			System.setProperty(name, value);
		}
	}

	/**
	 * Find the kernel DLL the same way the init script installs it: module build directory
	 * first, then the repository layout.  An explicit property wins.
	 * @return the DLL, or null when it has not been built or installed
	 */
	static File findNativeDll() {
		String configured = System.getProperty(DLL_PROPERTY);
		if (configured != null && !configured.isBlank()) {
			File file = new File(configured);
			if (file.isFile()) {
				return file;
			}
		}
		File dir = new File(System.getProperty("user.dir", ".")).getAbsoluteFile();
		for (int depth = 0; dir != null && depth < 6; depth++, dir = dir.getParentFile()) {
			for (String relative : new String[] {
				"Ghidra/Framework/DB/build/os/win_x86_64/",
				"Framework/DB/build/os/win_x86_64/",
				"build/os/win_x86_64/",
				"os/win_x86_64/" }) {
				File candidate = new File(dir, relative + DLL_NAME);
				if (candidate.isFile()) {
					return candidate;
				}
			}
		}
		return null;
	}

	/**
	 * Prove that the native implementation is active.  Without this check every test in
	 * this class could pass on the Java implementation after a silent degradation.
	 */
	@Before
	public void assertNativeBufferManager() {
		BufferMgr bufferMgr = getBufferMgr();
		assertTrue(
			"native BufferMgr expected but handle is 0; check that the DLL hash matches " +
				"ghidra_native_build.properties (log: 'build-id mismatch ... backend disabled')",
			bufferMgr.getNativeHandle() != 0);
	}

	/* ==================== native-only paths ==================== */

	/**
	 * A chain which spans several data nodes must round-trip every byte, including the
	 * bytes on both sides of each node boundary.
	 */
	@Test
	public void testCrossNodeRoundTrip() throws IOException {
		BufferMgr bufferMgr = getBufferMgr();
		// An indexed chain uses 1 byte of node overhead, so one data node holds
		// BUFFER_SIZE - 1 = 255 bytes.
		int dataSpace = BUFFER_SIZE - 1;
		int size = (dataSpace * 8) + 7;

		ChainedBuffer cb = new ChainedBuffer(size, false, null, 0, bufferMgr);
		byte[] data = new byte[size];
		new Random(7).nextBytes(data);

		assertEquals(size, cb.put(0, data));
		assertArrayEquals(data, cb.get(0, size));

		for (int node = 1; node <= 8; node++) {
			int boundary = node * dataSpace;
			assertEquals("byte before boundary " + boundary, data[boundary - 1],
				cb.getByte(boundary - 1));
			if (boundary < size) {
				assertEquals("byte at boundary " + boundary, data[boundary],
					cb.getByte(boundary));
			}
		}

		// Typed access on both sides of a boundary, at offsets that do not overlap
		int offset = dataSpace - 2;
		cb.putInt(offset, 0x11223344);
		cb.putLong(dataSpace + 10, 0x0102030405060708L);
		cb.putShort((dataSpace * 2) - 1, (short) 0xbeef);
		assertEquals(0x11223344, cb.getInt(offset));
		assertEquals(0x0102030405060708L, cb.getLong(dataSpace + 10));
		assertEquals((short) 0xbeef, cb.getShort((dataSpace * 2) - 1));
	}

	/**
	 * Two objects over one first-node id share one kernel handle: a write through one is
	 * visible through the other, and a structural change through one leaves the other
	 * readable (its stale handle is re-opened lazily).
	 */
	@Test
	public void testTwoObjectsOverOneChain() throws IOException {
		BufferMgr bufferMgr = getBufferMgr();
		ChainedBuffer a = new ChainedBuffer(600, false, null, 0, bufferMgr);
		byte[] data = new byte[600];
		new Random(11).nextBytes(data);
		a.put(0, data);

		ChainedBuffer b = new ChainedBuffer(bufferMgr, a.getId());
		try {
			assertEquals(600, b.length());
			assertArrayEquals(data, b.get(0, 600));

			b.putByte(300, (byte) 0x5a);
			assertEquals((byte) 0x5a, a.getByte(300));

			// Structural through a: only a's kernel reference is dropped, b keeps the chain
			a.setSize(900, true);
			assertEquals((byte) 0x5a, b.getByte(300));
			assertEquals(900, a.length());

			// Delete is not refcounted: it removes the chain for every owner
			a.delete();
			try {
				b.get(0, 16);
				fail("Expected the chain to be gone after delete");
			}
			catch (IOException e) {
				// expected: the kernel dropped the handle with the chain
			}
		}
		finally {
			try {
				b.delete();
			}
			catch (IOException | RuntimeException e) {
				// the chain is already gone
			}
		}
	}

	/**
	 * Undo reassigns buffer ids, which expires every cached handle.  The next read must
	 * re-open the chain and see the checkpointed content, not the discarded write.
	 */
	@Test
	public void testUndoExpiresHandleAndReopensLazily() throws IOException {
		BufferMgr bufferMgr = getBufferMgr();
		ChainedBuffer cb = new ChainedBuffer(600, false, null, 0, bufferMgr);

		byte[] first = new byte[600];
		Arrays.fill(first, (byte) 0x11);
		cb.put(0, first);

		assertTrue(bufferMgr.checkpoint());

		byte[] second = new byte[600];
		Arrays.fill(second, (byte) 0x22);
		cb.put(0, second);
		assertArrayEquals(second, cb.get(0, 600));

		assertTrue(bufferMgr.undo(false));

		// The cached node ids are stale now; the read must re-open and return the
		// checkpointed bytes.
		assertArrayEquals(first, cb.get(0, 600));

		// And the chain must still be writable after the re-open
		cb.putByte(599, (byte) 0x33);
		assertEquals((byte) 0x33, cb.getByte(599));
		cb.delete();
	}

	/**
	 * {@code fill(InputStream)} stays on the Java implementation in this milestone but
	 * closes the kernel handle first, because it allocates node ids itself.  The next
	 * access must re-open the chain.
	 */
	@Test
	public void testFillFromStream() throws IOException {
		BufferMgr bufferMgr = getBufferMgr();
		ChainedBuffer cb = new ChainedBuffer(1000, false, null, 0, bufferMgr);
		try {
			byte[] src = new byte[1000];
			new Random(13).nextBytes(src);
			cb.fill(new ByteArrayInputStream(src));
			assertArrayEquals(src, cb.get(0, 1000));

			// The stream path dropped the kernel handle: this write re-opens it
			cb.putByte(999, (byte) 0x5a);
			assertEquals((byte) 0x5a, cb.getByte(999));
		}
		finally {
			cb.delete();
		}
	}

	/**
	 * After {@code delete()} the object is empty and further access raises the same
	 * exception the Java implementation raises.
	 */
	@Test
	public void testOperationsAfterDelete() throws IOException {
		BufferMgr bufferMgr = getBufferMgr();
		ChainedBuffer cb = new ChainedBuffer(600, false, null, 0, bufferMgr);
		cb.put(0, new byte[600]);
		cb.delete();

		assertEquals(0, cb.length());
		assertEquals(-1, cb.getId());

		try {
			cb.get(0, 16);
			fail("Expected AssertException on a deleted chain");
		}
		catch (AssertException e) {
			// expected
		}

		try {
			cb.put(0, new byte[16]);
			fail("Expected AssertException on a deleted chain");
		}
		catch (AssertException e) {
			// expected
		}

		try {
			cb.delete();
			fail("Expected AssertException on a deleted chain");
		}
		catch (AssertException e) {
			// expected
		}
	}

	/**
	 * Bounds are checked in Java before the kernel is called, so the exception type and
	 * the call that raises it are unchanged.
	 */
	@Test
	public void testBoundsAreCheckedBeforeTheKernel() throws IOException {
		BufferMgr bufferMgr = getBufferMgr();
		ChainedBuffer cb = new ChainedBuffer(600, false, null, 0, bufferMgr);
		try {
			try {
				cb.get(-1, 1);
				fail("Expected IndexOutOfBoundsException");
			}
			catch (IndexOutOfBoundsException e) {
				// expected
			}
			try {
				cb.get(596, 8);
				fail("Expected IndexOutOfBoundsException for a truncated read");
			}
			catch (IndexOutOfBoundsException e) {
				// expected
			}
			try {
				cb.put(600, new byte[1]);
				fail("Expected IndexOutOfBoundsException");
			}
			catch (IndexOutOfBoundsException e) {
				// expected
			}
			try {
				cb.putInt(598, 1);
				fail("Expected IndexOutOfBoundsException for a short tail");
			}
			catch (IndexOutOfBoundsException e) {
				// expected
			}

			// A chain which was never written still reads zeros, and the in-bounds
			// edges work.
			assertEquals(0, cb.getByte(599));
			assertEquals(0, cb.getInt(0));
		}
		finally {
			cb.delete();
		}
	}

	/**
	 * Grow and shrink keep or drop data exactly like the Java implementation, and every
	 * transition (single node to index chain and back) leaves a readable chain.
	 */
	@Test
	public void testSetSizeTransitions() throws IOException {
		BufferMgr bufferMgr = getBufferMgr();
		ChainedBuffer cb = new ChainedBuffer(200, false, null, 0, bufferMgr);
		try {
			byte[] small = new byte[200];
			new Random(17).nextBytes(small);
			cb.put(0, small);

			// 200 -> 400 leaves the single-node layout for an index chain
			cb.setSize(400, true);
			assertEquals(400, cb.length());
			assertArrayEquals(small, cb.get(0, 200));

			// Shrink back to a single node, preserving the prefix
			cb.setSize(100, true);
			assertEquals(100, cb.length());
			assertArrayEquals(Arrays.copyOf(small, 100), cb.get(0, 100));

			// Growing without preservation only promises the size
			cb.setSize(700, false);
			assertEquals(700, cb.length());
			cb.put(699, new byte[] { 0x5a });
			assertEquals((byte) 0x5a, cb.getByte(699));
		}
		finally {
			cb.delete();
		}
	}

	/**
	 * Structural operations must not close and re-open the chain.
	 * <p>
	 * The removed {@code prepareStructuralChange()} closed the kernel handle and rebuilt the
	 * id tables from the pages, so the next native access re-opened the chain. A structural
	 * operation now returns the new shape and the id tables through the handle, so the kernel
	 * open count must not move.
	 * @throws IOException if the operation itself fails
	 */
	@Test
	public void testStructuralOperationsDoNotReopenTheChain() throws IOException {
		BufferMgr bufferMgr = getBufferMgr();
		ChainedBuffer cb = new ChainedBuffer(600, false, null, 0, bufferMgr);
		ChainedBuffer tail = null;
		try {
			byte[] data = new byte[600];
			new Random(23).nextBytes(data);
			cb.put(0, data);

			// Use the kernel once so the measurement starts with an open handle
			assertEquals(data[0], cb.getByte(0));
			long manager = bufferMgr.getNativeHandle();
			int id = cb.getId();
			int before = NativeChainedBackend.openCalls(manager, id);

			cb.setSize(900, true);
			cb.setSize(300, true);
			tail = cb.split(120);
			assertEquals(120, cb.length());
			assertEquals(180, tail.length());
			cb.append(tail);
			tail = null;
			assertEquals(300, cb.length());
			assertArrayEquals(Arrays.copyOf(data, 300), cb.get(0, 300));
			cb.fill(new ByteArrayInputStream(new byte[cb.length()]));
			assertArrayEquals(new byte[300], cb.get(0, 300));

			assertEquals("a structural operation must not re-open the kernel chain", before,
				NativeChainedBackend.openCalls(manager, id));

			assertEquals("a structural operation must not re-open the kernel chain", before,
				NativeChainedBackend.openCalls(manager, id));
		}
		finally {
			if (tail != null) {
				tail.delete();
			}
			cb.delete();
		}
	}
}
