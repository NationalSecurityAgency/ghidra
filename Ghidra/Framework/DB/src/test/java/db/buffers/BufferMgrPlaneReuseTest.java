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
package db.buffers;

import static org.junit.Assert.*;

import java.util.Arrays;

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

/** Verifies that native BufferMgr recycles planes without aliasing live buffers. */
public class BufferMgrPlaneReuseTest {

	private static final String L0 = "ghidra.db.nativeBufferMgr.enabled";

	private String oldL0;
	private BufferMgr mgr;

	@Before
	public void setUp() throws Exception {
		oldL0 = System.getProperty(L0);
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		mgr = new BufferMgr(1024, 65536, 10);
		assertTrue("regression test requires native BufferMgr", mgr.isNative());
	}

	@After
	public void tearDown() throws Exception {
		if (mgr != null) {
			mgr.dispose();
		}
		if (oldL0 == null) {
			System.clearProperty(L0);
		}
		else {
			System.setProperty(L0, oldL0);
		}
	}

	@Test
	public void getReusesReleasedPlaneWithoutAliasingAnotherLiveBuffer() throws Exception {
		int size = mgr.getBufferSize();
		byte[] expected = pattern(size, 0x31);
		DataBuffer created = mgr.createBuffer();
		created.put(0, expected);
		int id = created.getId();
		byte[] releasedPlane = created.getData();
		mgr.releaseBuffer(created);

		DataBuffer read = mgr.getBuffer(id);
		assertSame("get must reuse the last successfully released plane", releasedPlane,
			read.getData());
		assertEquals("a released DataBuffer must detach its reusable plane", 0, created.length());
		assertArrayEquals(expected, read.get(0, size));

		DataBuffer live = mgr.createBuffer();
		assertNotSame("simultaneously held buffers must not share a plane", read.getData(),
			live.getData());
		live.put(0, pattern(size, 0x72));
		assertArrayEquals("writing a live buffer must not overwrite another live buffer",
			expected, read.get(0, size));

		mgr.releaseBuffer(live);
		mgr.releaseBuffer(read);
	}

	@Test
	public void createReusesPlaneReleasedByGet() throws Exception {
		int size = mgr.getBufferSize();
		byte[] expected = pattern(size, 0x53);
		DataBuffer created = mgr.createBuffer();
		created.put(0, expected);
		int id = created.getId();
		mgr.releaseBuffer(created);

		DataBuffer read = mgr.getBuffer(id);
		byte[] readPlane = read.getData();
		mgr.releaseBuffer(read);

		DataBuffer next = mgr.createBuffer();
		assertSame("create must reuse the last successfully released plane", readPlane,
			next.getData());
		assertEquals("a released read buffer must detach its reusable plane", 0, read.length());
		mgr.releaseBuffer(next);
	}

	private static byte[] pattern(int size, int value) {
		byte[] bytes = new byte[size];
		Arrays.fill(bytes, (byte) value);
		return bytes;
	}

	private static boolean nativeAvailable() {
		System.setProperty(L0, "true");
		try {
			return Class.forName("db.buffers.NativeBufferMgrBackend")
				.getMethod("tryLoad").invoke(null) != null;
		}
		catch (Throwable t) {
			return false;
		}
	}
}
