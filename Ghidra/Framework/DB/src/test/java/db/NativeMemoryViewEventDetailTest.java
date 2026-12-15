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
import static org.junit.Assume.*;

import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import db.buffers.BufferMgr;

/**
 * D1 unit 7: the address-representation decode and the read-only by-seq detail
 * query of {@code gn_mem_event_detail}. The test follows the same native gate as
 * {@code NativeMemoryViewTest}: a missing DLL skips the native-query cases, but the
 * pure decoder and layout assertions stay meaningful in a Java-only build.
 */
public class NativeMemoryViewEventDetailTest {

	private static final int GN_OK = 0;

	private static NativeMemoryView view;

	private BufferMgr mgr;

	@BeforeClass
	public static void loadKernel() {
		view = NativeMemoryView.tryLoad();
		assumeTrue("the kernel DLL with the mem ABI is not available", view != null);
	}

	@Before
	public void setUp() throws Exception {
		mgr = new BufferMgr(256, 4 * 1024 * 1024, BufferMgr.DEFAULT_CHECKPOINT_COUNT);
		assumeTrue("the native buffer manager was not selected", mgr.getNativeHandle() != 0);
	}

	@After
	public void tearDown() throws Exception {
		if (mgr != null) {
			mgr.dispose();
		}
	}

	@Test
	public void testDetailLayoutMatchesHeader() {
		assertEquals("gn_event size", 48, NativeMemoryView.GN_EVENT_BYTES);
		assertEquals("gn_event align", 8, NativeMemoryView.GN_EVENT_ALIGN);
		assertEquals("seq @0", 0, NativeMemoryView.EVENT_SEQ_OFFSET);
		assertEquals("type @8", 8, NativeMemoryView.EVENT_TYPE_OFFSET);
		assertEquals("len @12", 12, NativeMemoryView.EVENT_LEN_OFFSET);
		assertEquals("table_num @16", 16, NativeMemoryView.EVENT_TABLE_NUM_OFFSET);
		assertEquals("key @24", 24, NativeMemoryView.EVENT_KEY_OFFSET);
		assertEquals("txn @32", 32, NativeMemoryView.EVENT_TXN_OFFSET);
		assertEquals("depth @40", 40, NativeMemoryView.EVENT_DEPTH_OFFSET);
		assertEquals("visible @44", 44, NativeMemoryView.EVENT_VISIBLE_OFFSET);

		assertEquals("GnMemEventDetail size", 48, NativeMemoryView.DETAIL_BYTES);
		assertEquals("GnMemEventDetail align", 8, NativeMemoryView.DETAIL_ALIGN);
		assertEquals("seq @0", 0, NativeMemoryView.DETAIL_SEQ_OFFSET);
		assertEquals("addr1 @8", 8, NativeMemoryView.DETAIL_ADDR1_OFFSET);
		assertEquals("addr2 @16", 16, NativeMemoryView.DETAIL_ADDR2_OFFSET);
		assertEquals("block_id_old @24", 24, NativeMemoryView.DETAIL_BLOCK_ID_OLD_OFFSET);
		assertEquals("block_id_new @32", 32, NativeMemoryView.DETAIL_BLOCK_ID_NEW_OFFSET);
	}

	@Test
	public void testDetailDecodesAddrRepresentation() {
		long packed = (5L << 48) | 0x1234L;
		assertEquals(5L, NativeMemoryView.eventAddressSpace(packed));
		assertEquals(0x1234L, NativeMemoryView.eventAddressOffset(packed));
		NativeMemoryView.DecodedEventAddress decoded =
			NativeMemoryView.decodeEventAddress(packed);
		assertEquals(5L, decoded.spaceId());
		assertEquals(0x1234L, decoded.offset());

		long noKey = Long.MIN_VALUE;
		assertTrue(NativeMemoryView.isEventNoAddress(noKey));
		assertFalse(NativeMemoryView.isEventNoAddress(packed));

		// bit 63 is never set in a real address; the pure decoder applies the bit mask
		// verbatim, so the synthetic bit63 value yields space 0x8005, and it is not
		// mistaken for the NO_KEY sentinel.
		long fake = packed | Long.MIN_VALUE;
		assertFalse(NativeMemoryView.isEventNoAddress(fake));
		assertEquals(0x8005L, NativeMemoryView.eventAddressSpace(fake));
		assertEquals(0x1234L, NativeMemoryView.eventAddressOffset(fake));
		decoded = NativeMemoryView.decodeEventAddress(fake);
		assertEquals(0x8005L, decoded.spaceId());
		assertEquals(0x1234L, decoded.offset());
	}

	@Test
	public void testMissingSeqYieldsNoSuchElement() {
		int[] outErr = new int[1];
		NativeMemoryView.EventDetail detail =
			view.memEventDetail(mgr.getNativeHandle(), Long.MAX_VALUE, outErr);
		assertNull(detail);
		assertEquals("missing seq is a query result, not an exception",
			NativeMemoryView.GN_E_NO_SUCH_ELEMENT, outErr[0]);
		assertNotNull(view.lastError());
	}

	@Test
	public void testDetailIsReadOnly() {
		long manager = mgr.getNativeHandle();
		int[] before = new int[1];
		assertEquals(GN_OK, view.eventCount(manager, before, false));

		int[] outErr = new int[1];
		view.memEventDetail(manager, Long.MAX_VALUE, outErr);

		int[] after = new int[1];
		assertEquals(GN_OK, view.eventCount(manager, after, false));
		assertEquals("a missing-seq detail query must not consume the queue", before[0],
			after[0]);
	}
}
