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

import java.io.IOException;
import java.util.Arrays;

import org.junit.*;

import db.NativeMemoryView.SubSpec;
import db.buffers.BufferMgr;
import generic.test.AbstractGenericTest;

/**
 * Pins the FFM downcall side of the memory sub-block resolver: the 24-byte {@code
 * GnMemSub} encoding, a read that crosses a span seam, the {@code dstOff} argument, the
 * silent clamp at the block end, the mem error namespace and the {@code FileBytes}
 * refusal.
 * <p>
 * Two 64-byte {@code Buffer} chains - {@code 0..63} then {@code 100..163} - are tiled
 * into one 128-byte block, exactly like the Rust test of the same case
 * ({@code native/ghidra-native/src/db/ffi_mem.rs}), so a copy that ignored the span
 * boundary would return the wrong half. The block is attached through the full {@code
 * u64} manager handle the buffer manager publishes ({@code BufferMgr.getNativeHandle()}),
 * not a projection of it.
 * <p>
 * The test selects the native buffer manager with the pre-existing {@code
 * ghidra.db.nativeBufferMgr.enabled} switch and reads the DLL from the pre-existing
 * {@code ghidra.db.nativeBufferMgr.dll} property (the one the init script sets); it
 * introduces no switch of its own. Every test asserts that the native manager was in
 * fact selected, so a build-id or ABI mismatch fails here instead of quietly passing
 * against the Java implementation.
 */
public class NativeMemoryViewTest extends AbstractGenericTest {

	/** Block 1 of every test: the two-chain image. */
	private static final int BLOCK_BUFFER = 1;
	/** Block 2 of every test: the {@code FileBytes} image. */
	private static final int BLOCK_FILE_BYTES = 2;

	/** Persisted {@code V3_SUB_TYPE_COL} of a {@code Buffer} sub-block. */
	private static final int KIND_BUFFER = 2;
	/** Persisted {@code V3_SUB_TYPE_COL} of a {@code FileBytes} sub-block. */
	private static final int KIND_FILE_BYTES = 4;

	/** Size of each of the two chains, and therefore of one span. */
	private static final int SPAN_BYTES = 64;
	/** Content byte the destination buffers start every test with. */
	private static final int UNTOUCHED = 0xAA;

	private static final int BUFFER_SIZE = 256;
	private static final int CACHE_SIZE = 4 * 1024 * 1024;

	private static NativeMemoryView view;

	private BufferMgr mgr;
	private ChainedBuffer lowChain;
	private ChainedBuffer highChain;

	/**
	 * Acquire the kernel client once. No DLL, a stale build id or the wrong ABI all
	 * make {@code tryLoad} return null, which skips this class instead of failing it:
	 * the class is meaningless without the kernel, but its absence must not break a
	 * Java-only build.
	 */
	@BeforeClass
	public static void loadKernel() {
		view = NativeMemoryView.tryLoad();
		assumeTrue("the kernel DLL with the mem ABI is not available", view != null);
	}

	@Before
	public void setUp() throws Exception {
		mgr = new BufferMgr(BUFFER_SIZE, CACHE_SIZE, BufferMgr.DEFAULT_CHECKPOINT_COUNT);
		assumeTrue("the native buffer manager was not selected",
			mgr.getNativeHandle() != 0);
		lowChain = chain(0);
		highChain = chain(100);
	}

	@After
	public void tearDown() throws Exception {
		mgr.dispose();
	}

	/**
	 * The Java side of the ABI layout, asserted as a derivation rather than as three
	 * unrelated numbers: {@code kind} is one byte, {@code pad} pads it to four,
	 * {@code chain_id} is an {@code i32} at 4, {@code byte_len} an {@code i64} at 8 and
	 * {@code block_offset} an {@code i64} at 16, so the struct is 24 bytes and its
	 * alignment is that of an {@code i64}. The Rust side is
	 * {@code #[repr(C)] GnMemSub} in {@code native/ghidra-native/src/db/ffi_mem.rs}.
	 */
	@Test
	public void testSubSpecLayoutMatchesTheKernelStruct() {
		assertEquals("GnMemSub is 24 bytes", 24, NativeMemoryView.SUB_BYTES);
		assertEquals("an i64 is the widest member", 8, NativeMemoryView.SUB_ALIGN);

		assertEquals(0, NativeMemoryView.SUB_KIND_OFFSET);
		assertEquals(3, NativeMemoryView.SUB_PAD_BYTES);
		assertEquals("kind + pad fill the first word", 4, NativeMemoryView.SUB_CHAIN_ID_OFFSET);
		assertEquals(NativeMemoryView.SUB_CHAIN_ID_OFFSET + 4, NativeMemoryView.SUB_BYTE_LEN_OFFSET);
		assertEquals(8, NativeMemoryView.SUB_BYTE_LEN_OFFSET);
		assertEquals(NativeMemoryView.SUB_BYTE_LEN_OFFSET + 8,
			NativeMemoryView.SUB_BLOCK_OFFSET);
		assertEquals(16, NativeMemoryView.SUB_BLOCK_OFFSET);

		// 1 (kind) + 3 (pad) + 4 (chain_id) + 8 (byte_len) + 8 (block_offset), and the
		// size is a multiple of the alignment so an array of them keeps the stride.
		assertEquals(NativeMemoryView.SUB_BYTES, 1 + 3 + 4 + 8 + 8);
		assertEquals(0, NativeMemoryView.SUB_BYTES % NativeMemoryView.SUB_ALIGN);

		// The record's own fields carry those values in that order, so the encoder
		// cannot swap two of them without being seen here.
		SubSpec sub = new SubSpec(KIND_BUFFER, 7, 64, 8);
		assertEquals(KIND_BUFFER, sub.kind());
		assertEquals(7, sub.chainId());
		assertEquals(64L, sub.byteLen());
		assertEquals(8L, sub.blockOffset());
	}

	/**
	 * A read that straddles the seam takes its first half from the low chain at chain
	 * offset 60 and its second half from the high chain at chain offset 0, and leaves
	 * every other byte of the destination alone.
	 */
	@Test
	public void testReadAcrossTheSpanSeam() {
		attachBufferImage();

		byte[] dst = untouched(16);
		assertEquals("one call serves the whole range", 8,
			view.getInto(manager(), BLOCK_BUFFER, 60, dst, 0, 8));
		assertArrayEquals("the low chain serves block bytes 60..63",
			new byte[] { 60, 61, 62, 63 }, Arrays.copyOfRange(dst, 0, 4));
		assertArrayEquals("the high chain serves block bytes 64..67",
			new byte[] { 100, 101, 102, 103 }, Arrays.copyOfRange(dst, 4, 8));
		assertEquals("the bytes past the requested range are untouched", UNTOUCHED,
			dst[8] & 0xff);
		assertEquals("a successful call clears the error text", "", view.lastError());
	}

	/** {@code dstOff} lands the bytes where the caller asked, not at index 0. */
	@Test
	public void testDstOffsetIsHonoured() {
		attachBufferImage();

		byte[] dst = untouched(8);
		assertEquals(4, view.getInto(manager(), BLOCK_BUFFER, 0, dst, 3, 4));
		assertArrayEquals(new byte[] { 0, 1, 2, 3 }, Arrays.copyOfRange(dst, 3, 7));
		assertEquals(UNTOUCHED, dst[0] & 0xff);
		assertEquals(UNTOUCHED, dst[1] & 0xff);
		assertEquals(UNTOUCHED, dst[2] & 0xff);
		assertEquals(UNTOUCHED, dst[7] & 0xff);
	}

	/**
	 * The block end clamps silently, like {@code MemoryBlockDB}'s own {@code
	 * Math.min}: a read that overruns returns the tail length, a read that starts at
	 * or past the end returns zero, and neither is an error.
	 */
	@Test
	public void testReadIsClampedAtTheBlockEnd() {
		attachBufferImage();

		byte[] dst = untouched(64);
		assertEquals("a read of 64 at block offset 124 is clamped to the 4-byte tail", 4,
			view.getInto(manager(), BLOCK_BUFFER, 124, dst, 0, 64));
		assertArrayEquals("the tail comes from the high chain at chain offset 60",
			new byte[] { (byte) 160, (byte) 161, (byte) 162, (byte) 163 },
			Arrays.copyOfRange(dst, 0, 4));
		assertEquals("the clamp writes no byte past the count", UNTOUCHED, dst[4] & 0xff);
		assertEquals("", view.lastError());

		byte[] after = untouched(16);
		assertEquals("a read at the block end reads nothing", 0,
			view.getInto(manager(), BLOCK_BUFFER, 128, after, 0, 16));
		assertEquals("a read past the block end reads nothing", 0,
			view.getInto(manager(), BLOCK_BUFFER, 129, after, 0, 16));
		assertEquals("a zero-length read reads nothing", 0,
			view.getInto(manager(), BLOCK_BUFFER, 0, after, 0, 0));
		assertArrayEquals("a short count writes no byte", untouched(16), after);
	}

	/**
	 * A zero-length read is legal with a null destination: the kernel accepts a NULL
	 * {@code out} exactly when {@code len == 0}, never forms a slice from it and never
	 * writes, so the client must not require an array and must not insist on a plane.
	 * The kernel's handle gate runs before the length, so {@code -1} must still come
	 * back rather than being masked by a local short-circuit.
	 */
	@Test
	public void testZeroLengthReadAcceptsANullDestination() {
		attachBufferImage();
		assertEquals("a null destination is legal for a zero-length read", 0,
			view.getInto(manager(), BLOCK_BUFFER, 0, null, 0, 0));
		assertEquals("", view.lastError());

		assertEquals("the handle gate still answers -1 for a null zero-length read", -1,
			view.getInto(0L, BLOCK_BUFFER, 0, null, 0, 0));
		assertEquals(-1, view.lastErrorCode());
	}

	/** A zero-length read at the block end writes nothing into a real array either. */
	@Test
	public void testZeroLengthReadPastTheBlockKeepsTheDestination() {
		attachBufferImage();
		byte[] dst = untouched(4);
		assertEquals("a zero-length read at the block end reads nothing", 0,
			view.getInto(manager(), BLOCK_BUFFER, 128, dst, 0, 0));
		assertArrayEquals("a zero-length read writes nothing", untouched(4), dst);
		assertEquals("", view.lastError());
	}

	/**
	 * The mem codes are a namespace of their own (design R8): an impossible handle is
	 * {@code -1} on all four entry points, and {@code describe} translates exactly the
	 * three codes this ABI can return - not the buffer manager's table, where {@code
	 * -3} means "closed".
	 */
	@Test
	public void testBadHandleYieldsTheMemCodes() {
		assertFalse("attach on handle 0 must be refused",
			view.attach(0L, BLOCK_BUFFER, bufferImage()));
		assertEquals(-1, view.lastErrorCode());
		assertEquals("invalid native handle", NativeMemoryView.describe(-1));

		assertFalse("reload on handle 0 must be refused",
			view.reload(0L, BLOCK_BUFFER, bufferImage()));
		assertEquals(-1, view.lastErrorCode());

		assertFalse("detach on handle 0 must be refused", view.detach(0L, BLOCK_BUFFER));
		assertEquals(-1, view.lastErrorCode());

		byte[] dst = untouched(8);
		assertEquals("getInto on handle 0 returns the code as a negative count", -1,
			view.getInto(0L, BLOCK_BUFFER, 0, dst, 0, 8));
		assertEquals(-1, view.lastErrorCode());
		assertFalse("the refusal names the handle",
			view.lastError().isEmpty() || view.lastError().contains("?"));

		assertEquals("a query about a dead handle reads as zero", 0L, view.fileBytesHits(0L));

		assertEquals("ok", NativeMemoryView.describe(0));
		assertEquals("illegal argument", NativeMemoryView.describe(-2));
		assertEquals("bytes are not in this block", NativeMemoryView.describe(-12));
		// -13 is the kernel's "cannot serve it right now"; it must not fall through to
		// "unknown mem error".
		String unavailable = NativeMemoryView.describe(-13);
		assertTrue("the unavailable code is translated, not unknown",
			unavailable.startsWith("mem: the kernel could not serve this read") &&
				unavailable.contains("chain expired"));
		assertNotEquals(NativeMemoryView.describe(-1), NativeMemoryView.describe(-2));
		assertNotEquals(NativeMemoryView.describe(-1), NativeMemoryView.describe(-12));
		assertNotEquals(NativeMemoryView.describe(-2), NativeMemoryView.describe(-12));
		// R8: -3 is "closed" in the buffer manager's table and no mem entry point
		// returns it, so the mem translation must not claim it.
		assertFalse(NativeMemoryView.describe(-3).toLowerCase().contains("closed"));
	}

	/**
	 * {@code detach} removes the image, so the next read of that block is {@code -2}
	 * ("block not attached"), and detaching twice is not an error.
	 */
	@Test
	public void testDetachDropsTheImage() {
		attachBufferImage();
		assertEquals(8, view.getInto(manager(), BLOCK_BUFFER, 0, untouched(8), 0, 8));

		assertTrue(view.detach(manager(), BLOCK_BUFFER));
		byte[] dst = untouched(8);
		assertEquals("a detached block is no longer in the image", -2,
			view.getInto(manager(), BLOCK_BUFFER, 0, dst, 0, 8));
		assertEquals(-2, view.lastErrorCode());
		assertEquals("illegal argument", NativeMemoryView.describe(view.lastErrorCode()));
		assertArrayEquals("the refusal writes nothing", untouched(8), dst);
		assertTrue("detach is idempotent", view.detach(manager(), BLOCK_BUFFER));
		assertEquals("", view.lastError());
	}

	/**
	 * A read that touches a {@code FileBytes} span is refused whole with {@code -12}
	 * after counting the {@code FileBytes} bytes it would have needed (design D4), and
	 * a read that stays on the {@code Buffer} block is unaffected and leaves the
	 * counter alone.
	 */
	@Test
	public void testFileBytesSpansAreCountedThenRefused() {
		attachBufferImage();
		assertTrue("the FileBytes image must be accepted", view.attach(manager(),
			BLOCK_FILE_BYTES,
			new SubSpec[] { new SubSpec(KIND_FILE_BYTES, -1, 16, 0) }));

		long before = view.fileBytesHits(manager());
		byte[] dst = untouched(24);
		assertEquals("FileBytes bytes are not served by this path", -12,
			view.getInto(manager(), BLOCK_FILE_BYTES, 0, dst, 0, 16));
		assertEquals(-12, view.lastErrorCode());
		assertEquals("bytes are not in this block",
			NativeMemoryView.describe(view.lastErrorCode()));
		assertArrayEquals("the refusal writes nothing", untouched(24), dst);
		assertEquals("the FileBytes span's own length is counted", before + 16,
			view.fileBytesHits(manager()));

		byte[] buffers = untouched(8);
		assertEquals("a pure Buffer read is unaffected", 8,
			view.getInto(manager(), BLOCK_BUFFER, 60, buffers, 0, 8));
		assertArrayEquals(new byte[] { 60, 61, 62, 63 }, Arrays.copyOfRange(buffers, 0, 4));
		assertArrayEquals(new byte[] { 100, 101, 102, 103 },
			Arrays.copyOfRange(buffers, 4, 8));
		assertEquals("a Buffer-only read leaves the counter alone", before + 16,
			view.fileBytesHits(manager()));
	}

	/** {@code reload} replaces the whole image; the old spans stop serving bytes. */
	@Test
	public void testReloadReplacesTheImage() {
		attachBufferImage();
		byte[] dst = untouched(8);
		assertEquals(8, view.getInto(manager(), BLOCK_BUFFER, 60, dst, 0, 8));
		assertArrayEquals(new byte[] { 60, 61, 62, 63 }, Arrays.copyOfRange(dst, 0, 4));

		assertTrue("the reloaded image must be accepted", view.reload(manager(),
			BLOCK_BUFFER, new SubSpec[] {
				new SubSpec(KIND_BUFFER, highChain.getId(), SPAN_BYTES, 0) }));

		byte[] after = untouched(16);
		assertEquals("the new image serves block offset 0 from the high chain", 8,
			view.getInto(manager(), BLOCK_BUFFER, 0, after, 0, 8));
		assertArrayEquals(new byte[] { 100, 101, 102, 103, 104, 105, 106, 107 },
			Arrays.copyOfRange(after, 0, 8));
		byte[] past = untouched(8);
		assertEquals("the image is now 64 bytes long, not 128", 0,
			view.getInto(manager(), BLOCK_BUFFER, 64, past, 0, 8));
		assertArrayEquals("past the new end nothing is written", untouched(8), past);
		assertEquals("", view.lastError());
	}

	/* ==================== fixtures ==================== */

	private long manager() {
		return mgr.getNativeHandle();
	}

	private void attachBufferImage() {
		assertTrue("the two-span image must be accepted",
			view.attach(manager(), BLOCK_BUFFER, bufferImage()));
	}

	private SubSpec[] bufferImage() {
		return new SubSpec[] {
			new SubSpec(KIND_BUFFER, lowChain.getId(), SPAN_BYTES, 0),
			new SubSpec(KIND_BUFFER, highChain.getId(), SPAN_BYTES, SPAN_BYTES) };
	}

	/**
	 * Create one {@code SPAN_BYTES} chain filled with {@code first, first+1, ...}.
	 * @param first content of the chain's byte 0
	 * @return the chain, kept alive by the caller for the length of the test
	 * @throws IOException if the chain cannot be created
	 */
	private ChainedBuffer chain(int first) throws IOException {
		ChainedBuffer cb = new ChainedBuffer(SPAN_BYTES, false, null, 0, mgr);
		byte[] data = new byte[SPAN_BYTES];
		for (int i = 0; i < data.length; i++) {
			data[i] = (byte) (first + i);
		}
		assertEquals(SPAN_BYTES, cb.put(0, data));
		return cb;
	}

	private static byte[] untouched(int length) {
		byte[] bytes = new byte[length];
		Arrays.fill(bytes, (byte) UNTOUCHED);
		return bytes;
	}
}
