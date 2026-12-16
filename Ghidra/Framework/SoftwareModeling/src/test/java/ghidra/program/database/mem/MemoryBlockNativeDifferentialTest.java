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
import static org.junit.Assume.assumeTrue;

import java.io.ByteArrayInputStream;
import java.util.*;

import org.junit.*;

import db.DBBuffer;
import db.DBHandle;
import db.NativeMemoryView;
import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.map.AddressMapDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.lang.*;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.Lock;
import ghidra.util.task.TaskMonitor;

/**
 * Pins the native block-read path against the Java one, read by read, over a fixed random corpus.
 * <p>
 * Every round builds the same block twice — once in a memory map opened with
 * {@code ghidra.db.nativeMem.enabled} off (the oracle) and once in a map opened with it on (the
 * candidate) — out of randomly chosen buffer, uninitialized, file-bytes, byte-mapped and
 * bit-mapped sub-block spans, then runs the same reads on both and compares the count, the bytes
 * and the exception. The switch is sampled when a memory map is constructed, so the two paths
 * cannot share one map and the test opens two.
 * <p>
 * A {@code FileBytes} span is served from the unmodified chain of the file it was cut from, but
 * only while every storage layer of that file is untouched: the first write to a file makes the
 * layered chain the truth, and the gate in {@code MemoryBlockDB.canRouteToNative} then refuses
 * every read that reaches a span of that file. The corpus draws both shapes — a file larger than
 * one database buffer, whose span is a window into it and which the kernel must serve, and a small
 * or already-written file, whose reads must stay in Java — and holds each to its own expectation:
 * the kernel's file-bytes counter must move by exactly the served bytes, and the expected gaps
 * must be counted apart from the fallback warnings.
 * <p>
 * The corpus is fixed ({@code new Random(20261207L)}, 300 rounds) so a failure names one round
 * that can be rebuilt exactly. Everything the Java path decides on its own is asserted against
 * the sub-block layout rather than against the other path: a read past the block end and a
 * destination array that is too small throw {@link IndexOutOfBoundsException}, a zero-length read
 * returns 0 and writes nothing, a read that runs off the block end is clamped to
 * {@code blockLen - offset}, and a read that reaches an uninitialized span throws
 * {@link MemoryAccessException}. The differential assertion is layered on top of that.
 * <p>
 * One case is held to the differential half only: the deliberate fault round at the end, which
 * drops a block image from the kernel to confirm that a refused kernel read still answers what the
 * Java path answers, warns once and latches. Every other round, including the ones that read a
 * bit-mapped span that does not start at offset 0, is asserted against the layout as well as
 * against the other path.
 * <p>
 * The whole class needs the native kernel: without {@link NativeMemoryView#tryLoad()} and without
 * a native buffer manager every test is skipped rather than failed.
 */
public class MemoryBlockNativeDifferentialTest extends AbstractGenericTest {

	/** The switch the production code reads, kept here so one place changes if it moves. */
	static final String SWITCH = "ghidra.db.nativeMem.enabled";

	/** Sub-block size of the fixture maps; smaller than the spans, so spans split into images. */
	private static final long MAX_SUB_BLOCK_SIZE = 16;

	/** The corpus seed. Changing it changes every round the report names. */
	private static final long SEED = 20261207L;

	private static final int ROUNDS = 300;

	/** Blocks of one round live in a 64 KiB slot: body at 0, mapped source at +32 KiB. */
	private static final long BASE = 0x10000000L;
	private static final long STRIDE = 0x10000L;
	private static final long SOURCE_OFFSET = 0x8000L;
	private static final int SOURCE_LEN = 64;

	/** Written into every destination array before a read, so "wrote nothing" is observable. */
	private static final byte SENTINEL = 0x5E;

	/**
	 * Size of a file-bytes source that the kernel is expected to serve. It has to exceed one
	 * database buffer, because only then is the file's storage layer an indexed chain that starts
	 * with no data node allocated — the one state in which the original chain still answers for
	 * every byte of the layer and the gate routes reads of it to the kernel.
	 */
	private static final int FB_SPARSE_SIZE = 0x8000;

	/** Filler of a file-bytes source, so the bytes a span does not cover are still defined. */
	private static final byte FB_FILLER = 0x30;

	/** Written into a file-bytes span that must stop being servable: not the filler, not random. */
	private static final byte FB_OVERWRITE = (byte) 0x99;

	/**
	 * How often the corpus drew a zero-length uninitialized span, which a block cannot hold (a
	 * sub-block image with no bytes is rejected), and widened it to one byte. Counted so the
	 * report can name the deviation instead of hiding it.
	 */
	private static int widenedUninitializedSpans;

	private static final int KIND_BUFFER = 0;
	private static final int KIND_UNINITIALIZED = 1;
	private static final int KIND_FILE_BYTES = 2;
	private static final int KIND_BYTE_MAPPED = 3;
	private static final int KIND_BIT_MAPPED = 4;
	private static final String[] KIND_NAMES =
		{ "buf", "uninit", "fb", "bytemap", "bitmap" };

	/** What the gate in {@code MemoryBlockDB.canRouteToNative} does with a read window. */
	private static final int ROUTING_SERVED = 0;
	private static final int ROUTING_NOT_A_BUFFER = 1;
	private static final int ROUTING_FILE_BYTES_GAP = 2;

	private static NativeMemoryView view;
	private static String ambientSwitch;

	private ProgramDB program;
	private int ptxID;
	private AddressFactory addressFactory;
	private AddressMapDB addrMap;
	private Lock lock;
	private Opened javaSide;
	private Opened nativeSide;

	@BeforeClass
	public static void loadNativeView() {
		view = NativeMemoryView.tryLoad();
		assumeTrue("native memory kernel is not available", view != null);
		ambientSwitch = System.getProperty(SWITCH);
	}

	@Before
	public void setUp() throws Exception {
		Language language = getLanguage("Toy:BE:64:default");
		program = new ProgramDB("Test", language, language.getDefaultCompilerSpec(), this);
		ptxID = program.startTransaction("test");

		addressFactory = language.getAddressFactory();
		addrMap = program.getAddressMap();
		lock = new Lock("Test");

		System.clearProperty(SWITCH);
		MemoryMapDB.resetMemFallbackWarnings();

		javaSide = open(false);
		nativeSide = open(true);
		assumeTrue("native buffer manager is not active in this JVM",
			javaSide.mgr != 0 && nativeSide.mgr != 0);
	}

	@After
	public void tearDown() throws Exception {
		if (ambientSwitch == null) {
			System.clearProperty(SWITCH);
		}
		else {
			System.setProperty(SWITCH, ambientSwitch);
		}
		if (javaSide != null) {
			javaSide.close();
		}
		if (nativeSide != null) {
			nativeSide.close();
		}
		program.endTransaction(ptxID, true);
		program.release(this);
		// the fault round leaves one warning behind; the counter is process-wide, so clear it
		MemoryMapDB.resetMemFallbackWarnings();
	}

	/**
	 * Builds {@code ROUNDS} random blocks, reads them the same way through both maps, and asserts
	 * that the candidate answers exactly what the oracle answers, on top of asserting that the
	 * oracle answers what the sub-block layout says it must.
	 */
	@Test
	public void testRandomReadsAgreeWithTheJavaPath() throws Exception {
		Random random = new Random(SEED);
		widenedUninitializedSpans = 0;
		Map<String, Integer> kindRounds = new TreeMap<>();
		int outOfRange = 0;
		int pastEnd = 0;
		int destinationTooSmall = 0;
		int zeroLength = 0;
		int clamped = 0;
		int uninitializedRefused = 0;
		int fileBytesJavaReads = 0;
		int fileBytesServedReads = 0;
		int servedNatively = 0;
		int bitMappedPastZero = 0;

		long expectedFileBytesHits = 0;
		long expectedFileBytesSkips = 0;
		long javaHitsBefore = view.fileBytesHits(javaSide.mgr);
		long nativeHitsBefore = view.fileBytesHits(nativeSide.mgr);
		long skipsBefore = MemoryBlockDB.getFileBytesSkipped();

		for (int round = 0; round < ROUNDS; round++) {
			Spec spec = Spec.random(random);
			long blockLen = spec.blockLen();
			for (int kind = 0; kind < KIND_NAMES.length; kind++) {
				if (spec.contains(kind)) {
					kindRounds.merge(KIND_NAMES[kind], 1, Integer::sum);
				}
			}

			Address start = address(BASE + round * STRIDE);
			Address source = address(BASE + round * STRIDE + SOURCE_OFFSET);
			MemoryBlockDB javaBlock = materialize(javaSide, spec, start, source, "j" + round);
			MemoryBlockDB nativeBlock = materialize(nativeSide, spec, start, source, "n" + round);
			assertEquals("round=" + round + " subs=[" + spec.describe() + "]: block length",
				blockLen, nativeBlock.getSize());

			/*
			 * A read anywhere, with a destination array exactly big enough: the only probe that
			 * crosses sub-block boundaries and the only one that reaches the clamp on its own.
			 */
			long offset = -8 + random.nextInt((int) blockLen + 16);
			int len = random.nextInt(8193);
			int dstOff = random.nextInt(16);
			String message = message(round, spec, offset, len);

			byte[] javaDst = sentinel(dstOff + len);
			byte[] nativeDst = sentinel(dstOff + len);
			Outcome javaOut = read(d -> javaBlock.getBytes(offset, d, dstOff, len), javaDst);
			Outcome nativeOut = read(d -> nativeBlock.getBytes(offset, d, dstOff, len), nativeDst);

			if (offset < 0 || offset >= blockLen) {
				outOfRange++;
				assertTrue(message + ": an offset outside the block must throw IndexOutOfBoundsException (java path)",
					javaOut.error instanceof IndexOutOfBoundsException);
				assertTrue(message + ": an offset outside the block must throw IndexOutOfBoundsException (native path)",
					nativeOut.error instanceof IndexOutOfBoundsException);
				assertArrayEquals(message + ": a refused read must not write (java path)",
					sentinel(dstOff + len), javaDst);
				assertSameOutcome(message, javaOut, nativeOut);
			}
			else {
				long windowEnd = offset + Math.min(len, blockLen - offset);
				boolean touchesUninitialized =
					len > 0 && spec.touches(KIND_UNINITIALIZED, offset, windowEnd);
				if (len == 0 || touchesUninitialized) {
					if (len > 0) {
						uninitializedRefused++;
						assertTrue(message + ": a read that reaches an uninitialized span must throw MemoryAccessException (java path)",
							javaOut.error instanceof MemoryAccessException);
						assertTrue(message + ": a read that reaches an uninitialized span must throw MemoryAccessException (native path)",
							nativeOut.error instanceof MemoryAccessException);
					}
					else {
						assertEquals(message + ": a zero-length read must return 0 (java path)", 0,
							javaOut.count);
						assertEquals(message + ": a zero-length read must return 0 (native path)", 0,
							nativeOut.count);
					}
					assertSameOutcome(message, javaOut, nativeOut);
				}
				else {
					int expected = (int) Math.min(len, blockLen - offset);
					assertNull(message + ": the java path must not fail: " + javaOut.error,
						javaOut.error);
					assertEquals(message + ": the java path must return min(len, blockLen - offset)",
						expected, javaOut.count);
					assertEquals(message + ": the native path must return the same count", expected,
						nativeOut.count);
					assertSameOutcome(message, javaOut, nativeOut);
					assertUntouchedTail(message, javaDst, dstOff + expected);
					assertUntouchedTail(message, nativeDst, dstOff + expected);
					if (spec.touches(KIND_FILE_BYTES, offset, windowEnd)) {
						if (spec.routingRefusal(offset, windowEnd) == ROUTING_SERVED) {
							fileBytesServedReads++;
						}
						else {
							fileBytesJavaReads++;
						}
					}
					else {
						servedNatively++;
					}
					if (spec.touchesBeyondZero(KIND_BIT_MAPPED, offset, windowEnd)) {
						bitMappedPastZero++;
					}
				}
			}
			expectedFileBytesHits += spec.fileBytesHits(offset, len, true);
			expectedFileBytesSkips += spec.fileBytesSkips(offset, len, true);

			/*
			 * A destination array that cannot hold dstOff + len bytes, at an offset that is inside
			 * the block: the destination check is what refuses the read, not the offset check.
			 */
			long insideOffset = nextLong(random, blockLen);
			int longLen = 1 + random.nextInt(8192);
			String shrunkMessage = message(round, spec, insideOffset, longLen);
			byte[] shrunkJava = sentinel(longLen - 1);
			byte[] shrunkNative = sentinel(longLen - 1);
			Outcome shrunkJavaOut =
				read(d -> javaBlock.getBytes(insideOffset, d, 0, longLen), shrunkJava);
			Outcome shrunkNativeOut =
				read(d -> nativeBlock.getBytes(insideOffset, d, 0, longLen), shrunkNative);
			destinationTooSmall++;
			assertTrue(shrunkMessage + ": a destination array too short for dstOff+len must throw IndexOutOfBoundsException (java path)",
				shrunkJavaOut.error instanceof IndexOutOfBoundsException);
			assertTrue(shrunkMessage + ": a destination array too short for dstOff+len must throw IndexOutOfBoundsException (native path)",
				shrunkNativeOut.error instanceof IndexOutOfBoundsException);
			assertArrayEquals(shrunkMessage + ": a refused read must not write",
				sentinel(longLen - 1), shrunkJava);
			assertSameOutcome(shrunkMessage, shrunkJavaOut, shrunkNativeOut);

			/*
			 * An offset at or past the block end, with a destination array that would have fit:
			 * only the offset check can refuse it.
			 */
			long pastOffset = blockLen + 1 + random.nextInt(8);
			int smallLen = 1 + random.nextInt(64);
			int smallDstOff = random.nextInt(4);
			String pastMessage = message(round, spec, pastOffset, smallLen);
			Outcome pastJavaOut = read(
				d -> javaBlock.getBytes(pastOffset, d, smallDstOff, smallLen),
				sentinel(smallDstOff + smallLen));
			Outcome pastNativeOut = read(
				d -> nativeBlock.getBytes(pastOffset, d, smallDstOff, smallLen),
				sentinel(smallDstOff + smallLen));
			pastEnd++;
			assertTrue(pastMessage + ": an offset at or past the block end must throw IndexOutOfBoundsException (java path)",
				pastJavaOut.error instanceof IndexOutOfBoundsException);
			assertTrue(pastMessage + ": an offset at or past the block end must throw IndexOutOfBoundsException (native path)",
				pastNativeOut.error instanceof IndexOutOfBoundsException);
			assertSameOutcome(pastMessage, pastJavaOut, pastNativeOut);

			/*
			 * A zero-length read at an offset inside the block: returns 0 and writes nothing.
			 */
			long zeroOffset = nextLong(random, blockLen);
			int zeroDstOff = random.nextInt(16);
			String zeroMessage = message(round, spec, zeroOffset, 0);
			Outcome zeroJavaOut =
				read(d -> javaBlock.getBytes(zeroOffset, d, zeroDstOff, 0), sentinel(zeroDstOff));
			Outcome zeroNativeOut =
				read(d -> nativeBlock.getBytes(zeroOffset, d, zeroDstOff, 0), sentinel(zeroDstOff));
			zeroLength++;
			assertEquals(zeroMessage + ": a zero-length read must return 0 (java path)", 0,
				zeroJavaOut.count);
			assertEquals(zeroMessage + ": a zero-length read must return 0 (native path)", 0,
				zeroNativeOut.count);
			assertArrayEquals(zeroMessage + ": a zero-length read must not write (java path)",
				sentinel(zeroDstOff), zeroJavaOut.dst);
			assertArrayEquals(zeroMessage + ": a zero-length read must not write (native path)",
				sentinel(zeroDstOff), zeroNativeOut.dst);

			/*
			 * A read that starts inside the last span and asks for more than is left: the tail is
			 * clamped to blockLen - offset. The generator never leaves an uninitialized span last,
			 * so the clamped window is always readable and the count is assertable.
			 */
			int lastIndex = spec.spans.size() - 1;
			Span lastSpan = spec.spans.get(lastIndex);
			long clampOffset = spec.offsets[lastIndex] + random.nextInt(lastSpan.len);
			int clampLen = (int) (blockLen - clampOffset) + 1 + random.nextInt(4096);
			int clampDstOff = random.nextInt(8);
			int clampExpected = (int) (blockLen - clampOffset);
			String clampMessage = message(round, spec, clampOffset, clampLen);
			byte[] clampJavaDst = sentinel(clampDstOff + clampLen);
			byte[] clampNativeDst = sentinel(clampDstOff + clampLen);
			Outcome clampJavaOut =
				read(d -> javaBlock.getBytes(clampOffset, d, clampDstOff, clampLen), clampJavaDst);
			Outcome clampNativeOut =
				read(d -> nativeBlock.getBytes(clampOffset, d, clampDstOff, clampLen), clampNativeDst);
			clamped++;
			assertNull(clampMessage + ": the java path must not fail: " + clampJavaOut.error,
				clampJavaOut.error);
			assertEquals(clampMessage + ": a read past the block end must be clamped to blockLen - offset",
				clampExpected, clampJavaOut.count);
			assertEquals(clampMessage + ": the native path must clamp to the same count", clampExpected,
				clampNativeOut.count);
			assertSameOutcome(clampMessage, clampJavaOut, clampNativeOut);
			assertUntouchedTail(clampMessage, clampJavaDst, clampDstOff + clampExpected);
			assertUntouchedTail(clampMessage, clampNativeDst, clampDstOff + clampExpected);
			expectedFileBytesHits += spec.fileBytesHits(clampOffset, clampLen, true);
			expectedFileBytesSkips += spec.fileBytesSkips(clampOffset, clampLen, true);

			/*
			 * getByte has its own native attempt. It reads through the block's memory map when the
			 * span is mapped, which is the one place where the two paths could disagree silently.
			 */
			long byteOffset = nextLong(random, blockLen);
			String byteMessage = message(round, spec, byteOffset, 1);
			boolean uninitializedByte =
				spec.touches(KIND_UNINITIALIZED, byteOffset, byteOffset + 1);
			try {
				byte javaByte = javaBlock.getByte(byteOffset);
				byte nativeByte = nativeBlock.getByte(byteOffset);
				assertFalse(byteMessage + ": an uninitialized span must not answer with a value",
					uninitializedByte);
				assertEquals(byteMessage + ": getByte must agree", javaByte, nativeByte);
			}
			catch (MemoryAccessException e) {
				assertTrue(byteMessage + ": only a read of an uninitialized span may fail",
					uninitializedByte);
			}
			expectedFileBytesHits += spec.fileBytesHits(byteOffset, 1, true);
			expectedFileBytesSkips += spec.fileBytesSkips(byteOffset, 1, true);
		}

		/*
		 * The kernel serves exactly the file-bytes bytes the layout allows and nothing else: a
		 * span cut from a file whose layers are all untouched is read from the file's original
		 * chain, and every other file-bytes read is refused by the Java gate before any downcall.
		 * Both expectations are accumulated here from the block layouts, not read back from the
		 * kernel. The refusals are expected gaps, not faults: the bytes are there and the Java path
		 * answers them, so they are counted on their own and must not raise a fallback warning.
		 */
		long servedFileBytesHits = view.fileBytesHits(nativeSide.mgr) - nativeHitsBefore;
		long countedGaps = MemoryBlockDB.getFileBytesSkipped() - skipsBefore;
		assertEquals("the kernel must serve the file-bytes bytes the model expects",
			expectedFileBytesHits, servedFileBytesHits);
		assertTrue("the corpus must exercise file-bytes spans the kernel serves: hits=" +
			servedFileBytesHits + " gaps=" + countedGaps, servedFileBytesHits > 0);
		assertEquals("every file-bytes read the gate refuses must be counted once",
			expectedFileBytesSkips, countedGaps);
		assertTrue("the corpus must exercise file-bytes spans that stay in java: hits=" +
			servedFileBytesHits + " gaps=" + countedGaps, countedGaps > 0);
		if (javaSide.mgr != nativeSide.mgr) {
			assertEquals("the java map must never reach the kernel", javaHitsBefore,
				view.fileBytesHits(javaSide.mgr));
		}
		assertEquals("no read may be recorded as a fallback fault",
			0L, MemoryMapDB.getMemFallbackWarnings());

		/*
		 * The fault path, end to end: the image is dropped from the kernel under the block's feet,
		 * so the next read the gate routes to the kernel is refused there. That is a fault, not an
		 * expected gap, so the block latches itself unusable and answers from the Java path. What
		 * the caller sees must be exactly what the Java map answers, and the process-wide counter
		 * must move once - a latched block must not warn on every later read. The fixture holds
		 * buffer spans only: the drop has to land on a read the gate routes to the kernel, and a
		 * file-bytes span the kernel cannot answer would keep that read in Java.
		 */
		List<Span> faultSpans = Arrays.asList(
			new Span(KIND_BUFFER, 32, filled(32), -1),
			new Span(KIND_BUFFER, 32, filled(32), -1),
			new Span(KIND_BUFFER, 32, filled(32), -1));
		Spec faultSpec = new Spec(faultSpans, new byte[SOURCE_LEN]);
		MemoryBlockDB faultJava = materialize(javaSide, faultSpec,
			address(BASE + ROUNDS * STRIDE), address(BASE + ROUNDS * STRIDE + SOURCE_OFFSET),
			"fault-j");
		MemoryBlockDB faultNative = materialize(nativeSide, faultSpec,
			address(BASE + ROUNDS * STRIDE), address(BASE + ROUNDS * STRIDE + SOURCE_OFFSET),
			"fault-n");

		// attaches the image, so the drop below lands on a block the kernel already knows
		assertEquals("the fault fixture must be served by the kernel first", 32,
			faultNative.getBytes(0, new byte[32], 0, 32));
		long faultsBefore = MemoryMapDB.getMemFallbackWarnings();
		view.detach(nativeSide.mgr, (int) faultNative.getID());

		byte[] faultJavaDst = sentinel(32);
		byte[] faultNativeDst = sentinel(32);
		Outcome faultJavaOut = read(d -> faultJava.getBytes(0, d, 0, 32), faultJavaDst);
		Outcome faultNativeOut = read(d -> faultNative.getBytes(0, d, 0, 32), faultNativeDst);
		assertNull("the java map must answer the fault fixture", faultJavaOut.error);
		assertEquals("the java map must answer 32 bytes", 32, faultJavaOut.count);
		assertSameOutcome("after the image is dropped from the kernel", faultJavaOut,
			faultNativeOut);
		assertEquals("a refused kernel read must be recorded as one fault", faultsBefore + 1,
			MemoryMapDB.getMemFallbackWarnings());

		Outcome latchedOut = read(d -> faultNative.getBytes(0, d, 0, 32), sentinel(32));
		assertSameOutcome("a latched block must keep answering like the java path", faultJavaOut,
			latchedOut);
		assertEquals("a latched block must not warn again", faultsBefore + 1,
			MemoryMapDB.getMemFallbackWarnings());
		long faultsRecorded = MemoryMapDB.getMemFallbackWarnings() - faultsBefore;

		String stats = "rounds=" + ROUNDS + " kinds=" + kindRounds + " outOfRange=" + outOfRange +
			" pastEnd=" + pastEnd + " destinationTooSmall=" + destinationTooSmall + " zeroLength=" +
			zeroLength + " clamped=" + clamped + " uninitializedRefused=" + uninitializedRefused +
			" fileBytesJavaReads=" + fileBytesJavaReads + " fileBytesServedReads=" +
			fileBytesServedReads + " servedNatively=" + servedNatively + " bitMappedPastZero=" +
			bitMappedPastZero +
			" widenedZeroLengthUninitialized=" + widenedUninitializedSpans + " faults=" +
			faultsRecorded +
			" fileBytesHits=" + servedFileBytesHits + " fileBytesGaps=" + countedGaps;
		System.out.println("MemoryBlockNativeDifferentialTest: " + stats);

		assertEquals("every sub-block kind must appear in the corpus", KIND_NAMES.length,
			kindRounds.size());
		for (String kind : KIND_NAMES) {
			assertTrue("kind " + kind + " must appear in the corpus: " + stats,
				kindRounds.getOrDefault(kind, 0) >= 20);
		}
		assertTrue("the corpus must exercise an offset outside the block: " + stats,
			outOfRange >= 10);
		assertTrue("the corpus must exercise an uninitialized span: " + stats,
			uninitializedRefused >= 20);
		assertTrue("the corpus must exercise a file-bytes read that stays in Java: " + stats,
			fileBytesJavaReads >= 20);
		assertTrue("the corpus must exercise a file-bytes read the kernel serves: " + stats,
			fileBytesServedReads >= 20);
		assertTrue("the corpus must reach a bit-mapped span that does not start at offset 0: " +
			stats, bitMappedPastZero >= 5);
		assertEquals("every round must run the past-the-end probe", ROUNDS, pastEnd);
		assertEquals("every round must run the too-small destination probe", ROUNDS,
			destinationTooSmall);
		assertEquals("every round must run the zero-length probe", ROUNDS, zeroLength);
		assertEquals("every round must run the clamped-tail probe", ROUNDS, clamped);
	}

	/**
	 * The one shape the round corpus can only reach by chance: a bit-mapped span that does not
	 * start at offset 0. {@code BitMappedSubMemoryBlock.getBytes} used to hand the bit reader the
	 * block-relative offset instead of the sub-block offset, so a read of this window answered
	 * with the bits of a source byte further along - silently while the source lasted, and with a
	 * {@link MemoryAccessException} once it did not, while {@code getByte} on the very same offsets
	 * read the right bits. Both maps are checked here, and the batch answer is pinned against the
	 * single-byte reads and against the bits of the source byte the window actually names, so
	 * neither map can hide the mistake behind the other.
	 */
	@Test
	public void testBitMappedSpanPastZeroReadsItsOwnWindow() throws Exception {
		byte[] source = randomBytes(new Random(4242L), SOURCE_LEN);
		// bits 1..4 of these two bytes differ in every position the witness reads below
		source[0] = (byte) 0x2d;
		source[1] = (byte) 0x96;

		long subBlockOffset = 8;
		int len = 4;
		long offset = subBlockOffset + 1;
		List<Span> spans = Arrays.asList(
			new Span(KIND_BUFFER, (int) subBlockOffset, filled((int) subBlockOffset), -1),
			new Span(KIND_BIT_MAPPED, 16, null, 0));
		Spec spec = new Spec(spans, source);
		long slot = BASE + (ROUNDS + 1) * STRIDE;
		MemoryBlockDB javaBlock = materialize(javaSide, spec, address(slot),
			address(slot + SOURCE_OFFSET), "bitmap-j");
		MemoryBlockDB nativeBlock = materialize(nativeSide, spec, address(slot),
			address(slot + SOURCE_OFFSET), "bitmap-n");

		String message = "a bit-mapped span at block offset " + subBlockOffset +
			" must read its own window: offset=" + offset + " len=" + len;

		byte[] expected = new byte[len];
		byte[] misread = new byte[len];
		for (int i = 0; i < len; i++) {
			expected[i] = (byte) ((source[0] >> (1 + i)) & 1);
			misread[i] = (byte) ((source[1] >> (1 + i)) & 1);
		}
		assertFalse(message + ": the witness must be able to tell the two source bytes apart",
			Arrays.equals(expected, misread));

		byte[] javaDst = sentinel(len);
		byte[] nativeDst = sentinel(len);
		Outcome javaOut = read(d -> javaBlock.getBytes(offset, d, 0, len), javaDst);
		Outcome nativeOut = read(d -> nativeBlock.getBytes(offset, d, 0, len), nativeDst);
		assertNull(message + ": the java path must not fail: " + javaOut.error, javaOut.error);
		assertEquals(message + ": the java path must copy the whole window", len, javaOut.count);
		assertSameOutcome(message, javaOut, nativeOut);
		assertArrayEquals(message + ": the batch read must copy the bits of its own source byte",
			expected, javaDst);
		assertArrayEquals(message + ": the native path must copy the same bits", expected,
			nativeDst);

		byte[] javaOneByOne = new byte[len];
		byte[] nativeOneByOne = new byte[len];
		for (int i = 0; i < len; i++) {
			javaOneByOne[i] = javaBlock.getByte(offset + i);
			nativeOneByOne[i] = nativeBlock.getByte(offset + i);
		}
		assertArrayEquals(message + ": one-by-one reads must name the same source byte", expected,
			javaOneByOne);
		assertArrayEquals(message + ": the batch read must equal the one-by-one reads", javaOneByOne,
			javaDst);
		assertArrayEquals(message + ": the native batch read must equal the native one-by-one reads",
			nativeOneByOne, nativeDst);
	}

	/**
	 * A block that carries a {@code FileBytes} span the kernel cannot answer is never handed to
	 * the kernel for a read that reaches that span. The file here is 64 bytes long, smaller than
	 * one database buffer, so its single storage node is allocated as soon as the file exists: no
	 * layer is untouched, the original chain no longer stands for the file's bytes, and the gate
	 * answers null for the span. This pins the consequences of the gate on one fixed block: the
	 * bytes the span answers are the ones the Java map answers and the ones the file was created
	 * from, the kernel's file-bytes counter never moves, each refusal is counted as an expected
	 * gap, and no image is pushed for the block.
	 */
	@Test
	public void testFileBytesSpanTooSmallToBeServedIsNotRouted() throws Exception {
		byte[] fileBytesData = new byte[64];
		for (int i = 0; i < fileBytesData.length; i++) {
			fileBytesData[i] = (byte) (0x40 + i);
		}
		byte[] head = filled(16, (byte) 0x11);
		List<Span> spans = Arrays.asList(
			new Span(KIND_BUFFER, 16, head, -1),
			new Span(KIND_FILE_BYTES, 64, fileBytesData, -1),
			new Span(KIND_BUFFER, 16, filled(16, (byte) 0x22), -1));
		Spec spec = new Spec(spans, randomBytes(new Random(7331L), SOURCE_LEN));
		long slot = BASE + (ROUNDS + 2) * STRIDE;
		MemoryBlockDB javaBlock = materialize(javaSide, spec, address(slot),
			address(slot + SOURCE_OFFSET), "fb-j");
		MemoryBlockDB nativeBlock = materialize(nativeSide, spec, address(slot),
			address(slot + SOURCE_OFFSET), "fb-n");

		long hitsBefore = view.fileBytesHits(nativeSide.mgr);
		long skipsBefore = MemoryBlockDB.getFileBytesSkipped();

		// a window entirely inside the FileBytes span, at 19..39 of the block
		byte[] insideJava = sentinel(20);
		byte[] insideNative = sentinel(20);
		assertEquals("a read inside the FileBytes span (java path)", 20,
			javaBlock.getBytes(19, insideJava, 0, 20));
		assertEquals("a read inside the FileBytes span (native path)", 20,
			nativeBlock.getBytes(19, insideNative, 0, 20));
		assertArrayEquals("a FileBytes read must answer what the java path answers", insideJava,
			insideNative);
		assertArrayEquals("a FileBytes read must answer the bytes the file was created from",
			Arrays.copyOfRange(fileBytesData, 3, 23), insideNative);

		// a window that starts in the buffer span and crosses into the FileBytes span
		byte[] crossingJava = sentinel(16);
		byte[] crossingNative = sentinel(16);
		assertEquals("a read crossing into the FileBytes span (java path)", 16,
			javaBlock.getBytes(8, crossingJava, 0, 16));
		assertEquals("a read crossing into the FileBytes span (native path)", 16,
			nativeBlock.getBytes(8, crossingNative, 0, 16));
		assertArrayEquals("a crossing read must answer what the java path answers", crossingJava,
			crossingNative);
		byte[] crossingExpected = new byte[16];
		System.arraycopy(head, 8, crossingExpected, 0, 8);
		System.arraycopy(fileBytesData, 0, crossingExpected, 8, 8);
		assertArrayEquals("a crossing read must answer head bytes then file bytes",
			crossingExpected, crossingNative);

		// the single-byte probe getByte makes on its own
		assertEquals("a single FileBytes byte must come from the java path", fileBytesData[40],
			nativeBlock.getByte(16 + 40));

		assertEquals("a FileBytes read must not be counted by the kernel", hitsBefore,
			view.fileBytesHits(nativeSide.mgr));
		assertEquals("each gated read must be counted as one expected gap", 3L,
			MemoryBlockDB.getFileBytesSkipped() - skipsBefore);
		assertEquals("a gated read is not a fault", 0L, MemoryMapDB.getMemFallbackWarnings());
		assertTrue("no image may be pushed for a block every read of which is gated",
			view.getInto(nativeSide.mgr, (int) nativeBlock.getID(), 0, new byte[1], 0, 1) < 0);
		assertEquals("a gated read must not latch a fault code", 0,
			nativeBlock.getNativeFaultCode());
	}

	/* ==================== assertions ==================== */

	private static void assertSameOutcome(String message, Outcome javaOut, Outcome nativeOut) {
		if (javaOut.error != null) {
			assertNotNull(message + ": the native path must fail where the java path fails",
				nativeOut.error);
			assertEquals(message + ": the native path must throw the same type; java=" +
				javaOut.error.getClass().getSimpleName() + " native=" +
				nativeOut.error.getClass().getSimpleName(), javaOut.error.getClass(),
				nativeOut.error.getClass());
			assertArrayEquals(message + ": both paths must leave the destination as they found it",
				javaOut.dst, nativeOut.dst);
			return;
		}
		assertNull(message + ": the native path must not fail; java returned " + javaOut.count,
			nativeOut.error);
		assertEquals(message + ": count", javaOut.count, nativeOut.count);
		assertArrayEquals(message + ": bytes", javaOut.dst, nativeOut.dst);
	}

	private static void assertUntouchedTail(String message, byte[] dst, int from) {
		for (int i = from; i < dst.length; i++) {
			if (dst[i] != SENTINEL) {
				fail(message + ": byte " + i + " beyond the copied range must not be written, was " +
					Byte.toUnsignedInt(dst[i]));
			}
		}
	}

	private static String message(int round, Spec spec, long offset, int len) {
		return "round=" + round + " subs=[" + spec.describe() + "] offset=" + offset + " len=" + len;
	}

	/* ==================== the two memory maps ==================== */

	private static final class Opened {
		final MemoryMapDB mem;
		final MemoryMapDBAdapter adapter;
		final DBHandle handle;
		final long mgr;
		final long txID;

		Opened(MemoryMapDB mem, MemoryMapDBAdapter adapter, DBHandle handle, long mgr,
				long txID) {
			this.mem = mem;
			this.adapter = adapter;
			this.handle = handle;
			this.mgr = mgr;
			this.txID = txID;
		}

		void close() throws Exception {
			handle.endTransaction(txID, true);
			handle.close();
		}
	}

	/**
	 * Opens a memory map over a fresh handle with the native switch in the given state. Each map
	 * gets its own handle so that the two paths also get their own native buffer manager: the
	 * kernel's file-bytes counter then belongs to exactly one of them.
	 * @param nativeOn true to enable native block reads for the new memory map
	 * @return the new memory map and the handle that owns it
	 * @throws Exception if the map cannot be opened
	 */
	private Opened open(boolean nativeOn) throws Exception {
		if (nativeOn) {
			System.setProperty(SWITCH, "true");
		}
		else {
			System.clearProperty(SWITCH);
		}
		DBHandle handle = new DBHandle();
		long txID = handle.startTransaction();
		long mgr = handle.getNativeBufferMgrHandle();
		MemoryMapDB memory = new MemoryMapDB(handle, addrMap, true, lock);
		MemoryMapDBAdapter adapter =
			new MemoryMapDBAdapterV3(handle, memory, MAX_SUB_BLOCK_SIZE, true);
		memory.init(adapter, new FileBytesAdapterV0(handle, true));
		memory.setDomainObject(program);
		System.clearProperty(SWITCH);
		return new Opened(memory, adapter, handle, mgr, txID);
	}

	private Address address(long offset) {
		return addressFactory.getDefaultAddressSpace().getAddress(offset);
	}

	private static Language getLanguage(String languageName) throws LanguageNotFoundException {
		LanguageService languageService = DefaultLanguageService.getLanguageService();
		return languageService.getLanguage(new LanguageID(languageName));
	}

	/**
	 * Builds the block a spec describes in the given map: the mapped source block through the
	 * public API (a mapped span resolves its source through the map, so the source has to be in
	 * the map's address set), then the block itself through the adapter, which is the only way to
	 * get arbitrary sub-block kinds in one block — {@code join} refuses blocks that differ in
	 * initialized-ness and refuses mapped blocks, and initialize/uninitialize replace every
	 * sub-block at once.
	 * @param side the memory map to build in
	 * @param spec the layout to build
	 * @param start the block start address
	 * @param source the mapped source block start address
	 * @param tag a unique name prefix
	 * @return the new block
	 * @throws Exception if the records cannot be created
	 */
	private MemoryBlockDB materialize(Opened side, Spec spec, Address start, Address source,
			String tag) throws Exception {
		side.mem.createInitializedBlock(tag + "-src", source,
			new ByteArrayInputStream(spec.source), SOURCE_LEN, TaskMonitor.DUMMY, false);

		List<SubMemoryBlock> subBlocks = new ArrayList<>();
		MemoryMapDBAdapter adapter = side.adapter;
		for (int i = 0; i < spec.spans.size(); i++) {
			Span span = spec.spans.get(i);
			long offset = spec.offsets[i];
			switch (span.kind) {
				case KIND_BUFFER: {
					DBBuffer buffer = side.handle.createBuffer(span.len);
					buffer.put(0, span.data);
					subBlocks.add(new BufferSubMemoryBlock(adapter,
						adapter.createSubBlockRecord(0, offset, span.len,
							MemoryMapDBAdapter.SUB_TYPE_BUFFER, buffer.getId(), 0)));
					break;
				}
				case KIND_UNINITIALIZED: {
					subBlocks.add(new UninitializedSubMemoryBlock(adapter,
						adapter.createSubBlockRecord(0, offset, span.len,
							MemoryMapDBAdapter.SUB_TYPE_UNINITIALIZED, 0, 0)));
					break;
				}
				case KIND_FILE_BYTES: {
					int fileSize = span.fileSize > 0 ? span.fileSize : span.len;
					byte[] content = new byte[fileSize];
					Arrays.fill(content, FB_FILLER);
					System.arraycopy(span.data, 0, content, (int) span.fileOff, span.len);
					FileBytes fileBytes = side.mem.createFileBytes(tag + "-fb" + i, 0, fileSize,
						new ByteArrayInputStream(content), TaskMonitor.DUMMY);
					if (span.overwritten) {
						fileBytes.putByte(span.fileOff + span.len / 2, FB_OVERWRITE);
					}
					subBlocks.add(new FileBytesSubMemoryBlock(adapter,
						adapter.createSubBlockRecord(0, offset, span.len,
							MemoryMapDBAdapter.SUB_TYPE_FILE_BYTES, (int) fileBytes.getId(),
							span.fileOff)));
					break;
				}
				case KIND_BYTE_MAPPED: {
					subBlocks.add(new ByteMappedSubMemoryBlock(adapter,
						adapter.createSubBlockRecord(0, offset, span.len,
							MemoryMapDBAdapter.SUB_TYPE_BYTE_MAPPED, 0,
							addrMap.getKey(source.add(span.sourceOff), true))));
					break;
				}
				default: {
					subBlocks.add(new BitMappedSubMemoryBlock(adapter,
						adapter.createSubBlockRecord(0, offset, span.len,
							MemoryMapDBAdapter.SUB_TYPE_BIT_MAPPED, 0,
							addrMap.getKey(source.add(span.sourceOff), true))));
					break;
				}
			}
		}
		return adapter.createBlock(tag + "-blk", start, spec.blockLen(), 0, subBlocks);
	}

	/* ==================== the corpus ==================== */

	/** One sub-block span of a block: its kind, its length and what its bytes are. */
	private static final class Span {
		final int kind;
		final int len;
		final byte[] data;
		final long sourceOff;
		/** Size of the file a file-bytes span is cut from; 0 means "no bigger than the span". */
		final int fileSize;
		/** Offset of the span's first byte inside that file. */
		final long fileOff;
		/** True if one byte of the span's window is overwritten once the file exists. */
		final boolean overwritten;

		Span(int kind, int len, byte[] data, long sourceOff) {
			this(kind, len, data, sourceOff, 0, 0, false);
		}

		Span(int kind, int len, byte[] data, long sourceOff, int fileSize, long fileOff,
				boolean overwritten) {
			this.kind = kind;
			this.len = len;
			this.data = data;
			this.sourceOff = sourceOff;
			this.fileSize = fileSize;
			this.fileOff = fileOff;
			this.overwritten = overwritten;
		}

		/**
		 * True if the kernel may answer this span's bytes, which one bit decides: has anything
		 * ever been written into the file's layered chain. A file no bigger than one database
		 * buffer is not servable even before any write, because its single storage node is
		 * allocated when the chain is built — the corpus draws those files with
		 * {@code fileSize == 0} and the model never expects a served byte from them.
		 * @return true if the kernel holds this span's bytes
		 */
		boolean isServed() {
			return fileSize > 0 && !overwritten;
		}
	}

	/** One block in the corpus, in the shape a reader finds in the sub-block table. */
	private static final class Spec {
		final List<Span> spans;
		final long[] offsets;
		final byte[] source;
		private final long blockLen;

		Spec(List<Span> spans, byte[] source) {
			this.spans = spans;
			this.source = source;
			this.offsets = new long[spans.size()];
			long offset = 0;
			for (int i = 0; i < spans.size(); i++) {
				offsets[i] = offset;
				offset += spans.get(i).len;
			}
			this.blockLen = offset;
		}

		long blockLen() {
			return blockLen;
		}

		boolean contains(int kind) {
			for (Span span : spans) {
				if (span.kind == kind) {
					return true;
				}
			}
			return false;
		}

		/** True if a span of the given kind overlaps {@code [from, to)}. */
		boolean touches(int kind, long from, long to) {
			for (int i = 0; i < spans.size(); i++) {
				Span span = spans.get(i);
				if (span.kind == kind && offsets[i] < to && offsets[i] + span.len > from) {
					return true;
				}
			}
			return false;
		}

		/**
		 * True if a span of the given kind that does not start at offset 0 overlaps
		 * {@code [from, to)}. A bit-mapped span read that way is the case the sub-block offset fix
		 * changed, so the corpus counts those rounds.
		 * @param kind the sub-block kind to look for
		 * @param from first block offset of the read window
		 * @param to end of the read window
		 * @return true if the window reaches such a span
		 */
		boolean touchesBeyondZero(int kind, long from, long to) {
			for (int i = 0; i < spans.size(); i++) {
				Span span = spans.get(i);
				if (span.kind == kind && offsets[i] > 0 && offsets[i] < to &&
					offsets[i] + span.len > from) {
					return true;
				}
			}
			return false;
		}

		/**
		 * The number of file-bytes bytes the kernel counts for a read of {@code len} bytes at
		 * {@code offset}, modelled from the block layout. The kernel serves a file-bytes span from
		 * the file's original chain while every one of its storage layers is untouched, and the
		 * image builder cuts the span into one window per layer with the layer-relative start as
		 * the window's chain base, so the kernel can answer any byte of it. The counter moves by
		 * exactly the bytes of the window that fall inside such a span, and only when the gate
		 * routes the read at all.
		 * @param offset requested offset within the block
		 * @param len requested length
		 * @param nativeOn whether the map was opened with the switch on
		 * @return the expected increment of the kernel's file-bytes counter
		 */
		long fileBytesHits(long offset, int len, boolean nativeOn) {
			if (!nativeOn || len <= 0 || offset < 0 || offset >= blockLen) {
				return 0;
			}
			if (!isInitializedKernelSpan(spans.get(0))) {
				// the block itself never qualifies: the gate looks at the first span only
				return 0;
			}
			long end = offset + Math.min(len, blockLen - offset);
			if (routingRefusal(offset, end) != ROUTING_SERVED) {
				// the read stays in Java: the gate refuses it before any downcall
				return 0;
			}
			long hits = 0;
			for (int i = 0; i < spans.size(); i++) {
				Span span = spans.get(i);
				if (span.kind != KIND_FILE_BYTES || !span.isServed()) {
					continue;
				}
				long from = Math.max(offset, offsets[i]);
				long to = Math.min(end, offsets[i] + span.len);
				if (to > from) {
					hits += to - from;
				}
			}
			return hits;
		}

		/**
		 * How many times the gate refuses a read over a file-bytes span that the kernel cannot
		 * answer, modelled from the block layout: once per read the gate actually sees, never
		 * otherwise. The refusal is an expected gap, counted by the block itself and not by the
		 * fallback warning counter.
		 * @param offset requested offset within the block
		 * @param len requested length
		 * @param nativeOn whether the map was opened with the switch on
		 * @return 1 if the read is expected to be refused by the gate, 0 otherwise
		 */
		int fileBytesSkips(long offset, int len, boolean nativeOn) {
			if (!nativeOn || len <= 0 || offset < 0 || offset >= blockLen) {
				return 0;
			}
			if (!isInitializedKernelSpan(spans.get(0))) {
				return 0;
			}
			long end = offset + Math.min(len, blockLen - offset);
			return routingRefusal(offset, end) == ROUTING_FILE_BYTES_GAP ? 1 : 0;
		}

		/**
		 * What the gate does with a read window, walked the way {@code canRouteToNative} walks the
		 * sub-blocks: from the span that holds the window's first byte forward, stopping at the
		 * first span it refuses. The order matters: a window that reaches an uninitialized span is
		 * refused for that reason, not for a file-bytes gap further on. C5d serves mapped spans
		 * through the kernel, so they no longer refuse a window.
		 * @param from first block offset of the read window
		 * @param to end of the read window
		 * @return {@link #ROUTING_SERVED}, {@link #ROUTING_NOT_A_BUFFER} or
		 *         {@link #ROUTING_FILE_BYTES_GAP}
		 */
		int routingRefusal(long from, long to) {
			for (int i = firstSpanAt(from); i < spans.size(); i++) {
				if (offsets[i] >= to) {
					break;
				}
				Span span = spans.get(i);
				if (!isInitializedKernelSpan(span)) {
					return ROUTING_NOT_A_BUFFER;
				}
				if (span.kind == KIND_FILE_BYTES && !span.isServed()) {
					return ROUTING_FILE_BYTES_GAP;
				}
			}
			return ROUTING_SERVED;
		}

		/**
		 * The index of the span that holds {@code offset}.
		 * @param offset block offset
		 * @return the index of the containing span
		 */
		private int firstSpanAt(long offset) {
			for (int i = 0; i < spans.size(); i++) {
				if (offsets[i] + spans.get(i).len > offset) {
					return i;
				}
			}
			return spans.size() - 1;
		}

		private static boolean isInitializedKernelSpan(Span span) {
			// C5d: mapped spans are kernel-routable once their source images are attached, so
			// only an uninitialized span keeps a window on the Java side.
			return span.kind != KIND_UNINITIALIZED;
		}

		String describe() {
			StringBuilder builder = new StringBuilder();
			for (int i = 0; i < spans.size(); i++) {
				if (i > 0) {
					builder.append(' ');
				}
				builder.append(KIND_NAMES[spans.get(i).kind]).append(':').append(spans.get(i).len)
						.append('@')
						.append(offsets[i]);
			}
			return builder.toString();
		}

		/**
		 * True if the last span cannot answer the clamped-tail probe, which reads at an offset
		 * inside that span with a length that runs off the end of the block: an uninitialized span
		 * throws instead of copying, so it cannot carry a strict length check.
		 * @return true if a readable tail guard has to be appended
		 */
		boolean needsTailGuard() {
			return spans.get(spans.size() - 1).kind == KIND_UNINITIALIZED;
		}

		/**
		 * Draws one block: one to four spans of mixed kind, then one file of source bytes that the
		 * mapped spans point into. The block never ends in a span the clamped-tail probe cannot
		 * read: when the draw leaves an uninitialized span in the last place, a short buffer span
		 * is appended as a tail guard.
		 * @param random the corpus randomiser
		 * @return the drawn block
		 */
		static Spec random(Random random) {
			int count = 1 + random.nextInt(4);
			List<Span> spans = new ArrayList<>();
			for (int i = 0; i < count; i++) {
				spans.add(drawSpan(random));
			}
			byte[] source = randomBytes(random, SOURCE_LEN);
			Spec spec = new Spec(spans, source);
			if (spec.needsTailGuard()) {
				int guardLen = 1 + random.nextInt(4);
				spans.add(new Span(KIND_BUFFER, guardLen, randomBytes(random, guardLen), -1));
				spec = new Spec(spans, source);
			}
			return spec;
		}

		private static Span drawSpan(Random random) {
			int kind = random.nextInt(KIND_NAMES.length);
			switch (kind) {
				case KIND_BUFFER: {
					int len = 1 + random.nextInt(4096);
					return new Span(kind, len, randomBytes(random, len), -1);
				}
				case KIND_UNINITIALIZED: {
					// a zero-length span cannot be represented: the image builder rejects it and a
					// record with no bytes is not a span. The brief allows 0..1024, so 0 is drawn
					// and then widened to 1; the report counts how often that happened.
					int len = random.nextInt(1025);
					if (len == 0) {
						widenedUninitializedSpans++;
					}
					return new Span(kind, Math.max(1, len), null, -1);
				}
				case KIND_FILE_BYTES: {
					int len = 1 + random.nextInt(512);
					int draw = random.nextInt(4);
					if (draw < 2) {
						// a file bigger than one database buffer, so its storage layer starts with
						// no data node allocated: the kernel serves this span from the original chain
						long fileOff = nextLong(random, FB_SPARSE_SIZE - len + 1L);
						return new Span(kind, len, randomBytes(random, len), -1, FB_SPARSE_SIZE,
							fileOff, false);
					}
					if (draw == 2) {
						// the same file, but one byte of the window was written: the layered chain
						// holds the truth now and the gate must keep every read of it in Java
						long fileOff = nextLong(random, FB_SPARSE_SIZE - len + 1L);
						return new Span(kind, len, randomBytes(random, len), -1, FB_SPARSE_SIZE,
							fileOff, true);
					}
					// a file no bigger than the span: not servable, written or not
					return new Span(kind, len, randomBytes(random, len), -1);
				}
				case KIND_BYTE_MAPPED: {
					int len = 1 + random.nextInt(SOURCE_LEN);
					int sourceOff = random.nextInt(SOURCE_LEN - len + 1);
					return new Span(kind, len, null, sourceOff);
				}
				default: {
					// a bit-mapped span reads one bit per byte, so it needs ceil(len/8) source bytes
					int len = 1 + random.nextInt(512);
					int sourceBytes = (len + 7) / 8;
					int sourceOff = random.nextInt(SOURCE_LEN - sourceBytes + 1);
					return new Span(kind, len, null, sourceOff);
				}
			}
		}
	}

	/* ==================== read plumbing ==================== */

	private interface ByteRead {
		int get(byte[] dst) throws Exception;
	}

	private static final class Outcome {
		final byte[] dst;
		int count = Integer.MIN_VALUE;
		Throwable error;

		Outcome(byte[] dst) {
			this.dst = dst;
		}
	}

	private static Outcome read(ByteRead operation, byte[] dst) {
		Outcome outcome = new Outcome(dst);
		try {
			outcome.count = operation.get(dst);
		}
		catch (Throwable e) {
			outcome.error = e;
		}
		return outcome;
	}

	private static byte[] sentinel(int size) {
		byte[] bytes = new byte[size];
		Arrays.fill(bytes, SENTINEL);
		return bytes;
	}

	private static byte[] filled(int size) {
		return filled(size, (byte) 0x7e);
	}

	private static byte[] filled(int size, byte value) {
		byte[] bytes = new byte[size];
		Arrays.fill(bytes, value);
		return bytes;
	}

	private static byte[] randomBytes(Random random, int size) {
		byte[] bytes = new byte[size];
		random.nextBytes(bytes);
		return bytes;
	}

	private static long nextLong(Random random, long bound) {
		return bound <= 0 ? 0 : random.nextInt((int) bound);
	}
}
