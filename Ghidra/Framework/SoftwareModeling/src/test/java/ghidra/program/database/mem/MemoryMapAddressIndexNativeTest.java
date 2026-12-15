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

import org.junit.*;

import db.DBHandle;
import db.NativeMemoryView;
import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.map.AddressMapDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.lang.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.Lock;
import ghidra.util.task.TaskMonitor;

/**
 * T1 LS-1 C2a: on the switched path the kernel address index is the single resolver for
 * address -&gt; block. A consistent kernel miss ({@code found=false}) is a definitive null and
 * never reaches the Java binary search; a torn / foreign / inconsistent index is an explicit
 * failure (never a silent Java fallback). The switch-off path keeps the Java lookup.
 *
 * <p>The oracle for every lookup stays the Java block semantics: the block whose start/end
 * contains the address, and null in every gap. It is exercised here in the test tree only.
 */
public class MemoryMapAddressIndexNativeTest extends AbstractGenericTest {

	private static final String SWITCH = "ghidra.db.nativeMem.enabled";

	private static NativeMemoryView view;
	private static String ambientSwitch;

	private MemoryMapDB mem;
	private DBHandle handle;
	private ProgramDB program;
	private long txID;
	private int ptxID;
	private AddressFactory addressFactory;

	@BeforeClass
	public static void loadNativeView() {
		view = NativeMemoryView.tryLoad();
		assumeTrue("native memory kernel is not available", view != null);
		ambientSwitch = System.getProperty(SWITCH);
	}

	@Before
	public void setUp() throws Exception {
		System.setProperty(SWITCH, "true");
		Language language = getLanguage("Toy:BE:64:default");
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		program = new ProgramDB("Test", language, compilerSpec, this);
		ptxID = program.startTransaction("test");
		addressFactory = language.getAddressFactory();

		handle = new DBHandle();
		assumeTrue("native buffer manager is not active in this JVM",
			handle.getNativeBufferMgrHandle() != 0);
		txID = handle.startTransaction();

		AddressMapDB addrMap = program.getAddressMap();
		Lock lock = new Lock("Test");
		mem = new MemoryMapDB(handle, addrMap, true, lock);
		MemoryMapDBAdapter adapter = new MemoryMapDBAdapterV3(handle, mem, 16, true);
		mem.init(adapter, new FileBytesAdapterV0(handle, true));
		mem.setDomainObject(program);
		MemoryMapDB.resetNativeAddrLookups();
		MemoryMapDB.resetNativeAddrJavaSearches();
	}

	@After
	public void tearDown() throws Exception {
		if (ambientSwitch == null) {
			System.clearProperty(SWITCH);
		}
		else {
			System.setProperty(SWITCH, ambientSwitch);
		}
		program.endTransaction(ptxID, true);
		handle.endTransaction(txID, true);
		handle.close();
		program.release(this);
	}

	private Address addr(long offset) {
		return addressFactory.getDefaultAddressSpace().getAddress(offset);
	}

	/**
	 * The kernel lookup agrees with Java's binary-search semantics for hits, ends and gaps:
	 * the answer is the block or null, never a neighbour block. On the switched path none of
	 * these probes may enter the Java binary search.
	 */
	@Test
	public void testFindBlockMatchesJavaBinarySearch() throws Exception {
		mem.createInitializedBlock("a", addr(0x1000), 0x100, (byte) 1, TaskMonitor.DUMMY, false);
		mem.createInitializedBlock("b", addr(0x2000), 0x80, (byte) 2, TaskMonitor.DUMMY, false);
		mem.createInitializedBlock("c", addr(0x4000), 0x40, (byte) 3, TaskMonitor.DUMMY, false);
		MemoryMapDB.resetNativeAddrLookups();
		MemoryMapDB.resetNativeAddrJavaSearches();

		long[] probes = { 0x0L, 0xfffL, 0x1000L, 0x1001L, 0x10ffL, 0x1100L, 0x1fffL, 0x2000L,
			0x207fL, 0x2080L, 0x3fffL, 0x4000L, 0x403fL, 0x4040L, 0xffffL };
		String[] expected = { null, null, "a", "a", "a", null, null, "b", "b", null, null, "c",
			"c", null, null };
		for (int i = 0; i < probes.length; i++) {
			MemoryBlock got = mem.getBlock(addr(probes[i]));
			String name = got == null ? null : got.getName();
			assertEquals("probe 0x" + Long.toHexString(probes[i]), expected[i], name);
		}
		assertTrue("the native address index must answer the lookups",
			MemoryMapDB.getNativeAddrLookups() > 0);
		assertEquals("the switched path must never enter the Java binary search", 0,
			MemoryMapDB.getNativeAddrJavaSearches());

		// the coalesced view is the mirror, not the product path: three separate ranges
		long manager = mem.getNativeBufferMgrHandle();
		NativeMemoryView.AddrRange[] ranges = view.addrSetRanges(manager);
		assertNotNull("the kernel must report its coalesced ranges", ranges);
		assertEquals(3, ranges.length);
		assertEquals(0x1000L, ranges[0].lo());
		assertEquals(0x10ffL, ranges[0].hi());
		assertEquals(1, ranges[0].blockCount());
		assertEquals(0x2000L, ranges[1].lo());
		assertEquals(0x207fL, ranges[1].hi());
		assertEquals(0x4000L, ranges[2].lo());
		assertEquals(0x403fL, ranges[2].hi());
	}

	/**
	 * Gap probe: a consistent kernel miss is a definitive null. The kernel must have answered
	 * (lookup counter moves) and the Java binary search must not have run at all.
	 */
	@Test
	public void testMissDoesNotEnterJavaSearch() throws Exception {
		mem.createInitializedBlock("a", addr(0x1000), 0x100, (byte) 1, TaskMonitor.DUMMY, false);
		long manager = mem.getNativeBufferMgrHandle();
		assertTrue("block creation must have pushed an index",
			view.addrIndexGeneration(manager) > 0);
		MemoryMapDB.resetNativeAddrLookups();
		MemoryMapDB.resetNativeAddrJavaSearches();

		// 0x1800 is outside [0x1000, 0x10ff] and no other block exists: a kernel miss.
		MemoryBlock got = mem.getBlock(addr(0x1800));
		assertNull("a consistent kernel miss is a definitive null", got);
		assertTrue("the miss must have been answered by the kernel",
			MemoryMapDB.getNativeAddrLookups() > 0);
		assertEquals("a definitive kernel miss must not enter the Java binary search", 0,
			MemoryMapDB.getNativeAddrJavaSearches());
	}

	/**
	 * invalidateCache must invalidate the kernel index and the reload must push it again:
	 * after the call the generation has moved and lookups reach the kernel again.
	 */
	@Test
	public void testInvalidateCacheForcesRepush() throws Exception {
		mem.createInitializedBlock("a", addr(0x3000), 0x100, (byte) 5, TaskMonitor.DUMMY, false);
		long manager = mem.getNativeBufferMgrHandle();
		long before = view.addrIndexGeneration(manager);
		assertTrue("block creation must have pushed an index", before > 0);
		MemoryBlock got = mem.getBlock(addr(0x3010));
		assertNotNull(got);
		assertEquals("a", got.getName());

		mem.invalidateCache(false);
		long after = view.addrIndexGeneration(manager);
		assertTrue("invalidation plus the reload's push must move the generation",
			after > before);

		MemoryMapDB.resetNativeAddrLookups();
		MemoryMapDB.resetNativeAddrJavaSearches();
		// A gap lookup is answered by a kernel miss, so a zero count would mean the reload
		// did not push the index again.
		assertNull(mem.getBlock(addr(0x3500)));
		assertTrue("the reload must have pushed the index again",
			MemoryMapDB.getNativeAddrLookups() > 0);
		assertEquals("the switched path must never enter the Java binary search", 0,
			MemoryMapDB.getNativeAddrJavaSearches());
		got = mem.getBlock(addr(0x30f0));
		assertNotNull(got);
		assertEquals("a", got.getName());
	}

	/**
	 * A foreign / torn push that maps a range to the wrong block must be an explicit failure,
	 * never a silent Java fallback. Dropping the index and reloading restores the shell's own
	 * push. This is the O5 torn-view case (generation compared before and after find).
	 */
	@Test
	public void testGenerationDetectsTornView() throws Exception {
		MemoryBlock a =
			mem.createInitializedBlock("a", addr(0x5000), 0x100, (byte) 7, TaskMonitor.DUMMY,
				false);
		mem.createInitializedBlock("b", addr(0x6000), 0x100, (byte) 8, TaskMonitor.DUMMY, false);
		long manager = mem.getNativeBufferMgrHandle();
		long pushed = view.addrIndexGeneration(manager);
		long aId = ((MemoryBlockDB) a).getID();
		int spaceId = addr(0x6000).getAddressSpace().getSpaceID();

		// A foreign push: b's range now names a's block id. The kernel find confirms it.
		assertTrue(view.setAddrIndex(manager,
			new NativeMemoryView.AddrBlockDesc[] {
				new NativeMemoryView.AddrBlockDesc((int) aId, spaceId, 0x6000L, 0x100L, 1, 2) },
			0));
		long foreign = view.addrIndexGeneration(manager);
		assertNotEquals("the foreign push must move the generation", pushed, foreign);
		NativeMemoryView.AddrBlockHit torn = view.findBlock(manager, spaceId, 0x6010L);
		assertNotNull(torn);
		assertTrue("the kernel index must hold the foreign answer", torn.found());
		assertEquals(aId, torn.blockId());

		MemoryMapDB.resetNativeAddrLookups();
		MemoryMapDB.resetNativeAddrJavaSearches();
		try {
			MemoryBlock got = mem.getBlock(addr(0x6010));
			fail("a torn index must fail explicitly, got " +
				(got == null ? "null" : got.getName()));
		}
		catch (IllegalStateException expected) {
			// expected: explicit failure, never a Java fallback to "b"
		}
		assertEquals("a torn view must not enter the Java binary search", 0,
			MemoryMapDB.getNativeAddrJavaSearches());

		// Dropping the foreign index and reloading restores the shell's own push.
		mem.invalidateCache(false);
		MemoryMapDB.resetNativeAddrLookups();
		assertNull(mem.getBlock(addr(0x7000)));
		assertTrue("lookups must use the kernel index again after the reload",
			MemoryMapDB.getNativeAddrLookups() > 0);
		MemoryBlock got = mem.getBlock(addr(0x5020));
		assertNotNull(got);
		assertEquals("a", got.getName());
	}

	/**
	 * Explicit failure on a torn view: even an address the foreign index WOULD answer from the
	 * kernel is refused, and no native lookup is counted (the shell bails before trusting the
	 * answer). A Java oracle would have returned "b"; proving that value never appears shows
	 * the fallback is gone.
	 */
	@Test
	public void testTornReturnsExplicitFailure() throws Exception {
		MemoryBlock a =
			mem.createInitializedBlock("a", addr(0x5000), 0x100, (byte) 7, TaskMonitor.DUMMY,
				false);
		mem.createInitializedBlock("b", addr(0x6000), 0x100, (byte) 8, TaskMonitor.DUMMY, false);
		long manager = mem.getNativeBufferMgrHandle();
		long aId = ((MemoryBlockDB) a).getID();
		int spaceId = addr(0x6000).getAddressSpace().getSpaceID();

		assertTrue(view.setAddrIndex(manager,
			new NativeMemoryView.AddrBlockDesc[] {
				new NativeMemoryView.AddrBlockDesc((int) aId, spaceId, 0x6000L, 0x100L, 1, 2) },
			0));

		MemoryMapDB.resetNativeAddrLookups();
		MemoryMapDB.resetNativeAddrJavaSearches();
		try {
			mem.getBlock(addr(0x6010));
			fail("a torn index must fail explicitly instead of answering from a stale index");
		}
		catch (IllegalStateException expected) {
			assertTrue(expected.getMessage().contains("generation"));
		}
		assertEquals("a torn view must not produce a trusted native lookup", 0,
			MemoryMapDB.getNativeAddrLookups());
		assertEquals("a torn view must not enter the Java binary search", 0,
			MemoryMapDB.getNativeAddrJavaSearches());
	}

	private static Language getLanguage(String languageName) throws LanguageNotFoundException {
		LanguageService languageService = DefaultLanguageService.getLanguageService();
		return languageService.getLanguage(new LanguageID(languageName));
	}
}
