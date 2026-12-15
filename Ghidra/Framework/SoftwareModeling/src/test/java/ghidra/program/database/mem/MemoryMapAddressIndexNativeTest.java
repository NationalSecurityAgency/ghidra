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
 * T1 LS-1 D1 unit 3: the kernel address index replaces the Java block lookup on the
 * switched path. The oracle for every lookup stays the Java lookup semantics: the block
 * whose start/end contains the address, and null in every gap. A generation mismatch
 * (a torn or foreign index) must fall back to that lookup, never answer from the kernel.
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
	 * the answer is the block or null, never a neighbour block.
	 */
	@Test
	public void testFindBlockMatchesJavaBinarySearch() throws Exception {
		mem.createInitializedBlock("a", addr(0x1000), 0x100, (byte) 1, TaskMonitor.DUMMY, false);
		mem.createInitializedBlock("b", addr(0x2000), 0x80, (byte) 2, TaskMonitor.DUMMY, false);
		mem.createInitializedBlock("c", addr(0x4000), 0x40, (byte) 3, TaskMonitor.DUMMY, false);
		MemoryMapDB.resetNativeAddrLookups();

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
		// A gap lookup is answered by a kernel miss, so a zero count would mean the reload
		// did not push the index again.
		assertNull(mem.getBlock(addr(0x3500)));
		assertTrue("the reload must have pushed the index again",
			MemoryMapDB.getNativeAddrLookups() > 0);
		got = mem.getBlock(addr(0x30f0));
		assertNotNull(got);
		assertEquals("a", got.getName());
	}

	/**
	 * A foreign or torn push that maps a range to the wrong block must not be answered from
	 * the kernel: the generation differs from the one the block list pushed, so the shell
	 * falls back to the Java lookup. Dropping the index and reloading restores the shell's
	 * own push.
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

		// A foreign push: b's range now names a's block id. A shell that trusted the kernel
		// without comparing generations would answer block "a" for this lookup.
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

		MemoryBlock got = mem.getBlock(addr(0x6010));
		assertNotNull(got);
		assertEquals("a generation mismatch must fall back to the Java lookup", "b",
			got.getName());

		// Dropping the foreign index and reloading restores the shell's own push.
		mem.invalidateCache(false);
		MemoryMapDB.resetNativeAddrLookups();
		assertNull(mem.getBlock(addr(0x7000)));
		assertTrue("lookups must use the kernel index again after the reload",
			MemoryMapDB.getNativeAddrLookups() > 0);
		got = mem.getBlock(addr(0x5020));
		assertNotNull(got);
		assertEquals("a", got.getName());
	}

	private static Language getLanguage(String languageName) throws LanguageNotFoundException {
		LanguageService languageService = DefaultLanguageService.getLanguageService();
		return languageService.getLanguage(new LanguageID(languageName));
	}
}
