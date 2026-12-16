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
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.*;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.Lock;
import ghidra.util.task.TaskMonitor;

/**
 * T1 LS-1 D6 residual: the address-set views a client sees are shell-side state.
 * The kernel only mirrors the coalesced ranges for evidence ({@code addrSetRanges});
 * it does not own a view object. What a client can observe is pinned here on the
 * switched path: the {@link ghidra.program.model.mem.Memory} object it holds is the
 * stable view, the {@code allAddrSet} adapter it delegates to may be replaced on
 * every block change without being observable, and the views returned by
 * {@code getAllInitializedAddressSet()} / {@code getExecuteSet()} are snapshots.
 */
public class MemoryMapAddressSetViewNativeTest extends AbstractGenericTest {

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

	private static Language getLanguage(String languageName) throws LanguageNotFoundException {
		LanguageService languageService = DefaultLanguageService.getLanguageService();
		return languageService.getLanguage(new LanguageID(languageName));
	}

	@Test
	public void testAllAddressSetViewIdentityIsShellOwned() throws Exception {
		mem.createInitializedBlock("a", addr(0x1000), 0x100, (byte) 1, TaskMonitor.DUMMY, false);

		// The object a client holds as its Memory is the stable view.
		AddressSetView exposed = mem;
		AddressSetView snapshot = mem.getAllInitializedAddressSet();
		AddressSetView execSnapshot = mem.getExecuteSet();
		assertTrue("the initial view contains block a", snapshot.contains(addr(0x1000)));
		assertFalse("the initial view does not contain block b yet", snapshot.contains(addr(0x2000)));

		mem.createInitializedBlock("b", addr(0x2000), 0x80, (byte) 2, TaskMonitor.DUMMY, false);

		// The exposed object is the same instance and follows the block list: the
		// replacement of the internal allAddrSet adapter is not visible to clients.
		assertSame("the exposed view object is stable across block changes", exposed, mem);
		assertTrue("the exposed view follows the added block", exposed.contains(addr(0x2000)));
		assertTrue("the exposed view still has block a", exposed.contains(addr(0x1000)));

		// A previously returned view is a snapshot of the allAddrSet at that time,
		// not the internal adapter: it must not follow the new block.
		assertFalse("a returned view is a snapshot, not the internal adapter",
			snapshot.contains(addr(0x2000)));
		assertFalse("the execute snapshot is a snapshot too", execSnapshot.contains(addr(0x2000)));

		// A fresh call reflects the new block.
		assertTrue(mem.getAllInitializedAddressSet().contains(addr(0x2000)));

		// A further block change follows the same rules: the exposed object tracks it,
		// the snapshot taken before any change does not.
		mem.createInitializedBlock("c", addr(0x4000), 0x40, (byte) 3, TaskMonitor.DUMMY, false);
		assertSame("the exposed view object is still the same instance", exposed, mem);
		assertTrue("the exposed view follows the next added block", exposed.contains(addr(0x4000)));
		assertFalse("the old snapshot still reflects only block a",
			snapshot.contains(addr(0x4000)));
		assertFalse("the old snapshot never picked up block b", snapshot.contains(addr(0x2000)));
	}
}
