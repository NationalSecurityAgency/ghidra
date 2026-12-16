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

import java.io.IOException;
import java.io.InputStream;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;

import db.DBHandle;
import db.NativeMemoryView;
import ghidra.framework.data.OpenMode;
import ghidra.framework.model.DomainObjectChangeRecord;
import ghidra.framework.model.DomainObjectEvent;
import ghidra.framework.store.LockException;
import ghidra.program.database.*;
import ghidra.program.database.code.CodeManager;
import ghidra.program.database.map.AddressMapDB;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.program.util.ProgramEvent;
import ghidra.util.*;
import ghidra.util.Lock.Closeable;
import ghidra.util.exception.*;
import ghidra.util.task.TaskMonitor;

/**
 * The database memory map manager.
 */
public class MemoryMapDB implements Memory, ProgramDBModule {

	private ProgramDB program;
	private AddressMapDB addrMap;
	private MemoryMapDBAdapter adapter;
	private FileBytesAdapter fileBytesAdapter;

	/**
	 * The switch that lets memory block reads go through the native resolver instead of the Java
	 * sub-block classes.  Off by default: the Java path stays the reference implementation.
	 */
	static final String NATIVE_MEM_PROPERTY = "ghidra.db.nativeMem.enabled";

	private static volatile String nativeMemSwitchText;
	private static volatile boolean nativeMemSwitchOn;
	private static final AtomicLong memFallbackWarnings = new AtomicLong();
	private static final AtomicLong nativeAddrLookups = new AtomicLong();
	private static final AtomicLong nativeAddrJavaSearches = new AtomicLong();
	private static final AtomicLong nativeCrossReads = new AtomicLong();
	private static final AtomicLong nativeCrossWrites = new AtomicLong();
	private static volatile NativeMemoryView nativeView;
	private static volatile boolean nativeViewResolved;

	/**
	 * Generation of the address index this shell last pushed through
	 * {@code gn_mem_set_addr_index}, or {@code -1} when the native index is absent or was
	 * invalidated since. A read compares the kernel generation with this one; a difference is
	 * an explicit failure (torn/foreign index), never a silent Java fallback.
	 */
	private long nativeAddrIndexGeneration = -1;

	/**
	 * Latched when the kernel's cross-block read path failed at the ABI level
	 * ({@code -1}/{@code -101}) or reported an internal outcome: a failed walk falls back
	 * to the Java loop and its warning is counted once, never retried per read. A fresh
	 * index push or invalidate clears it.
	 */
	private volatile boolean nativeCrossReadUnusable;

	/**
	 * Latched when the kernel's cross-block write path failed at the ABI level
	 * ({@code -1}/{@code -101}) or reported an internal outcome: the failed call is an explicit
	 * failure and later switch-on writes fail the same way, never silently retrying through
	 * the Java walk. A fresh index push or invalidate clears it, mirroring the read latch.
	 */
	private volatile boolean nativeCrossWriteUnusable;

	/**
	 * Latched when a structure plan reports an unusable native manager or plan handle
	 * ({@code -1}/{@code -101}); later structure operations stay on the Java path. A
	 * successful plan does not clear it, because the handle it named is gone.
	 */
	private volatile boolean nativeStructureUnusable;

	/**
	 * T1 LS-1 C5d: the product-wide mapped refusal was removed from the creation and clone
	 * paths; mapped sub-blocks are served by the kernel now. This test-only flag stays: oracle
	 * tests flip it to read mapped spans through the Java walk, and the adapter's test-bit
	 * backstop ({@code MemoryMapDBAdapterV3.createBlock/createMappedBlock}) still refuses
	 * mapped creation while the flag is off. Product callers never set it, so the default is
	 * always false.
	 */
	private static volatile boolean mappedOracleForTests = false;

	/** Test-tree only: allow the Java mapped oracle paths for oracle tests. */
	public static void setMappedOracleForTests(boolean allowed) {
		mappedOracleForTests = allowed;
	}

	static boolean isMappedOracleForTests() {
		return mappedOracleForTests;
	}

	/**
	 * T1 LS-1 C2b (A4), re-baselined by C2g (DA188): the Java structure algorithms live in the
	 * product tree as {@link JavaMemBlockStructureOracle} and are used only while the native
	 * memory switch is off. With the switch on every structure operation runs through the
	 * kernel; an unavailable engine fails explicitly and never reaches a Java algorithm. Tests
	 * may install an oracle through {@link #setStructureOracleForTests(StructureOracle)} to
	 * compare kernel rows with the original Java result.
	 */
	public interface StructureOracle {
		void delete(MemoryBlockDB block) throws IOException;

		MemoryBlockDB split(MemoryBlockDB block, Address addr)
				throws IOException, MemoryBlockException;

		void initializeBlock(MemoryBlockDB block, byte initialValue)
				throws IOException, MemoryBlockException;

		void join(MemoryBlockDB block, MemoryBlockDB other)
				throws IOException, MemoryBlockException;

		void uninitializeBlock(MemoryBlockDB block) throws IOException, MemoryBlockException;
	}

	private volatile StructureOracle structureOracle;

	/** Test-tree only: install the Java structure oracle for switch-off environments. */
	public void setStructureOracleForTests(StructureOracle oracle) {
		structureOracle = oracle;
	}

	/**
	 * DA188: with the native switch off the product supplies the original Java structure
	 * algorithms; with the switch on the structure entries never get here (they run
	 * {@link #tryNativeStructure} and fail explicitly when the kernel is unavailable), so a
	 * missing oracle is an explicit failure, not a switch-on Java fallback.
	 */
	StructureOracle requireStructureOracle() {
		StructureOracle oracle = structureOracle;
		if (oracle != null) {
			return oracle;
		}
		if (!nativeMemEnabled) {
			return JavaMemBlockStructureOracle.INSTANCE;
		}
		throw new UnsupportedOperationException(
			"T1: native structure runtime is unavailable and no Java oracle is installed");
	}

	private final DBHandle dbHandle;
	private final boolean nativeMemEnabled;

	private static final DataConverter BIG_ENDIAN = BigEndianDataConverter.INSTANCE;
	private static final DataConverter LITTLE_ENDIAN = LittleEndianDataConverter.INSTANCE;

	private DataConverter defaultEndian;
	private List<MemoryBlockDB> blocks;// sorted list of blocks
	private AddressSetView allAddrSet = new AddressSetViewAdapter(); // replaced on update

	private MemoryAddressSetViews addrSetViews;

	private MemoryBlock lastBlock;// the last accessed block

	// lazy map of block names to blocks, must be reloaded if blocks are removed or added
	private HashMap<String, MemoryBlock> nameBlockMap = new HashMap<>();
	private final static MemoryBlock NoBlock = new MemoryBlockStub();  // placeholder for no block, not given out

	Lock lock;

	private static Comparator<Object> BLOCK_ADDRESS_COMPARATOR = (o1, o2) -> {
		MemoryBlock block = (MemoryBlock) o1;
		Address addr = (Address) o2;
		return block.getStart().compareTo(addr);
	};

	/**
	 * Constructs a new MemoryMapDB
	 * 
	 * @param handle the open database handle.
	 * @param addrMap the address map.
	 * @param openMode the open mode for the program.
	 * @param isBigEndian endianness flag
	 * @param lock the program synchronization lock
	 * @param monitor Task monitor for upgrading
	 * @throws IOException if a database io error occurs.
	 * @throws VersionException if the database version is different from the expected version
	 */
	public MemoryMapDB(DBHandle handle, AddressMapDB addrMap, OpenMode openMode,
			boolean isBigEndian, Lock lock, TaskMonitor monitor)
			throws IOException, VersionException {
		this.addrMap = addrMap;
		this.lock = lock;
		defaultEndian = isBigEndian ? BIG_ENDIAN : LITTLE_ENDIAN;
		dbHandle = handle;
		nativeMemEnabled = sampleNativeMemSwitch();
		adapter = MemoryMapDBAdapter.getAdapter(handle, openMode, this, monitor);
		fileBytesAdapter = FileBytesAdapter.getAdapter(handle, openMode, monitor);
		fileBytesAdapter.memMap = this;
		initializeBlocks();
		allAddrSet = buildFullMemoryAddressSetView();
	}

	// for testing
	MemoryMapDB(DBHandle handle, AddressMapDB addrMap, boolean isBigEndian, Lock lock) {
		this.addrMap = addrMap;
		this.lock = lock;
		defaultEndian = isBigEndian ? BIG_ENDIAN : LITTLE_ENDIAN;
		dbHandle = handle;
		nativeMemEnabled = sampleNativeMemSwitch();
	}

	// for testing
	void init(MemoryMapDBAdapter memoryAdapter, FileBytesAdapter bytesAdapter) {
		this.adapter = memoryAdapter;
		this.fileBytesAdapter = bytesAdapter;
		bytesAdapter.memMap = this;
	}

	/**
	 * C2d: called after a FileBytes layered write.  Every block that uses the file may have
	 * projected its span as untouched (kind 4) in an already attached native image; marking it
	 * dirty makes the next native read re-push the image so the kernel routes the written layer
	 * as kind 6 from the layered chain.  The write paths already hold the memory map lock, so
	 * this only touches volatile flags and must not acquire it again.
	 */
	void fileBytesModified(FileBytes fileBytes) {
		if (blocks == null) {
			return;
		}
		for (MemoryBlockDB block : blocks) {
			if (block.uses(fileBytes)) {
				block.markNativeImageDirtyForFileBytes();
			}
		}
	}

	/**
	 * C2e: rebuilds the Java views of the FileBytes objects sourced by a block that received
	 * kernel-written bytes.  The layered chain is a Java shadow chain (it carries the
	 * original chain as its uninitialized data source, so it never attaches to the kernel);
	 * its node table stays cached from before the kernel allocated new nodes.  Rebuilding
	 * the views from the rows makes a later FileBytes.getModifiedBytes agree with the bytes
	 * the kernel serves.  Called under the memory map lock from the write paths.
	 */
	void refreshFileBytesAfterNativeWrite(MemoryBlockDB written) {
		if (fileBytesAdapter == null) {
			return;
		}
		try {
			for (FileBytes fileBytes : fileBytesAdapter.getAllFileBytes()) {
				if (written.uses(fileBytes)) {
					fileBytesAdapter.refreshFileBytesAfterNativeWrite(fileBytes);
				}
			}
		}
		catch (IOException e) {
			dbError(e);
		}
	}

	/**
	 * C2e: window form of {@link #refreshFileBytesAfterNativeWrite(MemoryBlockDB)} for the
	 * cross-block kernel write.  Every FileBytes sourced by a block intersecting
	 * {@code [start, last]} gets its views rebuilt, because a kernel outcome may have stored
	 * only a prefix of the requested window.
	 */
	private void refreshFileBytesAfterNativeWrite(Address start, Address last) {
		List<MemoryBlockDB> snapshot = blocks;
		if (snapshot == null || fileBytesAdapter == null) {
			return;
		}
		AddressSpace space = start.getAddressSpace();
		try {
			for (FileBytes fileBytes : fileBytesAdapter.getAllFileBytes()) {
				for (MemoryBlockDB block : snapshot) {
					if (!space.equals(block.getStart().getAddressSpace())) {
						continue;
					}
					if (block.getEnd().compareTo(start) < 0 ||
						block.getStart().compareTo(last) > 0) {
						continue;
					}
					if (block.uses(fileBytes)) {
						fileBytesAdapter.refreshFileBytesAfterNativeWrite(fileBytes);
						break;
					}
				}
			}
		}
		catch (IOException e) {
			dbError(e);
		}
	}

	/**
	 * Returns the handle of the native buffer manager that backs the database buffers of this
	 * program, or 0 when there is no native buffer manager.
	 * <p>
	 * The handle is asked for on every call rather than remembered, because a save-as replaces
	 * the native buffer manager behind the same {@link DBHandle}.
	 * 
	 * @return the current native buffer manager handle, or 0 if there is none
	 */
	public long getNativeBufferMgrHandle() {
		return dbHandle.getNativeBufferMgrHandle();
	}

	/**
	 * Returns whether the native memory resolver switch was on when this memory map was created.
	 * <p>
	 * The property is sampled once per memory map, so the read path does not pay for a property
	 * lookup.  A test must therefore set the property before opening the program.
	 * 
	 * @return true if {@value #NATIVE_MEM_PROPERTY} was set to {@code true}
	 */
	boolean isNativeMemSwitchOn() {
		return nativeMemEnabled;
	}

	/**
	 * E0 (§5.1): public bridge for {@code NativeEventDispatcher}. This class
	 * keeps the fire/decode logic; the dispatcher owns the poll loop and the
	 * {@code visible} routing, so this accessor is the only view handle it needs.
	 * Public only because the dispatcher lives in the parent package and Java
	 * package-private access does not cross package boundaries.
	 */
	public NativeMemoryView getNativeViewHandle() {
		return getNativeView();
	}

	/** E0 bridge: whether the dispatcher should drain this program's kernel queue. */
	public boolean isNativeMemEnabled() {
		return nativeMemEnabled;
	}

	/** E0 bridge: decode a packed native event address (representation-level only). */
	public Address decodeNativeEventAddressForDispatch(long packed) {
		return decodeNativeEventAddress(packed);
	}

	/** E0 bridge: resolve an event-carried block id to the Java block object. */
	public MemoryBlock findBlockByIdForDispatch(long id) {
		return getBlockById(id);
	}

	/** E0 bridge: fire a native block-changed notification (existing semantics). */
	public void fireBlockChangedFromNative(MemoryBlock block) {
		fireBlockChanged(block);
	}

	/** E0 bridge: fire a native block-removed notification (existing semantics). */
	public void fireBlockRemovedFromNative(Address blockStartAddr) {
		fireBlockRemoved(blockStartAddr);
	}

	/** E0 bridge: fire a native block-split notification (existing semantics). */
	public void fireBlockSplitFromNative(MemoryBlock originalBlock, MemoryBlock newBlock) {
		fireBlockSplit((MemoryBlockDB) originalBlock, (MemoryBlockDB) newBlock);
	}

	/** E0 bridge: fire a native blocks-joined notification (existing semantics). */
	public void fireBlocksJoinedFromNative(MemoryBlock newBlock, Address oldBlockStartAddr) {
		fireBlocksJoined(newBlock, oldBlockStartAddr);
	}

	/**
	 * E0 test bridge: read the code-unit cache's modification generation after a point
	 * read, so a full invalidate can be asserted even when cached objects refresh in
	 * place (native rows deliberately reuse instances that can refresh themselves).
	 */
	public int getCodeUnitCacheModificationCount() {
		return program.getCodeManager().getCodeUnitCacheModificationCount();
	}

	/**
	 * E0 bridge: fire the visible BYTES_CHANGED notification exactly as
	 * {@link #fireBytesChanged} does (invalidate first, then setChanged) and report
	 * whether it was delivered.
	 */
	public boolean fireBytesChangedAndReport(Address addr, int count) {
		fireBytesChanged(addr, count);
		return true;
	}

	/**
	 * Samples the native memory switch once, remembering the parsed value for the next memory
	 * map so that memory maps created in the same process agree.
	 * 
	 * @return true if the switch is on
	 */
	private static boolean sampleNativeMemSwitch() {
		String text = System.getProperty(NATIVE_MEM_PROPERTY, "false");
		if (!text.equals(nativeMemSwitchText)) {
			nativeMemSwitchText = text;
			nativeMemSwitchOn = Boolean.parseBoolean(text);
		}
		return nativeMemSwitchOn;
	}

	/**
	 * Returns how many memory block reads fell back to the Java sub-block path because the native
	 * resolver could not serve them.  An expected gap (bytes that live in a file-bytes source or
	 * in a mapping, and therefore never in a database buffer) is not counted.
	 * 
	 * @return the number of unintended fallbacks since the last reset
	 */
	public static long getMemFallbackWarnings() {
		return memFallbackWarnings.get();
	}

	/**
	 * Resets the fallback counter.  For tests only.
	 */
	public static void resetMemFallbackWarnings() {
		memFallbackWarnings.set(0);
	}

	static void countMemFallbackWarning() {
		memFallbackWarnings.incrementAndGet();
	}

	/**
	 * Test/evidence counter: how many block lookups were answered by the native address
	 * index (the kernel answered consistently with the pushed generation).
	 * @return the number of native lookups since the last reset
	 */
	static long getNativeAddrLookups() {
		return nativeAddrLookups.get();
	}

	static void resetNativeAddrLookups() {
		nativeAddrLookups.set(0);
	}

	/**
	 * Test/evidence counter: how many block lookups entered the Java binary search in
	 * {@link #getBlockDB(Address)}. With the native switch on and the kernel address index
	 * consistent a lookup is answered by the kernel, hit or miss, so this stays at zero.
	 * @return the number of Java binary searches since the last reset
	 */
	static long getNativeAddrJavaSearches() {
		return nativeAddrJavaSearches.get();
	}

	static void resetNativeAddrJavaSearches() {
		nativeAddrJavaSearches.set(0);
	}

	/**
	 * Test/evidence counter: how many cross-block read walks were answered by the
	 * kernel's {@code gn_mem_get_bytes_at}.
	 * @return the number of native cross-block reads since the last reset
	 */
	static long getNativeCrossReads() {
		return nativeCrossReads.get();
	}

	static void resetNativeCrossReads() {
		nativeCrossReads.set(0);
	}

	/**
	 * Test/evidence counter: how many cross-block write walks were answered by the
	 * kernel's {@code gn_mem_put_bytes_at} with a defined loop outcome (OK, NO_BYTES,
	 * UNINITIALIZED or NOT_SERVED). INTERNAL/ABI failures latch instead of counting.
	 * @return the number of native cross-block writes since the last reset
	 */
	static long getNativeCrossWrites() {
		return nativeCrossWrites.get();
	}

	static void resetNativeCrossWrites() {
		nativeCrossWrites.set(0);
	}

	@Override
	public Program getProgram() {
		return program;
	}

	@Override
	public void invalidateCache(boolean all) throws IOException {
		try (Closeable c = lock.write()) {
			invalidateNativeAddrIndex(all);
			reloadAll();
		}
	}

	/**
	 * Tells the kernel to drop its address index before the reload's own push. The kernel
	 * ignores {@code all} (0 clears everything), so the bit is forwarded as documentation.
	 * @param all the caller's invalidation bit
	 */
	private void invalidateNativeAddrIndex(boolean all) {
		nativeAddrIndexGeneration = -1;
		nativeCrossReadUnusable = false;
		nativeCrossWriteUnusable = false;
		if (!nativeMemEnabled) {
			return;
		}
		long manager = dbHandle.getNativeBufferMgrHandle();
		if (manager == 0) {
			return;
		}
		NativeMemoryView view = getNativeView();
		if (view != null) {
			view.invalidateCache(manager, all ? 1 : 0);
		}
	}

	private AddressSetView buildFullMemoryAddressSetView() {
		AddressSet set = new AddressSet();
		for (MemoryBlockDB block : blocks) {
			set.add(block.getStart(), block.getEnd());
		}
		return new AddressSetViewAdapter(set);
	}

	/**
	 * Get the address set views {@code addrSetView} and rebuild if needed and optionally
	 * rebuild {@code allAddrSet}.  This method also updates mapped-block details when
	 * rebuilding the views.
	 * <br>
	 * NOTE: The {@link #initializeBlocks()} method is used to invalidate the {code addrSetViews}
	 * without affecting {@code allAddrSet}, while {@link #reloadAll()} will force a complete
	 * rebuild of all address sets.
	 * 
	 * address set view object.
	 * @return the address set view object
	 */
	MemoryAddressSetViews getMemoryAddressSetViews() {
		MemoryAddressSetViews localViews = addrSetViews;
		if (localViews == null) {
			localViews = lock.withRead(() -> buildMemoryAddressSetViews());
		}
		return localViews;
	}

	private synchronized MemoryAddressSetViews buildMemoryAddressSetViews() {
		MemoryAddressSetViews localAddrSetViews = addrSetViews;
		if (localAddrSetViews != null) {
			return localAddrSetViews;
		}

		return new MemoryAddressSetViews();

	}

	private void addToAllAddressSet(Address minAddr, Address maxAddr) {
		AddressSet updatedAllAddrSet = new AddressSet(allAddrSet);
		updatedAllAddrSet.add(minAddr, maxAddr);
		allAddrSet = new AddressSetViewAdapter(updatedAllAddrSet);
	}

	private void removeFromAllAddressSet(Address minAddr, Address maxAddr) {
		AddressSet updatedAllAddrSet = new AddressSet(allAddrSet);
		updatedAllAddrSet.delete(minAddr, maxAddr);
		allAddrSet = new AddressSetViewAdapter(updatedAllAddrSet);
	}

	private void reloadAll() throws IOException {
		synchronized (this) {
			fileBytesAdapter.refresh();
			adapter.refreshMemory();
			initializeBlocks();
			allAddrSet = buildFullMemoryAddressSetView();
		}
		addrMap.memoryMapChanged(this);
	}

	private synchronized void initializeBlocks() {
		blocks = adapter.getMemoryBlocks();
		lastBlock = null;
		nameBlockMap = new HashMap<>();
		addrSetViews = null; // signal stale views
		addrMap.memoryMapChanged(this);
		if (program != null) {
			program.getAddressFactory().invalidateOverlayCache();
		}
		pushNativeAddrIndex();
	}

	/**
	 * Replaces the kernel's address index with the current block list. The descriptors are
	 * facts Java owns: id, space id, start offset, length, permissions and the
	 * mapped/initialized bits; the signed-space bit stays 0 because Java addresses compare
	 * unsigned ({@code GenericAddress.compareTo}). The switch being off, no native handle,
	 * an unavailable kernel or a kernel refusal leave the shell on the Java lookup; the
	 * kernel's atomic refusal never leaves a partial index behind.
	 */
	private void pushNativeAddrIndex() {
		nativeAddrIndexGeneration = -1;
		nativeCrossReadUnusable = false;
		nativeCrossWriteUnusable = false;
		if (!nativeMemEnabled || blocks == null) {
			return;
		}
		long manager = dbHandle.getNativeBufferMgrHandle();
		if (manager == 0) {
			return;
		}
		NativeMemoryView view = getNativeView();
		if (view == null) {
			return;
		}
		NativeMemoryView.AddrBlockDesc[] descs =
			new NativeMemoryView.AddrBlockDesc[blocks.size()];
		for (int i = 0; i < descs.length; i++) {
			MemoryBlockDB block = blocks.get(i);
			int perm = (block.isRead() ? 1 : 0) | (block.isWrite() ? 2 : 0) |
				(block.isExecute() ? 4 : 0);
			int flags = (block.isMapped() ? 1 : 0) | (block.isInitialized() ? 2 : 0);
			descs[i] = new NativeMemoryView.AddrBlockDesc((int) block.getID(),
				block.getStart().getAddressSpace().getSpaceID(), block.getStart().getOffset(),
				block.getSize(), perm, flags);
		}
		Arrays.sort(descs, (a, b) -> {
			int bySpace = Integer.compareUnsigned(a.spaceId(), b.spaceId());
			if (bySpace != 0) {
				return bySpace;
			}
			return Long.compareUnsigned(a.baseOffset(), b.baseOffset());
		});
		if (view.setAddrIndex(manager, descs, 0)) {
			long generation = view.addrIndexGeneration(manager);
			if (generation >= 0) {
				nativeAddrIndexGeneration = generation;
			}
		}
	}

	/**
	 * Runs one structure operation through the kernel: plan, commit, the mirror rebuild
	 * the plan asks for, then a Java-object refresh from the committed rows. The caller
	 * then runs its existing {@code initializeBlocks()} and {@code dispatchNativeEvents()}.
	 * There is no switch-on Java fallback: an unavailable engine, a latched handle or a kernel
	 * outcome that means the engine/mirror is broken fails explicitly (DA187 D-2/D-5/D-6).
	 * Plans are aborted on every exit.
	 * <p>
	 * DA188: returns {@code false} without calling the kernel while the native switch is off;
	 * the caller then runs the product Java structure algorithm
	 * ({@link JavaMemBlockStructureOracle}). Returns {@code true} when the kernel committed the
	 * operation.
	 * @param op the operation to perform
	 * @return true if the kernel executed the operation, false for the switch-off Java path
	 * @throws IOException when a committed-row or rebuild failure prevents continuing
	 */
	boolean tryNativeStructure(NativeMemoryView.StructOp op) throws IOException {
		if (!nativeMemEnabled) {
			return false;
		}
		if (nativeStructureUnusable) {
			throw new UnsupportedOperationException(
				"T1: native structure runtime is not available (kernel handle latched unusable)");
		}
		long manager = dbHandle.getNativeBufferMgrHandle();
		if (manager == 0) {
			throw new UnsupportedOperationException(
				"T1: native structure runtime is not available (no native buffer manager)");
		}
		NativeMemoryView view = getNativeView();
		if (view == null) {
			throw new UnsupportedOperationException(
				"T1: native structure runtime is not available (native memory view missing)");
		}
		long blocksTable = adapter.nativeBlocksTableHandle();
		long subsTable = adapter.nativeSubsTableHandle();
		if (blocksTable == 0 || subsTable == 0) {
			throw new UnsupportedOperationException(
				"T1: native structure runtime is not available (table projection missing)");
		}
		// The kernel resolves this operation's event addresses (gn_mem_event_detail
		// addr1/addr2) from the address facts Java pushed for its blocks. A previous
		// kernel mirror drops those facts (gn_mem_reload/gn_mem_detach), and an
		// unread block never pushed them at all, so re-push the images of the blocks
		// this operation names before the plan is built. Without this a SPLIT/JOIN
		// event after an earlier structure operation would report GN_EVENT_NO_KEY
		// where the product event needs an address.
		if (getBlockById(op.blockId()) instanceof MemoryBlockDB mainBlock) {
			mainBlock.ensureNativeImage();
		}
		if (op.otherBlockId() >= 0
				&& getBlockById(op.otherBlockId()) instanceof MemoryBlockDB otherBlock) {
			otherBlock.ensureNativeImage();
		}
		NativeMemoryView.StructPlan plan = view.structPlan(manager, op, blocksTable, subsTable,
			0, 0, 0, 0, 0);
		if (plan.status() == NativeMemoryView.GN_E_BUFFER_TOO_SMALL) {
			int needed = plan.neededKeys();
			if (needed < 0) {
				throw new IllegalStateException(view.lastError());
			}
			plan = view.structPlan(manager, op, blocksTable, subsTable,
				adapter.nextNativeBlockKey(), needed, adapter.nextNativeSubKey(), needed, 0);
		}
		if (!plan.ok()) {
			switch (plan.status()) {
				case NativeMemoryView.GN_MEM_ILLEGAL_ARG:
					throw new IllegalArgumentException(view.lastError());
				case NativeMemoryView.GN_MEM_BAD_ROW:
				case NativeMemoryView.GN_MEM_BAD_SUB_KEY:
					throw new IOException(view.lastError());
				case NativeMemoryView.GN_MEM_BAD_HANDLE:
					nativeStructureUnusable = true;
					throw new UnsupportedOperationException(
						"T1: native structure runtime latched unusable: " + view.lastError());
				case NativeMemoryView.GN_MEM_UNAVAILABLE:
				case NativeMemoryView.GN_MEM_NOT_IN_BLOCK:
					// DA187 D-6: neither is reachable from the structure plan for a valid
					// block; if the kernel or mirror reports one it is a kernel/mirror fault.
					throw new UnsupportedOperationException(
						"T1: native structure runtime reported a kernel/mirror fault (" +
							plan.status() + "): " + view.lastError());
				case NativeMemoryView.GN_E_BUFFER_TOO_SMALL:
					throw new IOException(view.lastError());
				case NativeMemoryView.GN_MEM_INTERNAL:
				default:
					throw new IllegalStateException(view.lastError());
			}
		}
		long planHandle = plan.plan();
		try {
			NativeMemoryView.StructCommit commit = view.structCommit(manager, planHandle);
			if (!commit.ok()) {
				throw new IOException(view.lastError());
			}
			if (plan.rebuild()) {
				int[] outBlocks = new int[1];
				if (view.rebuildFromTables(manager, blocksTable, subsTable, outBlocks) != 0) {
					throw new IOException(view.lastError());
				}
			}
			adapter.refreshMemory();
		}
		finally {
			view.structAbort(manager, planHandle);
		}
		return true;
	}

	private static NativeMemoryView getNativeView() {
		if (!nativeViewResolved) {
			synchronized (MemoryMapDB.class) {
				if (!nativeViewResolved) {
					nativeView = NativeMemoryView.tryLoad();
					nativeViewResolved = true;
				}
			}
		}
		return nativeView;
	}

	void blockExecuteChanged(MemoryBlockDB block) {
		// lock must be active
		if (addrSetViews == null) {
			return;
		}
		// copy must be made to remain iterator safe
		AddressSet set = new AddressSet(addrSetViews.execute);
		if (block.isExecute()) {
			set.addRange(block.getStart(), block.getEnd());
		}
		else {
			set.deleteRange(block.getStart(), block.getEnd());
		}
		addrSetViews.execute = set;
	}

	public void setLanguage(Language newLanguage) {
		defaultEndian = newLanguage.isBigEndian() ? BIG_ENDIAN : LITTLE_ENDIAN;
	}

	/**
	 * Set the program.
	 */
	@Override
	public void setDomainObject(ProgramDB program) {
		this.program = program;
		try {
			reloadAll();
		}
		catch (IOException e) {
			dbError(e);
		}
	}

	@Override
	public void domainObjectReady(OpenMode openMode, int currentRevision, TaskMonitor monitor)
			throws IOException, CancelledException {
		if (openMode == OpenMode.UPGRADE) {
			// Ensure that the key has been generated for the end address of each block
			// This will allow undefined data to be returned for all address contained
			// within any 32-bit block (see CodeManager handling of AddressMap.INVALID_ADDRESS_KEY).
			for (MemoryBlock block : blocks) {
				addrMap.getKey(block.getEnd(), true);
			}
		}
	}

	void dbError(IOException e) {
		program.dbError(e);
	}

	/**
	 * Returns the address factory for the program.
	 * 
	 * @return program address factory
	 */
	AddressFactory getAddressFactory() {
		return addrMap.getAddressFactory();
	}

	/**
	 * Returns the AddressMap from the program.
	 * 
	 * @return program address map
	 */
	AddressMapDB getAddressMap() {
		return addrMap;
	}

	MemoryMapDBAdapter getMemoryMapAdapterForNativeSources() {
		return adapter;
	}

	FileBytesAdapter getFileBytesAdapterForNativeSources() {
		return fileBytesAdapter;
	}

	@Override
	public AddressSetView getAllInitializedAddressSet() {
		MemoryAddressSetViews localAddrSetViews = getMemoryAddressSetViews();
		return new AddressSetViewAdapter(localAddrSetViews.initialized);
	}

	@Override
	public AddressSetView getLoadedAndInitializedAddressSet() {
		MemoryAddressSetViews localAddrSetViews = getMemoryAddressSetViews();
		return new AddressSetViewAdapter(localAddrSetViews.initializedAndLoaded);
	}

	@Override
	public boolean isExternalBlockAddress(Address addr) {
		MemoryAddressSetViews localAddrSetViews = getMemoryAddressSetViews();
		return localAddrSetViews.externalBlock.contains(addr);
	}

	@Override
	public AddressSetView getExecuteSet() {
		MemoryAddressSetViews localAddrSetViews = getMemoryAddressSetViews();
		return new AddressSetViewAdapter(localAddrSetViews.execute);
	}

	void checkMemoryWrite(MemoryBlockDB block, Address start, long length)
			throws MemoryAccessException {

		if (!block.contains(start)) {
			throw new MemoryAccessException(
				block.getName() + " does not contain address " + start.toString(true));
		}

		// TODO: We should not really permit changing Data where Dynamic datatype resides
		// since it could impact its computed length.

		try {
			Address endAddr = start.addNoWrap(length - 1);
			if (!block.contains(start)) {
				throw new MemoryAccessException(block.getName() + " does not contain range " +
					start.toString(true) + "-" + endAddr);
			}

			if (block.isMapped()) {
				checkMemoryWriteMappedBlock(block, start, endAddr);
			}
			else {
				checkMemoryWriteNonMappedBlock(block, start, endAddr);
			}
		}
		catch (AddressOverflowException e) {
			throw new MemoryAccessException("invalid address range specified for address " +
				start.toString(true) + " (length: " + length + ")");
		}
	}

	private void checkMemoryWriteMappedBlock(MemoryBlockDB mappedBlock, Address start,
			Address endAddr) throws AddressOverflowException, MemoryAccessException {
		long startOffset = start.subtract(mappedBlock.getStart());
		long endOffset = endAddr.subtract(mappedBlock.getStart());

		// determine source block(s) for mapped block
		MemoryBlockSourceInfo info = mappedBlock.getSourceInfos().get(0);
		AddressRange mappedRange = info.getMappedRange().get();
		Address mappedRangeMinAddr = mappedRange.getMinAddress();

		Address mappedStartAddress, mappedEndAddress;
		if (mappedBlock.getType() == MemoryBlockType.BIT_MAPPED) {
			mappedStartAddress = mappedRangeMinAddr.addNoWrap(startOffset / 8);
			mappedEndAddress = mappedRangeMinAddr.addNoWrap(endOffset / 8);
		}
		else { // BYTE_MAPPED
			ByteMappingScheme byteMappingScheme = info.getByteMappingScheme().get();
			mappedStartAddress =
				byteMappingScheme.getMappedSourceAddress(mappedRangeMinAddr, startOffset);
			mappedEndAddress =
				byteMappingScheme.getMappedSourceAddress(mappedRangeMinAddr, endOffset);
		}

		for (MemoryBlockDB b : getBlocks(mappedStartAddress, mappedEndAddress)) {
			Address minAddr = Address.min(b.getEnd(), mappedEndAddress);
			Address maxAddr = Address.max(b.getStart(), mappedStartAddress);
			checkMemoryWrite(b, minAddr, maxAddr.subtract(minAddr) + 1);
		}
	}

	private void checkMemoryWriteNonMappedBlock(MemoryBlockDB nonMappedBlock, Address start,
			Address endAddr) throws MemoryAccessException {
		// TODO: could contain uninitialized region which is illegal to write to although block.isInitialized
		// may not be of much help since it reflects the first sub-block only - seems like mixing is a bad idea

		checkRangeForInstructions(start, endAddr);

		// Check all mapped-block address ranges which map onto the range to be modified
		Collection<MemoryBlockDB> mappedBlocks = nonMappedBlock.getMappedBlocks();
		if (mappedBlocks != null) {
			for (MemoryBlockDB mappedBlock : mappedBlocks) {

				// Determine source intersection with mapped block
				MemoryBlockSourceInfo info = mappedBlock.getSourceInfos().get(0);
				AddressRange mappedRange = info.getMappedRange().get();
				mappedRange = mappedRange.intersectRange(start, endAddr);
				if (mappedRange == null) {
					continue; // no intersection with range of interest
				}
				AddressRange range = getMappedRange(mappedBlock, mappedRange);
				if (range == null) {
					continue; // unexpected
				}
				checkRangeForInstructions(range.getMinAddress(), range.getMaxAddress());
			}
		}
	}

	@Override
	public MemoryBlock getBlock(Address addr) {
		return getBlockDB(addr);
	}

	@Override
	public synchronized MemoryBlock getBlock(String blockName) {
		// find block that might have been cached from previous call
		MemoryBlock memoryBlock = nameBlockMap.get(blockName);
		if (memoryBlock != null) {
			if (memoryBlock == NoBlock) {
				// found placeholder, have searched and found nothing before
				return null;
			}
			return memoryBlock;
		}

		for (MemoryBlock block : blocks) {
			if (block.getName().equals(blockName)) {
				nameBlockMap.put(blockName, block);
				return block;
			}
		}

		// store placeholder there is no memory block with that name
		nameBlockMap.put(blockName, NoBlock);
		return null;
	}

	/**
	 * Result of a native address-index lookup: a definite hit (with its Java block), a definite
	 * kernel miss, or an inconsistent/unusable index that must fail explicitly instead of
	 * falling back to the Java binary search.
	 */
	private static final class NativeBlockLookup {
		static final int HIT = 0;
		static final int MISS = 1;
		static final int INCONSISTENT = 2;
		static final int USE_JAVA = 3;

		final int kind;
		final MemoryBlock block;

		NativeBlockLookup(int kind, MemoryBlock block) {
			this.kind = kind;
			this.block = block;
		}

		static NativeBlockLookup hit(MemoryBlock block) {
			return new NativeBlockLookup(HIT, block);
		}

		static NativeBlockLookup miss() {
			return new NativeBlockLookup(MISS, null);
		}

		static NativeBlockLookup inconsistent() {
			return new NativeBlockLookup(INCONSISTENT, null);
		}

		static NativeBlockLookup useJava() {
			return new NativeBlockLookup(USE_JAVA, null);
		}
	}

	private synchronized MemoryBlock getBlockDB(Address addr) {
		if (lastBlock != null) {
			if (lastBlock.contains(addr)) {
				return lastBlock;
			}
		}
		if (nativeMemEnabled) {
			NativeBlockLookup lookup = getBlockDBNative(addr);
			switch (lookup.kind) {
				case NativeBlockLookup.HIT:
					lastBlock = lookup.block;
					return lookup.block;
				case NativeBlockLookup.MISS:
					// A consistent kernel miss is a definitive null: the Java parser must not run.
					return null;
				case NativeBlockLookup.INCONSISTENT:
					throw new IllegalStateException(
						"native address index generation mismatch (torn or foreign index)");
				case NativeBlockLookup.USE_JAVA:
				default:
					// The shell has no index pushed at all (e.g. an uninitialised map): keep
					// the historical Java lookup for this setup-only case.
					break;
			}
		}
		List<MemoryBlockDB> tmpBlocks = blocks;
		nativeAddrJavaSearches.incrementAndGet();
		int index = Collections.binarySearch(tmpBlocks, addr, BLOCK_ADDRESS_COMPARATOR);
		if (index >= 0) {
			lastBlock = tmpBlocks.get(index);
			return lastBlock;
		}
		index = -index - 2;
		if (index >= 0) {
			MemoryBlock block = tmpBlocks.get(index);
			if (block.contains(addr)) {
				lastBlock = block;
				return block;
			}
		}
		return null;
	}

	/**
	 * Resolves an address through the kernel's address index as the single resolver on the
	 * switched path. The generation is sampled before and after the find so a torn or foreign
	 * index is detected and reported as {@link NativeBlockLookup#INCONSISTENT}; a consistent
	 * kernel miss is a definitive {@link NativeBlockLookup#MISS}. No caller falls back to the
	 * Java binary search on this path.
	 *
	 * <p>When the shell itself has no index pushed (no manager, no view, no index) the lookup
	 * returns {@link NativeBlockLookup#USE_JAVA} so this setup-only case keeps the historical
	 * Java lookup; the switch-off path is likewise unchanged.
	 *
	 * @param addr the address to resolve
	 * @return the kernel's answer: hit with the Java block, definitive miss, inconsistent, or
	 *         use-Java when no index was ever pushed
	 */
	private NativeBlockLookup getBlockDBNative(Address addr) {
		long pushed = nativeAddrIndexGeneration;
		if (pushed < 0) {
			return NativeBlockLookup.useJava();
		}
		long manager = dbHandle.getNativeBufferMgrHandle();
		if (manager == 0) {
			return NativeBlockLookup.useJava();
		}
		NativeMemoryView view = getNativeView();
		if (view == null) {
			return NativeBlockLookup.useJava();
		}
		long generation = view.addrIndexGeneration(manager);
		if (generation != pushed) {
			return NativeBlockLookup.inconsistent();
		}
		AddressSpace space = addr.getAddressSpace();
		NativeMemoryView.AddrBlockHit hit =
			view.findBlock(manager, space.getSpaceID(), addr.getOffset());
		if (hit == null || view.addrIndexGeneration(manager) != generation) {
			return NativeBlockLookup.inconsistent();
		}
		nativeAddrLookups.incrementAndGet();
		if (!hit.found()) {
			return NativeBlockLookup.miss();
		}
		for (MemoryBlockDB block : blocks) {
			if (block.getID() == hit.blockId()) {
				return NativeBlockLookup.hit(block);
			}
		}
		// The kernel named a block id that is not in the current Java block list: a foreign
		// or stale answer, not something the Java parser should paper over.
		return NativeBlockLookup.inconsistent();
	}

	private void fireBlockAdded(MemoryBlock newBlock) {
		AddressRange range = new AddressRangeImpl(newBlock.getStart(), newBlock.getEnd());
		program.getTreeManager().addMemoryBlock(newBlock.getName(), range);
		program.setChanged(ProgramEvent.MEMORY_BLOCK_ADDED, newBlock.getStart(), newBlock.getEnd(),
			null, null);
		program.fireEvent(new DomainObjectChangeRecord(DomainObjectEvent.RESTORED));
	}

	private void fireBlockSplit(MemoryBlockDB originalBlock, MemoryBlockDB newBlock) {
		program.setChanged(ProgramEvent.MEMORY_BLOCK_SPLIT, null, null, originalBlock, newBlock);
		program.fireEvent(new DomainObjectChangeRecord(DomainObjectEvent.RESTORED));
	}

	private void fireBlockRemoved(Address blockStartAddr) {
		program.setChanged(ProgramEvent.MEMORY_BLOCK_REMOVED, blockStartAddr, null);
		program.fireEvent(new DomainObjectChangeRecord(DomainObjectEvent.RESTORED));
	}

	private void fireBlockMoved(MemoryBlockDB block, Address oldStartAddr) {
		program.setChanged(ProgramEvent.MEMORY_BLOCKS_JOINED, oldStartAddr, block);
		program.fireEvent(new DomainObjectChangeRecord(DomainObjectEvent.RESTORED));
	}

	/**
	 * Two blocks have been joined producing newBlock. The block which was eliminated can be
	 * identified using the oldBlockStartAddr.
	 * 
	 * @param newBlock new joined memory block
	 * @param oldBlockStartAddr original start address of affected block
	 */
	private void fireBlocksJoined(MemoryBlock newBlock, Address oldBlockStartAddr) {
		program.setChanged(ProgramEvent.MEMORY_BLOCKS_JOINED, oldBlockStartAddr, newBlock);
	}

	void fireBlockChanged(MemoryBlock block) {
		if (program != null) {
			program.setChanged(ProgramEvent.MEMORY_BLOCK_CHANGED, block, null);
		}

		// name could have changed
		nameBlockMap = new HashMap<>();
	}

	void fireBytesChanged(Address addr, int count) {
		try {
			Address end = addr.addNoWrap(count - 1);

			program.getCodeManager().memoryChanged(addr, end);
			program.setChanged(ProgramEvent.MEMORY_BYTES_CHANGED, addr, end, null, null);

		}
		catch (AddressOverflowException e) {
			// shouldn't happen
			throw new AssertException(e.getMessage());
		}
	}

	/**
	 * E0 (§5.1): one-line delegate to the program's unique {@code NativeEventDispatcher},
	 * the sole poll consumer. Signature kept for the existing callers
	 * ({@code MemoryBlockDB} write paths); the former poll loop, visible filtering and
	 * 11–17 dispatch now live in the dispatcher, which routes by the kernel
	 * {@code visible} bit and calls back into the {@code fireBlock*}/{@code fireBytesChanged}
	 * methods above. Suppressed ({@code visible=0}) BYTES events are consumed here for
	 * invalidate-only delivery (§6.3) instead of being left queued.
	 * <p>
	 * The manager used is THIS map (§5.2: events are generated and consumed by the same
	 * manager). The program's own memory manager is normally this instance; the LS-1
	 * detached-map scaffold (a second {@code MemoryMapDB} on its own handle feeding a
	 * {@code RecordingProgram}) dispatches through this path too.
	 * @return the number of events delivered
	 */
	int dispatchNativeEvents() {
		if (!nativeMemEnabled || program == null) {
			return 0;
		}
		if (program.getMemory() == this) {
			return program.dispatchNativeEvents();
		}
		return program.dispatchNativeEvents(this);
	}

	private Address decodeNativeEventAddress(long packed) {
		if (NativeMemoryView.isEventNoAddress(packed)) {
			return null;
		}
		NativeMemoryView.DecodedEventAddress decoded = NativeMemoryView.decodeEventAddress(packed);
		AddressSpace space = program.getAddressFactory().getAddressSpace((int) decoded.spaceId());
		return space == null ? null : space.getAddress(decoded.offset());
	}

	private MemoryBlock getBlockById(long id) {
		if (blocks == null) {
			return null;
		}
		for (MemoryBlockDB block : blocks) {
			if (block.getID() == id) {
				return block;
			}
		}
		return null;
	}

	@Override
	public boolean isBigEndian() {
		return defaultEndian == BIG_ENDIAN;
	}

	@Override
	public MemoryBlock createInitializedBlock(String name, Address start, long size,
			byte initialValue, TaskMonitor monitor, boolean overlay) throws LockException,
			MemoryConflictException, AddressOverflowException, CancelledException {

		InputStream fillStream = null;
		if (initialValue != 0) {
			final int fillByte = initialValue & 0xff;
			fillStream = new InputStream() {
				@Override
				public int read() throws IOException {
					return fillByte;
				}
			};
		}
		return createInitializedBlock(name, start, fillStream, size, monitor, overlay);
	}

	private Address createOverlaySpace(String name, Address start, long dataLength)
			throws IllegalStateException, AddressOverflowException, LockException {

		start.addNoWrap(dataLength - 1);// just tests the AddressOverflow condition.

		ProgramOverlayAddressSpace ovSpace =
			createUniqueOverlaySpace(name, start.getAddressSpace());

		Address ovAddr = ovSpace.getAddressInThisSpaceOnly(start.getOffset());
		return ovAddr;
	}

	/**
	 * Create a new overlay space based upon the given base AddressSpace.
	 * The specified overlaySpaceName may be modified to ensure name validity and uniqueness.
	 * @param overlaySpaceName the name of the new overlay space.
	 * @param baseSpace the base AddressSpace to overlay (i.e., overlayed-space)
	 * @return the new overlay space
	 * @throws LockException if the program is shared and not checked out exclusively.
	 * @throws IllegalStateException if image base override is active
	 */
	private ProgramOverlayAddressSpace createUniqueOverlaySpace(String overlaySpaceName,
			AddressSpace baseSpace) throws IllegalStateException, LockException {

		ProgramAddressFactory addressFactory = program.getAddressFactory();
		overlaySpaceName = fixupOverlaySpaceName(overlaySpaceName);
		String spaceName = overlaySpaceName;
		int index = 1;
		while (addressFactory.getAddressSpace(spaceName) != null) {
			spaceName = overlaySpaceName + "." + index++;
		}
		try {
			return program.createOverlaySpace(spaceName, baseSpace);
		}
		catch (DuplicateNameException | InvalidNameException e) {
			throw new AssertionError(e);
		}
	}

	/**
	 * Generate an allowed address space name from a block name. Use of unsupported characters will
	 * be converted to underscore (includes colon and all whitespace chars). double-underscore to
	 * ensure uniqueness.
	 * 
	 * @param blockName corresponding memory block name
	 * @return overlay space name
	 */
	private String fixupOverlaySpaceName(String blockName) {
		int len = blockName.length();
		StringBuffer buf = new StringBuffer(len);
		for (int i = 0; i < len; i++) {
			char c = blockName.charAt(i);
			if (c == ':' || c <= 0x20) {
				buf.append('_');
			}
			else {
				buf.append(c);
			}
		}
		return buf.toString();
	}

	@Override
	public MemoryBlock createInitializedBlock(String name, Address start, InputStream is,
			long length, TaskMonitor monitor, boolean overlay) throws MemoryConflictException,
			AddressOverflowException, CancelledException, LockException {
		checkBlockName(name);
		try (Closeable c = lock.write()) {
			checkBlockSize(length, true);

			program.checkExclusiveAccess();
			if (monitor != null && is != null) {
				is = new MonitoredInputStream(is, monitor);
			}
			boolean createdOverlaySpace = false;
			if (overlay && !start.getAddressSpace().isOverlaySpace()) {
				start = createOverlaySpace(name, start, length);
				createdOverlaySpace = true;
			}
			else {
				checkRange(start, length);
			}
			try {
				MemoryBlockDB newBlock =
					adapter.createInitializedBlock(name, start, is, length, MemoryBlock.READ);
				addToAllAddressSet(newBlock.getStart(), newBlock.getEnd());
				initializeBlocks();
				fireBlockAdded(newBlock);
				return newBlock;
			}
			catch (IOCancelledException e) {
				// this assumes the adapter has already cleaned up any partially created buffers.
				if (createdOverlaySpace) {
					attemptOverlaySpaceRemoval((OverlayAddressSpace) start.getAddressSpace());
				}
				throw new CancelledException();
			}
			catch (IOException e) {
				program.dbError(e);
			}

			return null;
		}
	}

	@Override
	public MemoryBlock createInitializedBlock(String name, Address start, FileBytes fileBytes,
			long offset, long length, boolean overlay) throws LockException,
			MemoryConflictException, AddressOverflowException, IndexOutOfBoundsException {

		checkBlockName(name);
		try (Closeable c = lock.write()) {
			checkBlockSize(length, true);
			program.checkExclusiveAccess();
			checkFileBytesRange(fileBytes, offset, length);

			if (overlay && !start.getAddressSpace().isOverlaySpace()) {
				start = createOverlaySpace(name, start, length);
			}
			else {
				checkRange(start, length);
			}
			try {
				MemoryBlockDB newBlock = adapter.createFileBytesBlock(name, start, length,
					fileBytes, offset, MemoryBlock.READ);
				addToAllAddressSet(newBlock.getStart(), newBlock.getEnd());
				initializeBlocks();
				fireBlockAdded(newBlock);
				return newBlock;
			}
			catch (IOException e) {
				program.dbError(e);
			}

			return null;
		}
	}

	private void checkFileBytesRange(FileBytes fileBytes, long offset, long length) {
		if (length <= 0) {
			throw new IllegalArgumentException("Length must be > 0, got " + length);
		}
		if (offset < 0 || offset >= fileBytes.getSize()) {
			long limit = fileBytes.getSize() - 1;
			throw new IndexOutOfBoundsException(
				"Offset must be in range [0," + limit + "], got " + offset);
		}
		if (offset + length > fileBytes.getSize()) {
			throw new IndexOutOfBoundsException(
				"Specified length extends beyond file bytes length");
		}

	}

	@Override
	public MemoryBlock createUninitializedBlock(String name, Address start, long size,
			boolean overlay)
			throws MemoryConflictException, AddressOverflowException, LockException {

		checkBlockName(name);
		try (Closeable c = lock.write()) {
			checkBlockSize(size, false);

			program.checkExclusiveAccess();

			if (overlay && !start.getAddressSpace().isOverlaySpace()) {
				start = createOverlaySpace(name, start, size);
			}
			else {
				checkRange(start, size);
			}
			try {
				MemoryBlockDB newBlock = adapter.createBlock(MemoryBlockType.DEFAULT, name, start,
					size, null, false, MemoryBlock.READ, 0);
				addToAllAddressSet(newBlock.getStart(), newBlock.getEnd());
				initializeBlocks();
				fireBlockAdded(newBlock);
				return newBlock;
			}
			catch (IOException e) {
				program.dbError(e);
			}
		}
		return null;
	}

	@Override
	public MemoryBlock createBitMappedBlock(String name, Address start, Address mappedAddress,
			long length, boolean overlay) throws MemoryConflictException, AddressOverflowException,
			LockException, IllegalArgumentException {

		try (Closeable c = lock.write()) {
			checkBlockSize(length, false);
			program.checkExclusiveAccess();
			mappedAddress.addNoWrap((length - 1) / 8);// just to check if length fits in address space
			if (overlay && !start.getAddressSpace().isOverlaySpace()) {
				start = createOverlaySpace(name, start, length);
			}
			else {
				checkRange(start, length);
			}
			try {
				MemoryBlockDB newBlock = adapter.createBlock(MemoryBlockType.BIT_MAPPED, name,
					start, length, mappedAddress, false, MemoryBlock.READ, 0);
				addToAllAddressSet(newBlock.getStart(), newBlock.getEnd());
				initializeBlocks();
				fireBlockAdded(newBlock);
				return newBlock;
			}
			catch (IOException e) {
				program.dbError(e);
			}
		}
		return null;
	}

	@Override
	public MemoryBlock createByteMappedBlock(String name, Address start, Address mappedAddress,
			long length, ByteMappingScheme byteMappingScheme, boolean overlay)
			throws MemoryConflictException, AddressOverflowException, LockException {

		// T1 LS-1 C5d: the shell no longer refuses mapped creation here; the adapter-level
		// test-bit backstop (mappedOracleForTests) is the remaining guard. Creation timing and
		// the fit checks below are unchanged.
		int mappingScheme = 0; // use for 1:1 mapping
		if (byteMappingScheme == null) {
			byteMappingScheme = new ByteMappingScheme(mappingScheme); // 1:1 mapping
		}
		else if (!byteMappingScheme.isOneToOneMapping()) {
			mappingScheme = byteMappingScheme.getEncodedMappingScheme();
		}

		try (Closeable c = lock.write()) {
			checkBlockSize(length, false);
			program.checkExclusiveAccess();
			byteMappingScheme.getMappedSourceAddress(mappedAddress, length - 1); // source fit check
			if (overlay && !start.getAddressSpace().isOverlaySpace()) {
				start = createOverlaySpace(name, start, length);
			}
			else {
				checkRange(start, length);
			}
			try {
				MemoryBlockDB newBlock = adapter.createBlock(MemoryBlockType.BYTE_MAPPED, name,
					start, length, mappedAddress, false, MemoryBlock.READ, mappingScheme);
				addToAllAddressSet(newBlock.getStart(), newBlock.getEnd());
				initializeBlocks();
				fireBlockAdded(newBlock);
				return newBlock;
			}
			catch (IOException e) {
				program.dbError(e);
			}
		}
		return null;
	}

	/**
	 * Check new block name for validity
	 * 
	 * @param name new block name
	 * @throws IllegalArgumentException if invalid block name specified
	 */
	void checkBlockName(String name) throws IllegalArgumentException {
		if (!Memory.isValidMemoryBlockName(name)) {
			throw new IllegalArgumentException("Invalid block name: " + name);
		}
	}

	@Override
	public MemoryBlock createBlock(MemoryBlock block, String name, Address start, long length)
			throws MemoryConflictException, AddressOverflowException, LockException {
		checkBlockName(name);
		try (Closeable c = lock.write()) {
			checkBlockSize(length, block.isInitialized());
			program.checkExclusiveAccess();
			checkRange(start, length);
			try {
				Address mappedAddr = null;
				int mappingScheme = 0;
				if (block.isMapped()) {
					MemoryBlockSourceInfo info = block.getSourceInfos().get(0);
					if (block.getType() == MemoryBlockType.BYTE_MAPPED) {
						mappingScheme = info.getByteMappingScheme().get().getEncodedMappingScheme();
					}
					mappedAddr = info.getMappedRange().get().getMinAddress();
				}
				MemoryBlockDB newBlock = adapter.createBlock(block.getType(), name, start, length,
					mappedAddr, block.isInitialized(), block.getFlags(), mappingScheme);
				addToAllAddressSet(newBlock.getStart(), newBlock.getEnd());
				initializeBlocks();
				fireBlockAdded(newBlock);
				return newBlock;
			}
			catch (IOException e) {
				program.dbError(e);
			}
			return null;

		}
	}

	@Override
	public long getSize() {
		return allAddrSet.getNumAddresses();
	}

	@Override
	public MemoryBlock[] getBlocks() {
		return lock.withRead(() -> blocks.toArray(new MemoryBlock[blocks.size()]));
	}

	@Override
	public void moveBlock(MemoryBlock block, Address newStartAddr, TaskMonitor monitor)
			throws MemoryBlockException, MemoryConflictException, AddressOverflowException,
			LockException {
		try (Closeable c = lock.write()) {
			program.checkExclusiveAccess();
			checkBlock(block);
			MemoryBlockDB memBlock = (MemoryBlockDB) block;

			Address oldStartAddr = block.getStart();
			if (block.isOverlay() && block.getStart().isNonLoadedMemoryAddress()) {
				// impose convention-based restriction
				throw new IllegalArgumentException("OTHER overlay blocks cannot be moved");
			}
			program.setEventsEnabled(false);// ensure that no domain object change
			// events go out that would cause screen updates;
			// the code manager will be locked until the remove is done
			try {
				Address newEndAddr = newStartAddr.addNoWrap(block.getSize() - 1);
				AddressSet set = new AddressSet(allAddrSet); // could be slow
				set.delete(block.getStart(), block.getEnd());
				if (set.intersects(newStartAddr, newEndAddr)) {
					throw new MemoryConflictException(
						"Block move conflicts with another existing memory block");
				}
				try {
					memBlock.setStartAddress(newStartAddr);
					reloadAll();
				}
				catch (IOException e) {
					program.dbError(e);
				}
				program.moveAddressRange(oldStartAddr, newStartAddr, memBlock.getSize(), monitor);
			}
			finally {
				program.invalidate();
				program.setEventsEnabled(true);
			}
			fireBlockMoved(memBlock, oldStartAddr);

		}
	}

	@Override
	public void split(MemoryBlock block, Address addr) throws MemoryBlockException, LockException {
		try (Closeable c = lock.write()) {
			program.checkExclusiveAccess();
			checkBlock(block);
			MemoryBlockDB memBlock = (MemoryBlockDB) block;
			try {
				MemoryBlockDB newBlock = memBlock.split(addr);
				initializeBlocks();
				if (newBlock == null) {
					// the kernel committed the split and queued the event; replay it
					dispatchNativeEvents();
				}
				else {
					fireBlockSplit(memBlock, newBlock);
				}
			}
			catch (IOException e) {
				program.dbError(e);
			}
		}
	}

	@Override
	public MemoryBlock join(MemoryBlock blockOne, MemoryBlock blockTwo)
			throws MemoryBlockException, LockException {
		try (Closeable c = lock.write()) {
			// swap if second block is before first block
			if (blockOne.getStart().compareTo(blockTwo.getStart()) > 0) {
				MemoryBlock tmp = blockOne;
				blockOne = blockTwo;
				blockTwo = tmp;
			}

			checkPreconditionsForJoining(blockOne, blockTwo);

			MemoryBlockDB memBlock1 = (MemoryBlockDB) blockOne;
			MemoryBlockDB memBlock2 = (MemoryBlockDB) blockTwo;

			Address block1Addr = blockOne.getStart();
			Address block2Addr = blockTwo.getStart();

			MemoryBlock newBlock = null;
			try {
				boolean nativeJoin = memBlock1.join(memBlock2);
				if (nativeJoin) {
					// the join plan does not rebuild, but the Java block list must be
					// rebuilt from the committed rows (the index is pushed again)
					initializeBlocks();
				}
				newBlock = getBlockDB(block1Addr);
				if (nativeJoin) {
					// the kernel committed the join and queued the event; replay it
					dispatchNativeEvents();
				}
				else {
					fireBlocksJoined(newBlock, block2Addr);
				}
			}
			catch (IOException e) {
				program.dbError(e);
			}
			return newBlock;
		}
	}

	private void checkPreconditionsForJoining(MemoryBlock block1, MemoryBlock block2)
			throws MemoryBlockException, LockException {
		program.checkExclusiveAccess();
		checkBlockForJoining(block1);
		checkBlockForJoining(block2);
	}

	private void checkBlockForJoining(MemoryBlock block) {
		checkBlock(block);
	}

	private void checkBlock(MemoryBlock block) {
		if (!(block instanceof MemoryBlockDB)) {
			throw new IllegalArgumentException("Blocks do not belong to this program");
		}
		MemoryBlockDB blockDB = (MemoryBlockDB) block;
		if (blockDB.memMap != this) {
			throw new IllegalArgumentException("Blocks do not belong to this program");
		}
		blockDB.checkValid();
	}

	@Override
	public MemoryBlock convertToInitialized(MemoryBlock uninitializedBlock, byte initialValue)
			throws MemoryBlockException, LockException {
		try (Closeable c = lock.write()) {
			checkBlock(uninitializedBlock);
			program.checkExclusiveAccess();
			MemoryBlockDB memBlock = (MemoryBlockDB) uninitializedBlock;
			try {
				boolean nativeConverted = memBlock.initializeBlock(initialValue);
				initializeBlocks();
				if (nativeConverted) {
					// the kernel committed the conversion and queued the events; replay them
					dispatchNativeEvents();
				}
				else {
					fireBlockChanged(memBlock);
					fireBytesChanged(memBlock.getStart(), (int) memBlock.getSize());
				}
				return memBlock;
			}
			catch (IOException e) {
				program.dbError(e);
			}
			return null;

		}
	}

	@Override
	public MemoryBlock convertToUninitialized(MemoryBlock initializedBlock)
			throws MemoryBlockException, LockException {
		try (Closeable c = lock.write()) {
			program.checkExclusiveAccess();
			checkBlock(initializedBlock);
			MemoryBlockDB memBlock = (MemoryBlockDB) initializedBlock;
			try {
// FIXME: clear instructions in initializedBlock or any block which maps to it
				boolean nativeConverted = memBlock.uninitializeBlock();
				initializeBlocks();
				if (nativeConverted) {
					// the kernel committed the conversion and queued the events; replay them
					dispatchNativeEvents();
				}
				else {
					fireBlockChanged(memBlock);
					fireBytesChanged(memBlock.getStart(), (int) memBlock.getSize());
				}
				return memBlock;
			}
			catch (IOException e) {
				program.dbError(e);
			}
			return null;

		}
	}

	@Override
	public Address findBytes(Address addr, byte[] bytes, byte[] masks, boolean forward,
			TaskMonitor monitor) {
		if (monitor == null) {
			monitor = TaskMonitor.DUMMY;
		}
		AddressSetView set = getLoadedAndInitializedAddressSet();
		AddressIterator it = set.getAddresses(addr, forward);
		byte[] b = new byte[bytes.length];
		if (forward) {
			while (it.hasNext() && !monitor.isCancelled()) {
				Address addr2 = it.next();
				int moffset = match(addr2, bytes, masks, b, forward);
				if (moffset < 0) {
					try {
						Address jumpAddr = addr2.addNoWrap(-moffset);
						if (jumpAddr.hasSameAddressSpace(addr2)) {
							it = set.getAddresses(jumpAddr, forward);
						}
						monitor.incrementProgress(-moffset);
					}
					catch (AddressOverflowException e) {
						// ignore
					}
					continue;
				}
				if (moffset == 1) {
					return addr2;
				}

				monitor.incrementProgress(moffset);
			}
		}
		else {
			while (it.hasNext() && !monitor.isCancelled()) {
				Address addr2 = it.next();
				int moffset = match(addr2, bytes, masks, b, forward);
				if (moffset == 1) {
					return addr2;
				}

				monitor.incrementProgress(moffset);
			}
		}
		return null;
	}

	@Override
	public Address findBytes(Address startAddr, Address endAddr, byte[] bytes, byte[] masks,
			boolean forward, TaskMonitor monitor) {
		if (monitor == null) {
			monitor = TaskMonitor.DUMMY;
		}
		AddressSetView set = getAllInitializedAddressSet();
		AddressIterator it = set.getAddresses(startAddr, forward);
		byte[] b = new byte[bytes.length];
		if (forward) {
			while (it.hasNext() && !monitor.isCancelled()) {
				Address addr2 = it.next();
				if (addr2.compareTo(endAddr) > 0) {
					return null;
				}
				int moffset = match(addr2, bytes, masks, b, forward);
				if (moffset < 0) {
					try {
						Address jumpAddr = addr2.addNoWrap(-moffset);
						if (jumpAddr.hasSameAddressSpace(addr2)) {
							it = set.getAddresses(jumpAddr, forward);
						}
						monitor.incrementProgress(-moffset);
					}
					catch (AddressOverflowException e) {
						moffset = -moffset;
						for (int i = 0; i < moffset; i++) {
							if (it.hasNext()) {
								it.next();
							}
							else {
								break;
							}
						}
						monitor.incrementProgress(moffset);
					}
					continue;
				}
				if (moffset == 1) {
					return addr2;
				}

				// No match, and we're going to move to the next address so increment our
				// progress by 1.
				monitor.incrementProgress(1);
			}
		}
		else {
			while (it.hasNext() && !monitor.isCancelled()) {
				Address addr2 = it.next();
				if (addr2.compareTo(endAddr) < 0) {
					return null;
				}
				int moffset = match(addr2, bytes, masks, b, forward);
				if (moffset == 1) {
					return addr2;
				}

				// If we're here, then no match was found so just increment to the monitor
				// by 1 (one address).
				monitor.incrementProgress(1);
			}
		}
		return null;
	}

	/**
	 * Tests if the memory contains a sequence of contiguous bytes that match the given byte array
	 * at all bit positions where the mask contains an "on" bit. The test will be something like
	 *
	 * <PRE>
	 *  for(int i = 0; i &lt; bytes.length; i++) {
	 *     if (bytes[i] != memory.getByte(addr+i) &amp; masks[i]) {
	 *         return false;
	 *     }
	 * }
	 * </PRE>
	 *
	 * @param addr The beginning address in memory to test against.
	 * @param bytes the array of bytes to test for.
	 * @param masks the array of masks. (One for each byte in the byte array)
	 * @param forward if true, the matching is going forward, otherwise backward
	 *
	 * @return 1 if there is a match 0 if there is no match -i if no match is found, this is the
	 *         number of bytes that can be safely skipped
	 */
	private int match(Address addr, byte[] bytes, byte[] masks, byte[] data, boolean forward) {
		try {
			if (getBytes(addr, data) < data.length) {
				return 0;
			}

			//
			// if there is no mask, check is simpler
			//
			if (masks == null) {
				// check if the bytes pattern entirely matches the data
				if (Arrays.equals(data, bytes)) {
					return 1;
				}

				if (!forward) {
					return 0;
				}

				// check to see if the first byte of the pattern
				// matches any byte in the buffer
				//  if it does, return it's negative offset
				for (int j = 1; j < bytes.length; j++) {
					int off = 0;
					for (; off < (data.length - j); off++) {
						if (bytes[off] != data[j + off]) {
							break;
						}
					}
					if (off + j == data.length) {
						return -j;
					}
				}
				return -bytes.length;
			}

			// first check if the pattern entirely matches the bytes
			int i;
			for (i = 0; i < bytes.length; i++) {
				if ((data[i] & masks[i]) != (bytes[i] & masks[i])) {
					break;
				}
			}
			if (i == bytes.length) {
				return 1;
			}

			if (!forward) {
				return 0;
			}

			// check to see if the first byte of the pattern
			// matches any byte in the buffer
			//  if it does, return it's negative offset
			for (int j = 1; j < bytes.length; j++) {
				int off = 0;
				for (; off < (data.length - j); off++) {
					if ((bytes[off] & masks[off]) != (data[j + off] & masks[off])) {
						break;
					}
				}
				if (off + j == data.length) {
					return -j;
				}
			}
			return -bytes.length;
		}
		catch (Exception e) {
			return 0;
		}
	}

	@Override
	public byte getByte(Address addr) throws MemoryAccessException {
		MemoryBlock block = getBlockDB(addr);
		if (block == null) {
			throw new MemoryAccessException(
				"Address " + addr.toString(true) + " does not exist in memory");
		}
		return block.getByte(addr);
	}

	@Override
	public int getBytes(Address addr, byte[] dest) throws MemoryAccessException {
		return getBytes(addr, dest, 0, dest.length);
	}

	@Override
	public int getBytes(Address addr, byte[] dest, int dIndex, int size)
			throws MemoryAccessException {
		if (!nativeMemEnabled) {
			// Switch off (the product default): the historical Java walk is this state's
			// product path and stays byte-identical (DA186 Q1=a: C2 only removes Java
			// semantic fallback from the switch-on path).
			return getBytesJava(addr, dest, dIndex, size);
		}
		if (isMappedOracleForTests()) {
			// U6 A11 test-tree oracle mode: mapped sub-block semantics are exercised through
			// the Java walk only while the oracle flag is on; the product path (flag off)
			// never resumes it (DA187 D-5).
			return getBytesJava(addr, dest, dIndex, size);
		}
		if (size <= 0) {
			// The Java loop never enters for a non-positive request: no walk, no error.
			return 0;
		}
		if (dest == null || dIndex < 0 || dIndex > dest.length ||
			size > dest.length - dIndex) {
			// An argument-window error is not a memory question; keep the historical Java
			// answer for this call (NPE / AIOOBE / the block's own exception).
			return getBytesJava(addr, dest, dIndex, size);
		}
		long manager = dbHandle.getNativeBufferMgrHandle();
		long pushed = nativeAddrIndexGeneration;
		NativeMemoryView view = getNativeView();
		if (manager == 0 || view == null || pushed < 0) {
			// Switch on but the shell has not pushed an index yet (e.g. an uninitialised
			// map): the setup-only case keeps the historical Java walk (as C2a USE_JAVA).
			return getBytesJava(addr, dest, dIndex, size);
		}
		if (nativeCrossReadUnusable) {
			throw new IllegalStateException(
				"native cross-block read is latched unusable; invalidate the address index to retry");
		}
		if (view.addrIndexGeneration(manager) != pushed) {
			throw new IllegalStateException(
				"native address index generation mismatch (torn or foreign index)");
		}
		if (!ensureNativeReadImages(addr, size)) {
			throw new IllegalStateException(
				"native cross-block read image unavailable at " + addr.toString(true));
		}
		NativeMemoryView.CrossReadResult result = view.getBytesAt(manager,
			addr.getAddressSpace().getSpaceID(), addr.getOffset(), dest, dIndex, size);
		if (result == null) {
			latchNativeCrossReadUnusable();
			throw new IllegalStateException(
				"native cross-block read returned no result at " + addr.toString(true));
		}
		int count = (int) result.count();
		switch (result.status()) {
			case NativeMemoryView.GN_CROSS_READ_OK:
				nativeCrossReads.incrementAndGet();
				return count;
			case NativeMemoryView.GN_CROSS_READ_NO_BYTES:
				nativeCrossReads.incrementAndGet();
				throw new MemoryAccessException("Unable to read bytes at " +
					addr.getAddressSpace().getAddress(result.endAddr()).toString(true));
			case NativeMemoryView.GN_CROSS_READ_UNINITIALIZED:
				nativeCrossReads.incrementAndGet();
				throw new MemoryAccessException(
					"Attempted to read from uninitialized block");
			case NativeMemoryView.GN_CROSS_READ_NOT_SERVED:
				// C5d: a registered mapped span is served by the kernel, so -12 here means a
				// span with no registration or no owner; explicit failure, never a silent
				// second Java walk of the remainder (DA187 D-5).
				nativeCrossReads.incrementAndGet();
				throw new MemoryAccessException(
					"native cross-block read is not served at " + addr.toString(true)
						+ " (the span has no registered mapped state or no owner)");
			default:
				latchNativeCrossReadUnusable();
				throw new IllegalStateException(
					"native cross-block read failed with status " + result.status());
		}
	}

	/**
	 * The switch-off product walk of {@link #getBytes}, kept byte-identical to the historical
	 * Java implementation (DA186 Q1=a; the switch-on path never uses it as a fallback).
	 */
	private int getBytesJava(Address addr, byte[] dest, int dIndex, int size)
			throws MemoryAccessException {
		int numRead = 0;
		long lastRead = 0;
		while (numRead < size) {
			try {
				addr = addr.addNoWrap(lastRead);
				MemoryBlock block = getBlock(addr);
				if (block == null) {
					break;
				}
				if (block.isInitialized() || block.isMapped()) {
					lastRead = block.getBytes(addr, dest, numRead + dIndex, size - numRead);
				}
				else {
					break;
				}
				numRead += lastRead;
			}
			catch (AddressOverflowException e) {
				break;
			}
		}
		if (numRead == 0 && size > 0) {
			throw new MemoryAccessException("Unable to read bytes at " + addr.toString(true));
		}
		return numRead;
	}

	/**
	 * Primes the kernel images of every block a native cross-block read window touches.
	 * Images attach lazily (J-M6), while the kernel's walk resolves each block from the
	 * address index and then needs that block's image; priming is shell bookkeeping only,
	 * not a re-implementation of the walk: the kernel still decides every byte and the
	 * loop outcome.
	 * @param addr first address of the read
	 * @param size requested byte count (positive)
	 * @return true when every touched block's image is attached
	 */
	private boolean ensureNativeReadImages(Address addr, int size) {
		Address last;
		try {
			last = addr.addNoWrap(size - 1);
		}
		catch (AddressOverflowException e) {
			last = addr.getAddressSpace().getMaxAddress();
		}
		AddressSpace space = addr.getAddressSpace();
		List<MemoryBlockDB> snapshot = blocks;
		if (snapshot == null) {
			return false;
		}
		for (MemoryBlockDB block : snapshot) {
			if (!space.equals(block.getStart().getAddressSpace())) {
				continue;
			}
			if (block.getEnd().compareTo(addr) < 0 || block.getStart().compareTo(last) > 0) {
				continue;
			}
			if (!block.ensureNativeImage()) {
				return false;
			}
			if (block.isMapped() && !ensureMappedSourceImages(block)) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Attaches the kernel image of every block this block's mapped sub-blocks resolve into,
	 * recursively (C5d): the kernel stages a mapped copy through the source block's image, so
	 * a source outside the request window still needs an image. Each block is visited once, so
	 * a mapped cycle terminates here and is reported by the kernel (-21).
	 * @param block the block whose mapped sources to attach
	 * @return true when every mapped source image is attached
	 */
	boolean ensureMappedSourceImages(MemoryBlockDB block) {
		return ensureMappedSourceImages(block, new HashSet<>());
	}

	private boolean ensureMappedSourceImages(MemoryBlockDB block, Set<Long> visited) {
		if (!block.isMapped() || !visited.add(block.getID())) {
			return true;
		}
		for (MemoryBlockSourceInfo info : block.getSourceInfos()) {
			Optional<AddressRange> mappedRange = info.getMappedRange();
			if (mappedRange.isEmpty()) {
				continue;
			}
			AddressRange range = mappedRange.get();
			for (MemoryBlockDB source : getBlocks(range.getMinAddress(), range.getMaxAddress())) {
				if (!source.ensureNativeImage()) {
					return false;
				}
				if (!ensureMappedSourceImages(source, visited)) {
					return false;
				}
			}
		}
		return true;
	}

	/**
	 * Records that the kernel's cross-block read path failed at the ABI level and counts
	 * one fallback warning. The latch holds until the index is pushed or invalidated
	 * again, so a broken native path is not retried on every read.
	 */
	private void latchNativeCrossReadUnusable() {
		if (nativeCrossReadUnusable) {
			return;
		}
		nativeCrossReadUnusable = true;
		countMemFallbackWarning();
	}

	@Override
	public short getShort(Address addr) throws MemoryAccessException {
		byte[] byteBuf = new byte[2];
		int n = getBytes(addr, byteBuf, 0, 2);
		if (n != 2) {
			throw new MemoryAccessException("Could not get short at " + addr.toString(true));
		}
		return defaultEndian.getShort(byteBuf);
	}

	@Override
	public short getShort(Address addr, boolean isBigEndian) throws MemoryAccessException {
		byte[] byteBuf = new byte[2];
		int n = getBytes(addr, byteBuf, 0, 2);
		if (n != 2) {
			throw new MemoryAccessException("Could not get short at " + addr.toString(true));
		}
		if (isBigEndian) {
			return BIG_ENDIAN.getShort(byteBuf);
		}
		return LITTLE_ENDIAN.getShort(byteBuf);
	}

	@Override
	public int getShorts(Address addr, short[] dest) throws MemoryAccessException {
		return getShorts(addr, dest, 0, dest.length);
	}

	@Override
	public int getShorts(Address addr, short[] dest, int dIndex, int nElem)
			throws MemoryAccessException {
		byte[] byteBuf = new byte[2 * nElem];
		int n = getBytes(addr, byteBuf, 0, byteBuf.length);
		if (n < 2) {
			throw new MemoryAccessException("Could not read shorts at " + addr.toString(true));
		}
		// round down
		n = n / 2;
		for (int i = 0; i < 2 * n; i += 2) {
			dest[dIndex + i / 2] = defaultEndian.getShort(byteBuf, i);
		}
		return n;
	}

	@Override
	public int getShorts(Address addr, short[] dest, int dIndex, int nElem, boolean isBigEndian)
			throws MemoryAccessException {
		byte[] byteBuf = new byte[2 * nElem];
		int n = getBytes(addr, byteBuf, 0, byteBuf.length);
		if (n < 2) {
			throw new MemoryAccessException("Could not read shorts at " + addr.toString(true));
		}
		// round down
		n = n / 2;
		if (isBigEndian) {
			for (int i = 0; i < 2 * n; i += 2) {
				dest[dIndex + i / 2] = BIG_ENDIAN.getShort(byteBuf, i);
			}
		}
		else {
			for (int i = 0; i < 2 * n; i += 2) {
				dest[dIndex + i / 2] = LITTLE_ENDIAN.getShort(byteBuf, i);
			}
		}
		return n;
	}

	@Override
	public int getInt(Address addr) throws MemoryAccessException {
		byte[] byteBuf = new byte[4];
		int n = getBytes(addr, byteBuf, 0, 4);
		if (n != 4) {
			throw new MemoryAccessException("Could not get int at " + addr.toString(true));
		}
		return defaultEndian.getInt(byteBuf);
	}

	@Override
	public int getInt(Address addr, boolean isBigEndian) throws MemoryAccessException {
		byte[] byteBuf = new byte[4];
		int n = getBytes(addr, byteBuf, 0, 4);
		if (n != 4) {
			throw new MemoryAccessException("Could not get int at " + addr.toString(true));
		}
		if (isBigEndian) {
			return BIG_ENDIAN.getInt(byteBuf);
		}
		return LITTLE_ENDIAN.getInt(byteBuf);
	}

	@Override
	public int getInts(Address addr, int[] dest) throws MemoryAccessException {
		return getInts(addr, dest, 0, dest.length);
	}

	@Override
	public int getInts(Address addr, int[] dest, int dIndex, int nElem)
			throws MemoryAccessException {
		byte[] byteBuf = new byte[4 * nElem];
		int n = getBytes(addr, byteBuf, 0, byteBuf.length);
		if (n < 4) {
			throw new MemoryAccessException("Could not read ints at " + addr.toString(true));
		}
		// round down
		n = n / 4;
		for (int i = 0; i < 4 * n; i += 4) {
			dest[dIndex + i / 4] = defaultEndian.getInt(byteBuf, i);
		}
		return n;
	}

	@Override
	public int getInts(Address addr, int[] dest, int dIndex, int nElem, boolean isBigEndian)
			throws MemoryAccessException {
		byte[] byteBuf = new byte[4 * nElem];
		int n = getBytes(addr, byteBuf, 0, byteBuf.length);
		if (n < 4) {
			throw new MemoryAccessException("Could not read ints at " + addr.toString(true));
		}
		// round down
		n = n / 4;
		if (isBigEndian) {
			for (int i = 0; i < 4 * n; i += 4) {
				dest[dIndex + i / 4] = BIG_ENDIAN.getInt(byteBuf, i);
			}
		}
		else {
			for (int i = 0; i < 4 * n; i += 4) {
				dest[dIndex + i / 4] = LITTLE_ENDIAN.getInt(byteBuf, i);
			}
		}
		return n;
	}

	@Override
	public long getLong(Address addr) throws MemoryAccessException {
		byte[] byteBuf = new byte[8];
		int n = getBytes(addr, byteBuf, 0, 8);
		if (n != 8) {
			throw new MemoryAccessException("Could not get long at " + addr.toString(true));
		}
		return defaultEndian.getLong(byteBuf);
	}

	@Override
	public long getLong(Address addr, boolean isBigEndian) throws MemoryAccessException {
		byte[] byteBuf = new byte[8];
		int n = getBytes(addr, byteBuf, 0, 8);
		if (n != 8) {
			throw new MemoryAccessException("Could not get long at " + addr.toString(true));
		}
		if (isBigEndian) {
			return BIG_ENDIAN.getLong(byteBuf);
		}
		return LITTLE_ENDIAN.getLong(byteBuf);
	}

	@Override
	public int getLongs(Address addr, long[] dest) throws MemoryAccessException {
		return getLongs(addr, dest, 0, dest.length);
	}

	@Override
	public int getLongs(Address addr, long[] dest, int dIndex, int nElem)
			throws MemoryAccessException {
		byte[] byteBuf = new byte[8 * nElem];
		int n = getBytes(addr, byteBuf, 0, byteBuf.length);
		if (n < 8) {
			throw new MemoryAccessException("Could not read longs at " + addr.toString(true));
		}
		// round down
		n = n / 8;
		for (int i = 0; i < 8 * n; i += 8) {
			dest[dIndex + i / 8] = defaultEndian.getLong(byteBuf, i);
		}
		return n;
	}

	@Override
	public int getLongs(Address addr, long[] dest, int dIndex, int nElem, boolean isBigEndian)
			throws MemoryAccessException {
		byte[] byteBuf = new byte[8 * nElem];
		int n = getBytes(addr, byteBuf, 0, byteBuf.length);
		if (n < 8) {
			throw new MemoryAccessException("Could not read longs at " + addr.toString(true));
		}
		// round down
		n = n / 8;
		if (isBigEndian) {
			for (int i = 0; i < 8 * n; i += 8) {
				dest[dIndex + i / 8] = BIG_ENDIAN.getLong(byteBuf, i);
			}
		}
		else {
			for (int i = 0; i < 8 * n; i += 8) {
				dest[dIndex + i / 8] = LITTLE_ENDIAN.getLong(byteBuf, i);
			}
		}
		return n;
	}

	@Override
	public void setByte(Address addr, byte value) throws MemoryAccessException {
		try (Closeable c = lock.write()) {
			MemoryBlock block = getBlock(addr);
			if (block == null) {
				throw new MemoryAccessException(
					"Address " + addr.toString(true) + " does not exist in memory");
			}
			block.putByte(addr, value);

		}
	}

	@Override
	public void setBytes(Address addr, byte[] source) throws MemoryAccessException {
		setBytes(addr, source, 0, source.length);
	}

	@Override
	public void setBytes(Address address, byte[] source, int sIndex, int size)
			throws MemoryAccessException {
		try (Closeable c = lock.write()) {
			if (!nativeMemEnabled) {
				// Switch off (the product default): the historical Java two-pass loop is
				// this state's product path and stays byte-identical (DA186 Q1=a).
				setBytesJava(address, source, sIndex, size);
				return;
			}
			if (isMappedOracleForTests()) {
				// U6 A11 test-tree oracle mode: mapped sub-block semantics are exercised
				// through the Java walk only while the oracle flag is on; the product
				// path never resumes it (DA187 D-5).
				setBytesJava(address, source, sIndex, size);
				return;
			}
			if (size <= 0) {
				// The Java loop never enters for a non-positive request: no walk, no error.
				return;
			}
			if (source == null || sIndex < 0 || sIndex > source.length ||
				size > source.length - sIndex) {
				// An argument-window error is not a memory question; keep the historical
				// Java answer for this call (NPE / AIOOBE / the block's own exception).
				setBytesJava(address, source, sIndex, size);
				return;
			}
			long manager = dbHandle.getNativeBufferMgrHandle();
			long pushed = nativeAddrIndexGeneration;
			NativeMemoryView view = getNativeView();
			if (manager == 0 || view == null || pushed < 0) {
				// Switch on but the shell has not pushed an index yet (e.g. an
				// uninitialised map): the setup-only case keeps the historical Java walk.
				setBytesJava(address, source, sIndex, size);
				return;
			}
			if (nativeCrossWriteUnusable) {
				throw new IllegalStateException(
					"native cross-block write is latched unusable; invalidate the address index to retry");
			}
			if (view.addrIndexGeneration(manager) != pushed) {
				throw new IllegalStateException(
					"native address index generation mismatch (torn or foreign index)");
			}
			if (!prepareNativeWrite(address, size)) {
				throw new IllegalStateException(
					"native cross-block write image unavailable at " + address.toString(true));
			}
			NativeMemoryView.CrossReadResult result = view.putBytesAt(manager,
				address.getAddressSpace().getSpaceID(), address.getOffset(), source, sIndex,
				size);
			if (result == null) {
				latchNativeCrossWriteUnusable();
				dispatchNativeEvents();
				throw new IllegalStateException(
					"native cross-block write returned no result at " + address.toString(true));
			}
			// C2e: the kernel may have stored bytes (full success or a written prefix);
			// a FileBytes-sourced block's Java shadow chain must be rebuilt before the
			// caller can read it back through the FileBytes API.
			Address last;
			try {
				last = address.addNoWrap(size - 1);
			}
			catch (AddressOverflowException e) {
				last = address.getAddressSpace().getMaxAddress();
			}
			refreshFileBytesAfterNativeWrite(address, last);
			switch (result.status()) {
				case NativeMemoryView.GN_CROSS_WRITE_OK:
					// A short OK is a defined kernel outcome (a gap after a written
					// prefix); the bytes before it really landed, so no exception and
					// no second walk of the remainder.
					nativeCrossWrites.incrementAndGet();
					dispatchNativeEvents();
					return;
				case NativeMemoryView.GN_CROSS_WRITE_NO_BYTES:
					nativeCrossWrites.incrementAndGet();
					dispatchNativeEvents();
					throw new MemoryAccessException("Address " +
						address.getAddressSpace().getAddress(result.endAddr()).toString(true) +
						" does not exist in memory");
				case NativeMemoryView.GN_CROSS_WRITE_UNINITIALIZED:
					nativeCrossWrites.incrementAndGet();
					dispatchNativeEvents();
					throw new MemoryAccessException(
						"Attempted to write to an uninitialized block");
				case NativeMemoryView.GN_CROSS_WRITE_NOT_SERVED:
					// C5d: a registered mapped span is served by the kernel, so -12 here
					// means a span with no registration or no owner; explicit failure,
					// never a second Java walk.
					nativeCrossWrites.incrementAndGet();
					dispatchNativeEvents();
					throw new MemoryAccessException(
						"native cross-block write is not served at " + address.toString(true)
							+ " (the span has no registered mapped state or no owner)");
				default:
					latchNativeCrossWriteUnusable();
					dispatchNativeEvents();
					throw new IllegalStateException(
						"native cross-block write failed with status " + result.status());
			}
		}
	}

	/**
	 * The switch-off product walk of {@link #setBytes}, kept byte-identical to the
	 * historical Java two-pass implementation (DA186 Q1=a; the switch-on path never uses
	 * it as a fallback). The first pass proves the whole range exists before any byte is
	 * stored; the second pass stores block by block through
	 * {@link MemoryBlock#putBytes(Address, byte[], int, int)}.
	 */
	private void setBytesJava(Address address, byte[] source, int sIndex, int size)
			throws MemoryAccessException {
		try (Closeable c = lock.write()) {
			Address addr = address;
			int n = size;
			// loop first just to make sure the operation can complete before making any changes
			while (n > 0) {
				MemoryBlock block = getBlock(addr);
				if (block == null) {
					throw new MemoryAccessException(
						"Address " + addr.toString(true) + " does not exist in memory");
				}
				long advanced = block.getSize() - addr.subtract(block.getStart());
				if (advanced >= n) {
					break;
				}
				n -= advanced;
				try {
					addr = block.getEnd().addNoWrap(1);
				}
				catch (AddressOverflowException e) {
					throw new MemoryAccessException("Attempted to write beyond address space");
				}
			}

			addr = address;
			n = size;
			int offset = sIndex;
			while (n > 0) {
				MemoryBlock block = getBlock(addr);
				int cnt = block.putBytes(addr, source, offset, n);
				offset += cnt;
				n -= cnt;
				if (n <= 0) {
					break;
				}
				addr = block.getEnd().add(1);
			}

		}
	}

	/**
	 * Primes the kernel images of every block a native cross-block write window touches
	 * and runs the instruction-overlap check on every touched block before the single
	 * downcall (C2e §5: the check moves ahead of the write, so a later block's instruction
	 * conflict refuses the request with nothing written — stricter than the oracle's
	 * per-block order, where earlier blocks are already stored; registered as a known
	 * deviation in the C2e-shell CONTRACT). C5d: mapped blocks are included; the check
	 * recurses into the mapped source blocks (OQ-10: the check stays shell-side; the
	 * kernel only serves the pure read/write). A head block whose first sub-block is
	 * uninitialized fails with the oracle's uninitialized message (the kernel reports a
	 * block-interior Uninitialized span itself, as {@code WRITE_UNINITIALIZED}).
	 * @param addr first address of the write
	 * @param size requested byte count (positive)
	 * @return true when every touched block's image is attached
	 */
	private boolean prepareNativeWrite(Address addr, int size) throws MemoryAccessException {
		Address last;
		try {
			last = addr.addNoWrap(size - 1);
		}
		catch (AddressOverflowException e) {
			last = addr.getAddressSpace().getMaxAddress();
		}
		AddressSpace space = addr.getAddressSpace();
		List<MemoryBlockDB> snapshot = blocks;
		if (snapshot == null) {
			return false;
		}
		for (MemoryBlockDB block : snapshot) {
			if (!space.equals(block.getStart().getAddressSpace())) {
				continue;
			}
			if (block.getEnd().compareTo(addr) < 0 || block.getStart().compareTo(last) > 0) {
				continue;
			}
			Address blockStart = Address.max(block.getStart(), addr);
			Address blockEnd = Address.min(block.getEnd(), last);
			long len = blockEnd.subtract(blockStart) + 1;
			checkMemoryWrite(block, blockStart, len);
			if (!block.ensureNativeImage()) {
				return false;
			}
			if (block.isMapped() && !ensureMappedSourceImages(block)) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Records that the kernel's cross-block write path failed at the ABI level and counts
	 * one fallback warning. The latch holds until the index is pushed or invalidated
	 * again, so a broken native path is not retried on every write (mirror of the read
	 * latch in {@link #latchNativeCrossReadUnusable()}).
	 */
	private void latchNativeCrossWriteUnusable() {
		if (nativeCrossWriteUnusable) {
			return;
		}
		nativeCrossWriteUnusable = true;
		countMemFallbackWarning();
	}

	@Override
	public void setShort(Address addr, short value) throws MemoryAccessException {
		byte[] byteBuf = new byte[2];
		defaultEndian.getBytes(value, byteBuf);
		setBytes(addr, byteBuf, 0, 2);
	}

	@Override
	public void setShort(Address addr, short value, boolean isBigEndian)
			throws MemoryAccessException {
		byte[] byteBuf = new byte[2];
		if (isBigEndian) {
			BIG_ENDIAN.getBytes(value, byteBuf);
		}
		else {
			LITTLE_ENDIAN.getBytes(value, byteBuf);
		}
		setBytes(addr, byteBuf, 0, 2);
	}

	@Override
	public void setInt(Address addr, int value) throws MemoryAccessException {
		byte[] byteBuf = new byte[4];
		defaultEndian.getBytes(value, byteBuf);
		setBytes(addr, byteBuf, 0, 4);
	}

	@Override
	public void setInt(Address addr, int value, boolean isBigEndian) throws MemoryAccessException {
		byte[] byteBuf = new byte[4];
		if (isBigEndian) {
			BIG_ENDIAN.getBytes(value, byteBuf);
		}
		else {
			LITTLE_ENDIAN.getBytes(value, byteBuf);
		}
		setBytes(addr, byteBuf, 0, 4);
	}

	@Override
	public void setLong(Address addr, long value) throws MemoryAccessException {
		byte[] byteBuf = new byte[8];
		defaultEndian.getBytes(value, byteBuf);
		setBytes(addr, byteBuf, 0, 8);
	}

	@Override
	public void setLong(Address addr, long value, boolean isBigEndian)
			throws MemoryAccessException {
		byte[] byteBuf = new byte[8];
		if (isBigEndian) {
			BIG_ENDIAN.getBytes(value, byteBuf);
		}
		else {
			LITTLE_ENDIAN.getBytes(value, byteBuf);
		}
		setBytes(addr, byteBuf, 0, 8);
	}

	@Override
	public boolean contains(Address addr) {
		return allAddrSet.contains(addr);
	}

	@Override
	public boolean contains(Address start, Address end) {
		return allAddrSet.contains(start, end);
	}

	@Override
	public boolean contains(AddressSetView s) {
		return allAddrSet.contains(s);
	}

	@Override
	public boolean isEmpty() {
		return allAddrSet.isEmpty();
	}

	@Override
	public Address getMinAddress() {
		return allAddrSet.getMinAddress();
	}

	@Override
	public Address getMaxAddress() {
		return allAddrSet.getMaxAddress();
	}

	@Override
	public int getNumAddressRanges() {
		return allAddrSet.getNumAddressRanges();
	}

	@Override
	public AddressRangeIterator getAddressRanges() {
		return allAddrSet.getAddressRanges();
	}

	@Override
	public Iterator<AddressRange> iterator() {
		return getAddressRanges();
	}

	@Override
	public AddressRangeIterator getAddressRanges(boolean forward) {
		return allAddrSet.getAddressRanges(forward);
	}

	@Override
	public long getNumAddresses() {
		return allAddrSet.getNumAddresses();
	}

	@Override
	public AddressIterator getAddresses(boolean forward) {
		return allAddrSet.getAddresses(forward);
	}

	@Override
	public AddressIterator getAddresses(Address start, boolean forward) {
		return allAddrSet.getAddresses(start, forward);
	}

	@Override
	public boolean intersects(AddressSetView set) {
		return allAddrSet.intersects(set);
	}

	@Override
	public boolean intersects(Address start, Address end) {
		return allAddrSet.intersects(start, end);
	}

	@Override
	public AddressSet intersect(AddressSetView set) {
		return allAddrSet.intersect(set);
	}

	@Override
	public AddressSet intersectRange(Address start, Address end) {
		return allAddrSet.intersectRange(start, end);
	}

	@Override
	public AddressSet union(AddressSetView set) {
		return allAddrSet.union(set);
	}

	@Override
	public AddressSet subtract(AddressSetView set) {
		return allAddrSet.subtract(set);
	}

	@Override
	public AddressSet xor(AddressSetView set) {
		return allAddrSet.xor(set);
	}

	@Override
	public boolean hasSameAddresses(AddressSetView set) {
		return allAddrSet.hasSameAddresses(set);
	}

	@Override
	public void removeBlock(MemoryBlock block, TaskMonitor monitor) throws LockException {
		try (Closeable c = lock.write()) {
			program.checkExclusiveAccess();
			checkBlock(block);
			MemoryBlockDB memBlock = (MemoryBlockDB) block;

			Address startAddress = block.getStart();
			Address endAddress = block.getEnd();
			boolean nativeDelete = false;

			program.setEventsEnabled(false);// ensure that no domain object change
			// events go out that would cause screen updates;
			// the code manager will be locked until the remove is done

			try {
				program.deleteAddressRange(startAddress, endAddress, monitor);
				nativeDelete = memBlock.delete();
				removeFromAllAddressSet(startAddress, endAddress);
				initializeBlocks();
			}
			catch (IOException e) {
				program.dbError(e);
			}
			finally {
				program.setEventsEnabled(true);
			}

			if (nativeDelete) {
				// the kernel committed the removal and queued the event; replay it
				dispatchNativeEvents();
			}
			else {
				fireBlockRemoved(startAddress);
			}
			if (startAddress.getAddressSpace() instanceof OverlayAddressSpace os) {
				attemptOverlaySpaceRemoval(os);
			}
		}
	}

	/**
	 * Attempts to remove the given overlay address space.  Removal will only succeed if no
	 * memory blocks currently reside within the space.
	 * 
	 * @param addressSpace overlay address space to be removed
	 */
	private void attemptOverlaySpaceRemoval(OverlayAddressSpace addressSpace) {
		try (Closeable c = lock.write()) {
			program.removeOverlaySpace(addressSpace.getName());
		}
		catch (LockException | NotFoundException e) {
			throw new AssertException();
		}
	}

	private void checkRange(Address start, long size)
			throws MemoryConflictException, AddressOverflowException {
		AddressSpace space = start.getAddressSpace();
		if (!space.isMemorySpace()) {
			throw new IllegalArgumentException(
				"Invalid memory address for block: " + start.toString(true));
		}
		AddressSpace mySpace = addrMap.getAddressFactory().getAddressSpace(space.getName());
		if (mySpace == null || !mySpace.equals(space)) {
			throw new IllegalArgumentException(
				"Block may not be created with unrecognized address space");
		}
		if (size == 0) {
			throw new IllegalArgumentException("Block must have a non-zero length");
		}
		Address end = start.addNoWrap(size - 1);
		if (space == program.getAddressFactory().getDefaultAddressSpace()) {
			Address imageBase = addrMap.getImageBase();
			if (start.compareTo(imageBase) < 0 && end.compareTo(imageBase) >= 0) {
				throw new MemoryConflictException(
					"Block may not span image base address (" + imageBase + ")");
			}
		}
		if (allAddrSet.intersects(start, end)) {
			throw new MemoryConflictException(
				"Part of range (" + start + ", " + end + ") already exists in memory.");
		}
	}

	/**
	 * Gets the intersected set of addresses between a mapped memory block, and some other address
	 * set.
	 *
	 * @param mappedBlock The mapped memory block to use in the intersection.
	 * @param set Some other address set to use in the intersection.
	 * @return The intersected set of addresses between 'mappedMemoryBlock' and other address set
	 */
	private AddressSet getMappedIntersection(MemoryBlock mappedBlock, AddressSet set) {
		AddressSet mappedIntersection = new AddressSet();
		List<MemoryBlockSourceInfo> sourceInfos = mappedBlock.getSourceInfos();
		// mapped blocks can only ever have one sourceInfo
		MemoryBlockSourceInfo info = sourceInfos.get(0);
		AddressRange range = info.getMappedRange().get();
		AddressSet resolvedIntersection = set.intersect(new AddressSet(range));
		for (AddressRange resolvedRange : resolvedIntersection) {
			AddressRange mappedRange = getMappedRange(mappedBlock, resolvedRange);
			if (mappedRange != null) {
				mappedIntersection.add(mappedRange);
			}
		}
		return mappedIntersection;
	}

	/**
	 * Converts the given address range back from the source range back to the mapped range. NOTE:
	 * It is important that the specified mappedSourceRange is restricted to the mapped source area
	 * of the specified mappedBlock.
	 * 
	 * @param mappedBlock mapped memory block
	 * @param mappedSourceRange source range which maps into mappedBlock.
	 * @return mapped range or null if source range not mapped to block
	 */
	private AddressRange getMappedRange(MemoryBlock mappedBlock, AddressRange mappedSourceRange) {
		Address start, end;

		long sourceRangeLength = mappedSourceRange.getLength();
		if (sourceRangeLength <= 0) {
			throw new AssertException("invalid mapped source range length");
		}
		MemoryBlockSourceInfo info = mappedBlock.getSourceInfos().get(0);

		long startOffset =
			mappedSourceRange.getMinAddress().subtract(info.getMappedRange().get().getMinAddress());
		boolean isBitMapped = mappedBlock.getType() == MemoryBlockType.BIT_MAPPED;
		try {
			if (isBitMapped) {
				startOffset *= 8;
				start = mappedBlock.getStart().addNoWrap(startOffset);
				long endOffset = startOffset + (sourceRangeLength * 8) - 1;
				// since end may only partially consume a byte we must limit end address
				end = (endOffset < mappedBlock.getSize())
						? mappedBlock.getStart().addNoWrap(endOffset)
						: mappedBlock.getEnd();
			}
			else { // Byte mapped
				ByteMappingScheme byteMappingScheme = info.getByteMappingScheme().get();
				start = byteMappingScheme.getMappedAddress(mappedBlock, startOffset, false);
				long endOffset = startOffset + sourceRangeLength - 1;
				end = byteMappingScheme.getMappedAddress(mappedBlock, endOffset, true);
				if (start == null || start.compareTo(end) > 0) {
					return null; // mappedSourceRange corresponds to non-mapped/skipped bytes
				}
			}
		}
		catch (AddressOverflowException e) {
			throw new AddressOutOfBoundsException(e.getMessage());
		}
		return new AddressRangeImpl(start, end);
	}

	@Override
	public void deleteAddressRange(Address startAddr, Address endAddr, TaskMonitor monitor)
			throws CancelledException {
		// never do anything here!!!
	}

	@Override
	public void moveAddressRange(Address fromAddr, Address toAddr, long length, TaskMonitor monitor)
			throws CancelledException {
		// never do anything here!!!
	}

	@Override
	public final String toString() {
		try (Closeable c = lock.read()) {
			if (blocks == null || blocks.isEmpty()) {
				return "[empty]\n";
			}
			StringBuffer buffer = new StringBuffer();
			for (MemoryBlock block : blocks) {
				buffer.append("[");
				buffer.append(block.getStart());
				buffer.append(", ");
				buffer.append(block.getEnd());
				buffer.append("] ");
			}
			return buffer.toString();
		}
	}

	@Override
	public boolean equals(Object obj) {
		try (Closeable c = lock.read()) {
			if (obj instanceof Memory) {
				return obj == this;
			}
			if (obj instanceof AddressSetView) {
				return allAddrSet.equals(obj);
			}
			return false;
		}
	}

	@Override
	public int hashCode() {
		return super.hashCode();
	}

	@Override
	public AddressRangeIterator getAddressRanges(Address start, boolean forward) {
		return allAddrSet.getAddressRanges(start, forward);
	}

	@Override
	public AddressRange getFirstRange() {
		return allAddrSet.getFirstRange();
	}

	@Override
	public AddressRange getLastRange() {
		return allAddrSet.getLastRange();
	}

	@Override
	public AddressRange getRangeContaining(Address address) {
		return allAddrSet.getRangeContaining(address);
	}

	@Override
	public Iterator<AddressRange> iterator(boolean forward) {
		return allAddrSet.getAddressRanges(forward);
	}

	@Override
	public Iterator<AddressRange> iterator(Address start, boolean forward) {
		return allAddrSet.getAddressRanges(start, forward);
	}

	@Override
	public Address findFirstAddressInCommon(AddressSetView set) {
		return allAddrSet.findFirstAddressInCommon(set);
	}

	@Override
	public AddressSourceInfo getAddressSourceInfo(Address address) {
		MemoryBlock block = getBlock(address);
		if (block != null) {
			return new AddressSourceInfo(this, address, block);
		}
		return null;
	}

	private void checkBlockSize(long newBlockLength, boolean initialized) {
		if (newBlockLength > MAX_BLOCK_SIZE) {
			throw new IllegalStateException(
				"New memory block NOT added: exceeds the maximum memory block byte size of " +
					MAX_BLOCK_SIZE_GB + " GByte(s)");
		}

		long newSize = getNumAddresses() + newBlockLength;
		if (newSize < 0 || newSize > Memory.MAX_BINARY_SIZE) {
			throw new IllegalStateException(
				"New memory block NOT added: would cause total number of initialized program " +
					"bytes to exceed the maximum program size of " + MAX_BINARY_SIZE_GB +
					" GBytes");
		}
	}

	@Override
	public FileBytes createFileBytes(String filename, long offset, long size, InputStream is,
			TaskMonitor monitor) throws IOException, CancelledException {
		long oldProgressMax = 0;
		long oldProgress = 0;
		if (monitor != null) {
			oldProgressMax = monitor.getMaximum();
			oldProgress = monitor.getProgress();
		}
		try (Closeable c = lock.write()) {
			return fileBytesAdapter.createFileBytes(filename, offset, size, is, monitor);
		}
		catch (IOCancelledException e) {
			throw new CancelledException();
		}
		finally {
			if (monitor != null) {
				monitor.setMaximum(oldProgressMax);
				monitor.setProgress(oldProgress);
			}
		}
	}

	@Override
	public List<FileBytes> getAllFileBytes() {
		List<FileBytes> allFileBytes = fileBytesAdapter.getAllFileBytes();
		return Collections.unmodifiableList(allFileBytes);
	}

	private void checkFileBytes(FileBytes fileBytes) {
		if (fileBytes.adapter != fileBytesAdapter) {
			throw new IllegalArgumentException(
				"Attempted to delete FileBytes that doesn't belong to this program");
		}
		fileBytes.checkValid();
	}

	@Override
	public boolean deleteFileBytes(FileBytes fileBytes) throws IOException {
		try (Closeable c = lock.write()) {
			checkFileBytes(fileBytes);
			if (inUse(fileBytes)) {
				return false;
			}
			// TODO: may need to generate a domain object event
			return fileBytesAdapter.deleteFileBytes(fileBytes);
		}
	}

	private boolean inUse(FileBytes fileBytes) {
		for (MemoryBlockDB block : blocks) {
			if (block.uses(fileBytes)) {
				return true;
			}
		}
		return false;
	}

	FileBytes getLayeredFileBytes(long fileBytesID) throws IOException {
		List<FileBytes> allFileBytes = fileBytesAdapter.getAllFileBytes();
		for (FileBytes layeredFileBytes : allFileBytes) {
			if (layeredFileBytes.getId() == fileBytesID) {
				return layeredFileBytes;
			}
		}
		throw new IOException("No File Bytes found for ID: " + fileBytesID);
	}

	/**
	 * Returns a list of all memory blocks that contain any addresses in the given range
	 * 
	 * @param start the start address
	 * @param end the end address
	 * @return a list of all memory blocks that contain any addresses in the given range
	 */
	List<MemoryBlockDB> getBlocks(Address start, Address end) {
		List<MemoryBlockDB> list = new ArrayList<>();

		List<MemoryBlockDB> tmpBlocks = blocks;
		int index = Collections.binarySearch(tmpBlocks, start, BLOCK_ADDRESS_COMPARATOR);
		if (index < 0) {
			index = -index - 2;
		}
		if (index >= 0) {
			MemoryBlockDB block = tmpBlocks.get(index);
			if (block.contains(start)) {
				list.add(block);
			}
		}

		while (++index < tmpBlocks.size()) {
			MemoryBlockDB block = tmpBlocks.get(index);
			if (block.getStart().compareTo(end) > 0) {
				break;
			}
			list.add(block);
		}

		return list;
	}

	void checkRangeForInstructions(Address start, Address end) throws MemoryAccessException {
		CodeManager codeManager = program.getCodeManager();
		Instruction instr = codeManager.getInstructionContaining(start, true);
		if (instr != null) {
			throw new MemoryAccessException(
				"Memory change conflicts with instruction at " + instr.getMinAddress());
		}
		if (!end.equals(start)) {
			instr = codeManager.getInstructionAfter(start);
			if (instr != null) {
				if (instr.getMinAddress().compareTo(end) <= 0) {
					throw new MemoryAccessException(
						"Memory change conflicts with instruction at " + instr.getMinAddress());
				}
			}
		}
	}

	/**
	 * Address set views into program memory which are iterator safe
	 * for public API methods.
	 */
	private class MemoryAddressSetViews {
		private AddressSet initializedAndLoaded = new AddressSet();
		private AddressSet initialized = new AddressSet();
		private AddressSet externalBlock = new AddressSet();
		private AddressSet execute = new AddressSet(); // replaced when block permissions change

		MemoryAddressSetViews() {
			// we have to process the non-mapped blocks first because to process the mapped
			// blocks we need the address sets for the non-mapped blocks to be complete
			for (MemoryBlockDB block : blocks) {
				block.clearMappedBlockList();
				if (!block.isMapped()) {
					addBlockAddresses(block);
				}
			}
			// process all mapped blocks after non-mapped-blocks above
			for (MemoryBlockDB block : blocks) {
				if (block.isMapped()) {
					addBlockAddresses(block);
				}
			}
		}

		/**
		 * Update address sets with relevant addresses from the specified memory block. 
		 * In addition, allAddrSet will be updated if addToAll parameter is true.
		 * 
		 * @param block memory block to be added
		 * otherwise only the {@code addrSetView} sets will be updated.
		 */
		private void addBlockAddresses(MemoryBlockDB block) {
			Address start = block.getStart();
			Address end = block.getEnd();
			if (block.isExternalBlock()) {
				externalBlock.add(start, end);
			}
			else if (block.isExecute()) {
				execute.add(start, end);
			}
			if (block.isMapped()) {
				// Identify source-blocks which block maps onto and add as a mapped-block to each of these
				AddressRange mappedRange = block.getSourceInfos().get(0).getMappedRange().get();
				for (MemoryBlockDB b : getBlocks(mappedRange.getMinAddress(),
					mappedRange.getMaxAddress())) {
					if (!b.isMapped()) {
						b.addMappedBlock(block);
					}
				}
				AddressSet mappedSet = getMappedIntersection(block, initialized);
				initialized.add(mappedSet);
				initializedAndLoaded.add(getMappedIntersection(block, initializedAndLoaded));
			}
			else if (block.isInitialized()) {
				initialized.add(start, end);
				if (block.isLoaded()) {
					initializedAndLoaded.add(start, end);
				}
			}
		}

	}
}
