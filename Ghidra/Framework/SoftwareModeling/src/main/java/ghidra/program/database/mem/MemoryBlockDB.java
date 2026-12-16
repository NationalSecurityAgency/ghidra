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
import java.math.BigInteger;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;

import db.DBBuffer;
import db.DBRecord;
import db.NativeMemoryView;
import ghidra.framework.store.LockException;
import ghidra.program.database.map.AddressMap;
import ghidra.program.database.map.AddressMapDB;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import ghidra.util.Lock.Closeable;
import ghidra.util.NumericUtilities;
import ghidra.util.exception.AssertException;

public class MemoryBlockDB implements MemoryBlock {

	private MemoryMapDBAdapter adapter;
	protected DBRecord record;
	private Address startAddress;
	private long length;
	private List<SubMemoryBlock> subBlocks;
	protected MemoryMapDB memMap;
	private volatile boolean invalid;
	private long id;
	private SubMemoryBlock lastSubBlock;

	// native read state: the sub-block image the kernel holds for this block, when one has been
	// pushed, whether it still describes the current sub-block list, the manager handle the image
	// was pushed under, and whether this block has been given up on until it changes shape
	private volatile boolean nativeImageStale = true;
	private volatile boolean nativeImageAttached;
	private volatile long nativeImageHandle;
	private volatile boolean nativeUnusable;
	private volatile int nativeFaultCode;
	private static volatile NativeMemoryView nativeView;
	private static volatile boolean nativeViewResolved;

	// native read traffic: process-wide counts of reads the kernel served in full.  The slice
	// oracle reads these to prove that the native path was actually taken, instead of trusting
	// a switch value or a log line.
	private static final AtomicLong NATIVE_SERVED_READS = new AtomicLong();
	private static final AtomicLong NATIVE_SERVED_BYTES = new AtomicLong();

	// native write traffic: process-wide counts of writes the kernel stored in full (the
	// gn_mem_put_into leg of T5).  Kept apart from the read counters so a gate can tell a
	// write the kernel served from a read it served; the slice oracle reads these the
	// same way it reads the read counts.
	private static final AtomicLong NATIVE_SERVED_WRITES = new AtomicLong();
	private static final AtomicLong NATIVE_SERVED_WRITE_BYTES = new AtomicLong();

	// reads the kernel was not asked to serve because they touch a file-bytes span whose layers
	// have been written to.  That is an expected gap, not a fault: the bytes still exist, but in
	// Java.  It is counted apart from the fallback warnings so a test can tell the two apart.
	private static final AtomicLong FILE_BYTES_SKIPPED = new AtomicLong();

	/** The kernel served the whole request. */
	static final int NATIVE_OUTCOME_SERVED = 0;
	/** The request touched bytes that no buffer can hold; read from Java and do not count it. */
	static final int NATIVE_OUTCOME_GAP = 1;
	/** The kernel could not serve the request; read from Java and latch the block. */
	static final int NATIVE_OUTCOME_FAULT = 2;

	private List<MemoryBlockDB> mappedBlocks; // list of mapped blocks which map onto this block

	MemoryBlockDB(MemoryMapDBAdapter adapter, DBRecord record, List<SubMemoryBlock> subBlocks) {
		this.adapter = adapter;
		this.record = record;
		this.memMap = adapter.getMemoryMap();
		id = record.getKey();
		refresh(record, subBlocks);
	}

	/**
	 * Returns the id for this memory block
	 * 
	 * @return the id for this memory block
	 */
	long getID() {
		return id;
	}

	/**
	 * Returns how many reads the native kernel has served in full since this process started.
	 * <p>
	 * The count is process wide and is not reset by anything: a caller that wants the traffic of
	 * one operation samples it before and after and subtracts.
	 * 
	 * @return the number of fully served native reads
	 */
	static long getNativeServedReads() {
		return NATIVE_SERVED_READS.get();
	}

	/**
	 * Returns how many bytes the native kernel has served since this process started, on the same
	 * process-wide, never-reset basis as {@link #getNativeServedReads()}.
	 * 
	 * @return the number of bytes served by the native read path
	 */
	static long getNativeServedBytes() {
		return NATIVE_SERVED_BYTES.get();
	}

	/**
	 * Returns how many writes the native kernel has stored in full since this process started,
	 * on the same process-wide, never-reset basis as {@link #getNativeServedReads()}.  This is
	 * the {@code gn_mem_put_into} traffic counter: a write counts only when the kernel stored
	 * the whole requested range, so a refused write leaves it flat.  A caller that wants the
	 * traffic of one operation samples it before and after and subtracts, exactly like the
	 * read counters.
	 *
	 * @return the number of fully stored native writes
	 */
	static long getNativeServedWrites() {
		return NATIVE_SERVED_WRITES.get();
	}

	/**
	 * Returns how many bytes the native kernel has stored since this process started, on the
	 * same basis as {@link #getNativeServedWrites()}.
	 *
	 * @return the number of bytes stored by the native write path
	 */
	static long getNativeServedWriteBytes() {
		return NATIVE_SERVED_WRITE_BYTES.get();
	}

	/**
	 * Returns how many reads stayed in Java because they touch a file-bytes span that can no longer
	 * be served from the original chain, on the same process-wide, never-reset basis as
	 * {@link #getNativeServedReads()}.
	 * <p>
	 * A file-bytes span is served from its unmodified chain only while every one of its storage
	 * layers is untouched.  The moment any byte of any layer is written, the layered chain holds
	 * the truth and the kernel's view of the original chain is stale, so the read goes to Java.
	 * That is the expected outcome and it is therefore not a fallback warning.
	 * 
	 * @return the number of reads kept in Java because a file-bytes span was written to
	 */
	static long getFileBytesSkipped() {
		return FILE_BYTES_SKIPPED.get();
	}

	/**
	 * Counts one read that stayed in Java because a file-bytes span can no longer be served from
	 * the original chain.
	 */
	private static void countFileBytesSkipped() {
		FILE_BYTES_SKIPPED.incrementAndGet();
	}

	void refresh(DBRecord lRecord, List<SubMemoryBlock> list) {
		if (id != lRecord.getKey()) {
			throw new AssertException("Incorrect block record");
		}
		this.record = lRecord;
		AddressMap addrMap = memMap.getAddressMap();
		startAddress =
			addrMap.decodeAddress(lRecord.getLongValue(MemoryMapDBAdapter.START_ADDR_COL));
		if (startAddress instanceof SegmentedAddress) {
			SegmentedAddress imageBase = (SegmentedAddress) addrMap.getImageBase();
			int baseSegment = imageBase.getSegment();
			int segment = lRecord.getIntValue(MemoryMapDBAdapter.SEGMENT_COL);
			startAddress = ((SegmentedAddress) startAddress).normalize(segment + baseSegment);
		}
		length = lRecord.getLongValue(MemoryMapDBAdapter.LENGTH_COL);
		lastSubBlock = null;
		Collections.sort(list);
		subBlocks = list;
		mappedBlocks = null;
		markNativeImageDirty();
	}

	/**
	 * Add a block which is mapped onto this block
	 * 
	 * @param mappedBlock mapped memory block
	 */
	void addMappedBlock(MemoryBlockDB mappedBlock) {
		if (mappedBlocks == null) {
			mappedBlocks = new ArrayList<>();
		}
		mappedBlocks.add(mappedBlock);
	}

	/**
	 * Clear list of blocks mapped onto this block
	 */
	void clearMappedBlockList() {
		mappedBlocks = null;
	}

	/**
	 * Get collection of blocks which map onto this block.
	 * 
	 * @return collection of blocks which map onto this block or null if none identified
	 */
	Collection<MemoryBlockDB> getMappedBlocks() {
		// this call will force mapped blocks to be rebuilt if out of date
		memMap.getMemoryAddressSetViews();
		return mappedBlocks;
	}

	@Override
	public int compareTo(MemoryBlock o) {
		return startAddress.compareTo(o.getStart());
	}

	@Override
	public int getFlags() {
		return record.getByteValue(MemoryMapDBAdapter.FLAGS_COL);
	}

	@Override
	public InputStream getData() {
		return new MemoryBlockInputStream(this);
	}

	@Override
	public boolean contains(Address addr) {
		if (addr.hasSameAddressSpace(startAddress)) {
			long offset = addr.subtract(startAddress);
			return offset >= 0 && offset < length;
		}
		return false;
	}

	@Override
	public Address getStart() {
		return startAddress;
	}

	@Override
	public Address getEnd() {
		return startAddress.add(length - 1);
	}

	@Override
	public long getSize() {
		return length;
	}

	@Override
	public BigInteger getSizeAsBigInteger() {
		return NumericUtilities.unsignedLongToBigInteger(length);
	}

	@Override
	public AddressRange getAddressRange() {
		try {
			return new AddressRangeImpl(startAddress, length);
		}
		catch (AddressOverflowException e) {
			throw new RuntimeException(e); // unexpected
		}
	}

	@Override
	public String getName() {
		String name = record.getString(MemoryMapDBAdapter.NAME_COL);
		if (name == null) {
			name = "";
		}
		return name;
	}

	@Override
	public void setName(String name) throws LockException {
		String oldName = getName();
		try (Closeable c = memMap.lock.write()) {
			checkValid();
			if (oldName.equals(name)) {
				return;
			}
			memMap.checkBlockName(name);
			try {
				record.setString(MemoryMapDBAdapter.NAME_COL, name);
				adapter.updateBlockRecord(record);
			}
			catch (IOException e) {
				memMap.dbError(e);
			}
			memMap.fireBlockChanged(this);
		}
	}

	@Override
	public String getComment() {
		return record.getString(MemoryMapDBAdapter.COMMENTS_COL);
	}

	@Override
	public void setComment(String comment) {
		try (Closeable c = memMap.lock.write()) {
			checkValid();
			try {
				record.setString(MemoryMapDBAdapter.COMMENTS_COL, comment);
				adapter.updateBlockRecord(record);
				memMap.fireBlockChanged(this);
			}
			catch (IOException e) {
				memMap.dbError(e);
			}
		}
	}

	@Override
	public boolean isRead() {
		return (record.getByteValue(MemoryMapDBAdapter.FLAGS_COL) & READ) != 0;
	}

	@Override
	public void setRead(boolean r) {
		try (Closeable c = memMap.lock.write()) {
			checkValid();
			if (setFlagBit(READ, r)) {
				memMap.fireBlockChanged(this);
			}
		}
	}

	@Override
	public boolean isWrite() {
		return (record.getByteValue(MemoryMapDBAdapter.FLAGS_COL) & WRITE) != 0;
	}

	@Override
	public void setWrite(boolean w) {
		try (Closeable c = memMap.lock.write()) {
			checkValid();
			if (setFlagBit(WRITE, w)) {
				memMap.fireBlockChanged(this);
			}
		}
	}

	@Override
	public boolean isExecute() {
		return (record.getByteValue(MemoryMapDBAdapter.FLAGS_COL) & EXECUTE) != 0;
	}

	@Override
	public void setExecute(boolean x) {
		try (Closeable c = memMap.lock.write()) {
			checkValid();
			if (setFlagBit(EXECUTE, x)) {
				memMap.blockExecuteChanged(this);
				memMap.fireBlockChanged(this);
			}
		}
	}

	@Override
	public void setPermissions(boolean read, boolean write, boolean execute) {
		try (Closeable c = memMap.lock.write()) {
			checkValid();
			boolean changed = setFlagBit(READ, read);
			changed |= setFlagBit(WRITE, write);
			changed |= setFlagBit(EXECUTE, execute);
			if (changed) {
				memMap.blockExecuteChanged(this);
				memMap.fireBlockChanged(this);
			}
		}
	}

	@Override
	public boolean isVolatile() {
		return (record.getByteValue(MemoryMapDBAdapter.FLAGS_COL) & VOLATILE) != 0;
	}

	@Override
	public void setVolatile(boolean v) {
		try (Closeable c = memMap.lock.write()) {
			checkValid();
			if (setFlagBit(VOLATILE, v)) {
				memMap.fireBlockChanged(this);
			}
		}
	}

	@Override
	public boolean isArtificial() {
		return (record.getByteValue(MemoryMapDBAdapter.FLAGS_COL) & ARTIFICIAL) != 0;
	}

	@Override
	public void setArtificial(boolean a) {
		try (Closeable c = memMap.lock.write()) {
			checkValid();
			if (setFlagBit(ARTIFICIAL, a)) {
				memMap.fireBlockChanged(this);
			}
		}
	}

	@Override
	public String getSourceName() {
		return record.getString(MemoryMapDBAdapter.SOURCE_COL);
	}

	@Override
	public void setSourceName(String sourceName) {
		try (Closeable c = memMap.lock.write()) {
			checkValid();
			try {
				record.setString(MemoryMapDBAdapter.SOURCE_COL, sourceName);
				adapter.updateBlockRecord(record);
			}
			catch (IOException e) {
				memMap.dbError(e);
			}
			memMap.fireBlockChanged(this);
		}
	}

	@Override
	public byte getByte(Address addr) throws MemoryAccessException {
		checkValid();
		long offset = getBlockOffset(addr);
		return getByte(offset);
	}

	@Override
	public int getBytes(Address addr, byte[] b) throws MemoryAccessException {
		return getBytes(addr, b, 0, b.length);
	}

	@Override
	public int getBytes(Address addr, byte[] b, int off, int len)
			throws IndexOutOfBoundsException, MemoryAccessException {
		checkValid();
		long offset = getBlockOffset(addr);
		return getBytes(offset, b, off, len);
	}

	@Override
	public void putByte(Address addr, byte b) throws MemoryAccessException {
		rejectMappedWrite();
		long offset = getBlockOffset(addr);
		try (Closeable c = memMap.lock.write()) {
			checkValid();
			memMap.checkMemoryWrite(this, addr, 1);
			if (putByte(offset, b)) {
				// the kernel served the write and queued the bytes-changed event; replay it
				memMap.dispatchNativeEvents();
			}
			else {
				memMap.fireBytesChanged(addr, 1);
			}
		}
	}

	@Override
	public int putBytes(Address addr, byte[] b) throws MemoryAccessException {
		return putBytes(addr, b, 0, b.length);
	}

	@Override
	public int putBytes(Address addr, byte[] b, int off, int len)
			throws IndexOutOfBoundsException, MemoryAccessException {
		rejectMappedWrite();
		try (Closeable c = memMap.lock.write()) {
			checkValid();
			memMap.checkMemoryWrite(this, addr, len);

			long offset = getBlockOffset(addr);
			boolean[] nativeServed = new boolean[1];
			int n = putBytes(offset, b, off, len, nativeServed);

			if (nativeServed[0]) {
				memMap.dispatchNativeEvents();
			}
			else {
				memMap.fireBytesChanged(addr, n);
			}
			return n;
		}
	}

	@Override
	public boolean isInitialized() {
		return subBlocks.get(0).isInitialized();
	}

	@Override
	public boolean isMapped() {
		return subBlocks.get(0).isMapped();
	}

	/**
	 * T1 LS-1 C5d: mapped sub-blocks are served by the native resolver when the switch is on
	 * and the native side state exists.  When that side state is missing the failure is
	 * explicit and names the mapped code (-20, unsupported); it never falls back to the Java
	 * path.  The switch-off state keeps the historical Java path, so this guard is a no-op
	 * there (and in the test-tree oracle mode, where Java is the intended reader).
	 */
	private void rejectMappedRead() throws MemoryAccessException {
		rejectMappedSideState("read");
	}

	/**
	 * T1 LS-1 C5d: mapped writes are served by the kernel once the side state exists; a
	 * missing side state is an explicit failure (same rule as {@link #rejectMappedRead()}).
	 */
	private void rejectMappedWrite() throws MemoryAccessException {
		rejectMappedSideState("write");
	}

	private void rejectMappedSideState(String op) throws MemoryAccessException {
		if (!isMapped() || !memMap.isNativeMemSwitchOn()
			|| MemoryMapDB.isMappedOracleForTests()) {
			return;
		}
		if (nativeUnusable || memMap.getNativeBufferMgrHandle() == 0
			|| getNativeView() == null) {
			throw mappedFailure(op, NativeMemoryView.GN_MEM_MAPPED_UNSUPPORTED);
		}
	}

	private static MemoryAccessException mappedFailure(String op, int code) {
		return new MemoryAccessException("T1: mapped sub-block " + op
			+ " is not served by the native memory runtime (gn_mem code " + code + ": "
			+ NativeMemoryView.describe(code) + ")");
	}

	@Override
	public boolean isLoaded() {
		return startAddress.getAddressSpace().isLoadedMemorySpace();
	}

	void checkValid() {
		if (invalid) {
			throw new ConcurrentModificationException();
		}
	}

	private boolean setFlagBit(int flagBitMask, boolean enable) {
		byte p = record.getByteValue(MemoryMapDBAdapter.FLAGS_COL);
		if (enable) {
			if ((p & flagBitMask) == flagBitMask) {
				return false; // no change
			}
			p |= flagBitMask;
		}
		else {
			if ((p & flagBitMask) == 0) {
				return false; // no change
			}
			p &= ~flagBitMask;
		}
		record.setByteValue(MemoryMapDBAdapter.FLAGS_COL, p);
		try {
			adapter.updateBlockRecord(record);
		}
		catch (IOException e) {
			memMap.dbError(e);
		}
		return true;
	}

	@Override
	public MemoryBlockType getType() {
		return subBlocks.get(0).getType();
	}

	@Override
	public boolean isOverlay() {
		return startAddress.getAddressSpace().isOverlaySpace();
	}

	public byte getByte(long offset) throws MemoryAccessException {
		rejectMappedRead();
		if (isNativeReadAvailable() && canRouteToNative(offset, 1)) {
			byte[] one = new byte[1];
			if (readNative(offset, one, 0, 1) == 1) {
				return one[0];
			}
		}
		SubMemoryBlock subBlock = getSubBlock(offset);
		try {
			return subBlock.getByte(offset);
		}
		catch (IOException e) {
			checkValid(); 		 // may have changed without lock
			memMap.dbError(e);
		}
		return 0;
	}

	public int getBytes(long offset, byte[] b, int off, int len)
			throws IndexOutOfBoundsException, MemoryAccessException {
		rejectMappedRead();
		if (off < 0 || off + len > b.length) {
			throw new IndexOutOfBoundsException();
		}
		if (offset < 0 || offset >= length) {
			throw new IndexOutOfBoundsException();
		}

		len = (int) Math.min(len, length - offset);

		if (len > 0 && isNativeReadAvailable() && canRouteToNative(offset, len)) {
			if (readNative(offset, b, off, len) == len) {
				return len;
			}
		}

		int totalCopied = 0;

		try {
			while (totalCopied < len) {
				SubMemoryBlock subBlock = getSubBlock(offset + totalCopied);
				totalCopied += subBlock.getBytes(offset + totalCopied, b, off + totalCopied,
					len - totalCopied);
			}
		}
		catch (IOException e) {
			checkValid();
			memMap.dbError(e);
		}

		return totalCopied;
	}

	/**
	 * Returns whether the native resolver may serve reads of this block: the switch is on, the
	 * kernel is loaded, a native buffer manager exists, the block is initialized or mapped, and
	 * this block has not already been given up on.  A block whose first sub-block is
	 * uninitialized never qualifies, because the Java path owns that semantic.  A mapped block
	 * qualifies since C5d: the kernel serves its mapped spans through the registered mapped
	 * records (see {@link #pushNativeMappedSubs}).
	 * 
	 * @return true if reads of this block may be attempted through the native resolver
	 */
	private boolean isNativeReadAvailable() {
		if (nativeUnusable || !memMap.isNativeMemSwitchOn()) {
			return false;
		}
		if (memMap.getNativeBufferMgrHandle() == 0) {
			return false;
		}
		if (!isInitialized() && !isMapped()) {
			return false;
		}
		if (isMapped() && MemoryMapDB.isMappedOracleForTests()) {
			// Test-tree oracle mode: mapped spans read through the Java walk only (the
			// cross-block walk in MemoryMapDB.getBytes makes the same choice).
			return false;
		}
		return getNativeView() != null;
	}

	/**
	 * Returns whether a range may be served by the kernel.  An uninitialized span forces the
	 * Java path: the kernel answers an uninitialized span with zeros, which is not what the
	 * Java path reports.  A mapped span is served by the kernel since C5d through its
	 * registered mapped records.
	 * <p>
	 * A file-bytes span is served from the unmodified chain of the file it was cut from, which
	 * only answers for the bytes that were never overwritten: as soon as any byte of any storage
	 * layer of that file is written, the layered chain holds the truth and the original chain no
	 * longer does.  A span that can name no window in the original chains says so by returning
	 * null from {@link SubMemoryBlock#getNativeSegments()}, and that read stays in Java.  It is
	 * counted by {@link #getFileBytesSkipped()} rather than as a fallback, because the bytes are
	 * there and the read is expected to succeed, just not through the kernel.
	 * 
	 * @param offset offset of the read within this block
	 * @param len length of the read
	 * @return true if the range touches no span that the kernel must not serve
	 */
	private boolean canRouteToNative(long offset, int len) {
		long end = offset + len;
		int index = indexOfSubBlockAt(offset);
		if (index < 0) {
			return false;
		}
		for (; index < subBlocks.size(); index++) {
			SubMemoryBlock subBlock = subBlocks.get(index);
			if (subBlock.getStartingOffset() >= end) {
				break;
			}
			if (!subBlock.isMapped() && !subBlock.isInitialized()) {
				return false;
			}
			if (subBlock instanceof FileBytesSubMemoryBlock fileBytesSubBlock &&
				fileBytesSubBlock.getNativeSegments() == null) {
				countFileBytesSkipped();
				return false;
			}
		}
		return true;
	}

	/**
	 * Returns the index of the sub-block that contains the given offset, or -1 if no sub-block
	 * does.
	 * 
	 * @param offset offset within this block
	 * @return the index of the containing sub-block, or -1
	 */
	private int indexOfSubBlockAt(long offset) {
		int min = 0;
		int max = subBlocks.size() - 1;
		while (min <= max) {
			int index = (min + max) / 2;
			SubMemoryBlock subBlock = subBlocks.get(index);
			if (subBlock.contains(offset)) {
				return index;
			}
			if (offset < subBlock.getStartingOffset()) {
				max = index - 1;
			}
			else {
				min = index + 1;
			}
		}
		return -1;
	}

	/**
	 * Reads a range through the kernel.  The caller falls back to the Java path for any result
	 * other than the full requested length.
	 * 
	 * @param offset offset of the read within this block
	 * @param b destination array
	 * @param off destination offset
	 * @param len requested length
	 * @return the number of bytes the kernel wrote, or -1 if the caller must read from Java
	 */
	private int readNative(long offset, byte[] b, int off, int len)
			throws MemoryAccessException {
		long mgr = memMap.getNativeBufferMgrHandle();
		int blockId = (int) id;
		NativeMemoryView view = getNativeView();
		if (!pushNativeImage(view, mgr, blockId)) {
			nativeFaultCode = view.lastErrorCode();
			if (isMapped()) {
				throw mappedFailure("read", nativeFaultCode);
			}
			latchNativeUnusable();
			return -1;
		}
		if (isMapped() && !memMap.ensureMappedSourceImages(this)) {
			throw mappedFailure("read", NativeMemoryView.GN_MEM_MAPPED_UNSUPPORTED);
		}
		int count = view.getInto(mgr, blockId, offset, b, off, len);
		switch (nativeOutcome(count, len)) {
			case NATIVE_OUTCOME_SERVED:
				NATIVE_SERVED_READS.incrementAndGet();
				NATIVE_SERVED_BYTES.addAndGet(len);
				return count;
			case NATIVE_OUTCOME_GAP:
				// expected gap, not a fault: the kernel answered that the request lies outside what
				// the image can serve, writing nothing; the Java path answers it and this read is
				// not counted as a fallback.  For a mapped block the gap means the mapped side
				// state is missing (-12 on a registered mapped block never appears): an explicit
				// failure, never a silent Java re-read (C5d).
				if (isMapped()) {
					throw mappedFailure("read", count);
				}
				return -1;
			default:
				nativeFaultCode = count;
				if (isMapped()) {
					throw mappedFailure("read", count);
				}
				latchNativeUnusable();
				return -1;
		}
	}

	/**
	 * Returns the {@code gn_mem_*} code the kernel reported when it could not serve a read of this
	 * block, or 0 when no fault is latched.  The code is remembered here because it cannot be read
	 * back later: latching drops the image, and dropping the image overwrites the kernel's
	 * last-error slot.
	 * 
	 * @return the latched fault code, or 0
	 */
	int getNativeFaultCode() {
		return nativeFaultCode;
	}

	/**
	 * Decides what a kernel read result means.  Kept as a pure function so the rule can be
	 * tested without a kernel that is willing to return a short read.
	 * 
	 * @param count bytes the kernel reported, or a negative {@code gn_mem_*} code
	 * @param len requested length, always positive
	 * @return {@link #NATIVE_OUTCOME_SERVED}, {@link #NATIVE_OUTCOME_GAP} or
	 *         {@link #NATIVE_OUTCOME_FAULT}
	 */
	static int nativeOutcome(int count, int len) {
		if (count == len) {
			return NATIVE_OUTCOME_SERVED;
		}
		if (count >= 0) {
			// a short read: the kernel wrote fewer bytes than were asked for.  Accepting it would
			// hand the caller less than the Java path guarantees and would leave the rest of the
			// destination array untouched, so it is a fault and Java re-reads the whole range.
			return NATIVE_OUTCOME_FAULT;
		}
		if (count == NativeMemoryView.GN_MEM_NOT_IN_BLOCK) {
			return NATIVE_OUTCOME_GAP;
		}
		return NATIVE_OUTCOME_FAULT;
	}

	/**
	 * Stores a range through the kernel's single-block write.  C2e deletes the old
	 * Java-write fallback: a refusal is an explicit failure, never a second walk.  A
	 * {@code -12} refusal means the window touches an uninitialized span, a mapped span, an
	 * unrouted span, or a FileBytes span without its chain record — the oracle's
	 * uninitialized message is kept for the uninitialized case, while the other defined
	 * refusals fail with the not-served wording the shell uses elsewhere.  Any other
	 * negative code latches this block unusable (so the fault is counted once) and fails
	 * explicitly; a short count is a kernel contract break and fails the same way.  Full
	 * successes keep the {@code NATIVE_SERVED_WRITES}/{@code WRITE_BYTES} probe counts; the
	 * cross-block fast path in {@code MemoryMapDB.setBytes} does not use them.
	 *
	 * @param offset offset of the write within this block
	 * @param b source array
	 * @param off source offset
	 * @param len requested length (already clamped to the block by the caller)
	 * @return the number of bytes the kernel stored
	 */
	private int storeSingleBlockNative(long offset, byte[] b, int off, int len)
			throws MemoryAccessException {
		long mgr = memMap.getNativeBufferMgrHandle();
		int blockId = (int) id;
		NativeMemoryView view = getNativeView();
		if (view == null || mgr == 0 || nativeUnusable) {
			// switch on but the kernel was never made usable: an explicit failure, never
			// a Java rewrite (C2e deleted the switch-on fallback)
			if (isMapped()) {
				throw mappedFailure("write", NativeMemoryView.GN_MEM_MAPPED_UNSUPPORTED);
			}
			throw new IllegalStateException(
				"native single-block write unavailable for block " + blockId);
		}
		if (!pushNativeImage(view, mgr, blockId)) {
			nativeFaultCode = view.lastErrorCode();
			if (isMapped()) {
				throw mappedFailure("write", nativeFaultCode);
			}
			latchNativeUnusable();
			throw new IllegalStateException(
				"native write image unavailable for block " + blockId);
		}
		if (isMapped() && !memMap.ensureMappedSourceImages(this)) {
			throw mappedFailure("write", NativeMemoryView.GN_MEM_MAPPED_UNSUPPORTED);
		}
		int count = view.putInto(mgr, blockId, offset, b, off, len);
		if (count == len) {
			NATIVE_SERVED_WRITES.incrementAndGet();
			NATIVE_SERVED_WRITE_BYTES.addAndGet(len);
			memMap.refreshFileBytesAfterNativeWrite(this);
			return count;
		}
		if (count == NativeMemoryView.GN_MEM_NOT_IN_BLOCK) {
			// -12: the whole window was refused before anything was stored.  Keep the
			// oracle's message for the uninitialized case the kernel names; a mapped block
			// here means the mapped side state is missing (an explicit mapped failure with
			// the code's meaning), and every other defined refusal (unrouted / FileBytes
			// without a record) is an explicit not-served failure naming the code.
			if (touchesUninitialized(offset, len)) {
				throw new MemoryAccessException("Attempted to write to an uninitialized block");
			}
			if (isMapped()) {
				throw mappedFailure("write", count);
			}
			throw new MemoryAccessException(
				"native single-block write is not served at block " + blockId
					+ " (gn_mem code " + count + ": " + NativeMemoryView.describe(count) + ")");
		}
		nativeFaultCode = count;
		if (isMapped()) {
			// C5d: a mapped write the kernel refuses (cycle, bad scheme, missing source, ...) is
			// an explicit mapped failure naming the code, never a silent Java write.
			throw mappedFailure("write", count);
		}
		latchNativeUnusable();
		throw new IllegalStateException(
			"native write failed with status " + count + " for block " + blockId);
	}

	/**
	 * Returns whether the block-relative range touches an uninitialized sub-block span;
	 * used only to keep the single-block kernel refusal message aligned with the
	 * historical Java message for that case.  It decides no byte and no routing.
	 */
	private boolean touchesUninitialized(long offset, int len) {
		long end = offset + len;
		for (SubMemoryBlock subBlock : subBlocks) {
			long start = subBlock.getStartingOffset();
			if (start >= end) {
				break;
			}
			if (start + subBlock.getLength() > offset && !subBlock.isInitialized()) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Records that the kernel cannot serve this block, and counts that once.  A fault is not
	 * retried on every read: the kernel answers a permanently unavailable chain with {@code -13}
	 * and an out-of-range chain offset with {@code -2} for every read of the block, so retrying
	 * per read would turn one broken image into one doomed attach, one failed read and one warning
	 * per read, forever.  The latch holds until a structural change gives the block a new image.
	 */
	private void latchNativeUnusable() {
		synchronized (this) {
			// an image that did attach is dropped here, before the fields forget it: the kernel
			// would otherwise keep that image and the chain references it owns alive with no Java
			// side left that could ever release them, because detachNativeImage() only acts on an
			// image it still believes in
			releaseNativeImage();
			nativeImageAttached = false;
			nativeImageHandle = 0;
			nativeImageStale = true;
			if (nativeUnusable) {
				return;
			}
			nativeUnusable = true;
		}
		MemoryMapDB.countMemFallbackWarning();
	}

	/**
	 * Drops the kernel image this block currently holds, if any, from the handle it was attached
	 * under.  The image's own handle is used rather than the current one, because after a source
	 * file switch the remembered manager is gone while the new one never saw this block; a dead or
	 * replaced handle simply answers {@code -1} or {@code -2}, which is harmless here.  The fields
	 * are left alone, so a caller decides what the block believes afterwards.
	 * <p>
	 * Must be called while holding the lock of this block.
	 */
	private void releaseNativeImage() {
		if (!nativeImageAttached || nativeImageHandle == 0) {
			return;
		}
		NativeMemoryView view = getNativeView();
		if (view != null) {
			view.detach(nativeImageHandle, (int) id);
		}
	}

	/**
	 * Pushes the current sub-block image to the kernel, attaching it the first time and reloading
	 * it after a structural change.
	 * <p>
	 * Attach is lazy (J-M6): an unread block has no image and no initialized projection until
	 * its first routed read pushes one. A consumer that iterates the projection (LS-2) must
	 * therefore either accept read-triggered enrolment or read the block before projecting
	 * it; silence here means "never read", not "uninitialized".
	 * 
	 * @param view the native resolver
	 * @param mgr native buffer manager handle
	 * @param blockId native block id
	 * @return true if the kernel holds an image of the current sub-block list
	 */
	private boolean pushNativeImage(NativeMemoryView view, long mgr, int blockId) {
		synchronized (this) {
			boolean sameManager = nativeImageAttached && nativeImageHandle == mgr;
			if (sameManager && !nativeImageStale) {
				return true;
			}
			NativeMemoryView.SubSpec[] subs = buildNativeImage();
			// an image pushed under a handle that has since been replaced belongs to a buffer
			// manager that is gone, so it can only be attached again, never reloaded.
			// A C2d layered write is a byte change, not a shape change: reload mutates the
			// already attached image in place, so the manager's stale cross-read image is
			// refreshed without changing the block id the address index already carries.
			boolean pushed = sameManager ? view.reload(mgr, blockId, subs)
					: view.attach(mgr, blockId, subs);
			if (pushed) {
				nativeImageAttached = true;
				nativeImageHandle = mgr;
				nativeImageStale = false;
				pushNativeProjectionKeys(view, mgr, blockId, subs);
				pushNativeFileBytesChains(view, mgr, blockId, subs);
				pushNativeMappedSubs(view, mgr, blockId, subs);
			}
			else {
				nativeImageAttached = false;
				nativeImageHandle = 0;
				nativeImageStale = true;
			}
			return pushed;
		}
	}

	/**
	 * Enrols this block's spans in the kernel's initialized-address
	 * projection (LS-2 DA123 route C): pushes the block's space, base
	 * offset and permissions, then one opaque long-key range per
	 * {@code subs} entry -- {@code [getKey(firstByte), getKey(lastByte)+1)}
	 * from the address map, the single implementation of address-key
	 * arithmetic. The kernel stores and sorts these longs; it never
	 * derives one. {@code subs} is in block-offset order, which is the
	 * alignment the kernel's span-key array contract requires.
	 * <p>
	 * Best-effort by design: the projection feeds a future consumer
	 * (code-unit merge), never the read path this push exists for, so any
	 * failure -- an address the map refuses, an overflow at a space end --
	 * leaves the block simply absent from the projection (the kernel
	 * clears pushed keys on every attach/reload) and reads unaffected.
	 * <p>
	 * Must be called while holding the lock of this block, immediately
	 * after a successful image push.
	 */
	private void pushNativeProjectionKeys(NativeMemoryView view, long mgr, int blockId,
			NativeMemoryView.SubSpec[] subs) {
		try {
			Address start = startAddress;
			AddressMap addrMap = memMap.getAddressMap();
			int perm = (isRead() ? 1 : 0) | (isWrite() ? 2 : 0) | (isExecute() ? 4 : 0);
			long[] keys = new long[subs.length * 2];
			for (int i = 0; i < subs.length; i++) {
				NativeMemoryView.SubSpec sub = subs[i];
				long lo = addrMap.getKey(start.add(sub.blockOffset()), true);
				long hi = addrMap.getKey(start.add(sub.blockOffset() + sub.byteLen() - 1), true) + 1;
				keys[2 * i] = lo;
				keys[2 * i + 1] = hi;
			}
			view.setBlockAddr(mgr, blockId, start.getAddressSpace().getSpaceID(),
				start.getOffset(), perm);
			view.setSpanKeys(mgr, blockId, keys);
		}
		catch (RuntimeException e) {
			// Projection enrolment is best-effort (see above): swallow and
			// leave this block out of the initialized projection.
		}
	}

	/**
	 * Builds the sub-block image the kernel needs: for every sub-block, one entry per native
	 * segment it occupies — its persisted type, the native chain holding its bytes, its length,
	 * its offset within this block and where its window starts inside that chain.
	 * <p>
	 * A file-bytes sub-block can contribute several entries, because the bytes of one sub-block
	 * may run over more than one storage layer of the file it was cut from and each layer is a
	 * chain of its own.  A sub-block that can name no window (see
	 * {@link #canRouteToNative(long, int)}) still contributes exactly one entry, marked
	 * {@link NativeMemoryView#SUB_KIND_UNROUTED} with chain {@code -1}: the entries must tile
	 * this block without a gap, so the layout stays decodable, and the marker makes the kernel
	 * itself refuse reads of that span and keep it out of the initialized projection, instead
	 * of lending the entry a forged window at offset 0 of some chain (J-M3).
	 * 
	 * @return the sub-block specs in offset order
	 */
	private NativeMemoryView.SubSpec[] buildNativeImage() {
		List<NativeMemoryView.SubSpec> subs = new ArrayList<>();
		for (SubMemoryBlock subBlock : subBlocks) {
			SubMemoryBlock.SubNativeSegment[] segments = subBlock.getNativeSegments();
			if (segments == null) {
				// no chain window exists for this sub-block: tile the image with the
				// unrouted marker rather than a forged window under its true kind
				segments = new SubMemoryBlock.SubNativeSegment[] {
					new SubMemoryBlock.SubNativeSegment(NativeMemoryView.SUB_KIND_UNROUTED,
						-1, subBlock.getLength(), subBlock.getStartingOffset(), 0L) };
			}
			for (SubMemoryBlock.SubNativeSegment segment : segments) {
				subs.add(new NativeMemoryView.SubSpec(segment.kind(), segment.chainId(),
					segment.byteLen(), segment.blockOffset(), segment.chainBase()));
			}
		}
		return subs.toArray(new NativeMemoryView.SubSpec[0]);
	}

	/**
	 * Re-pushes this block's FileBytes layer records after an image attach or reload (U5/D7).
	 * The kernel drops the records with the image, so they must follow every successful push.
	 * The shell only names the existing original and layered chains of each storage layer of
	 * every FileBytes the block is cut from; it never computes the kernel's per-node prefill.
	 * <p>
	 * A layer is described only when the image actually names one of its spans: the kernel
	 * opens the chains the image names, and a record naming a layer the block never reaches
	 * (an untouched memory image of a file larger than the block) would name a chain this
	 * manager has not opened. A written layer is named by a FileBytes-live segment (kind 6),
	 * so it gets a record too and the kernel can follow its layered chain. A FileBytes block with several files gets one record per used layer of each,
	 * numbered in the array's strictly ascending order.
	 * <p>
	 * Best-effort like {@link #pushNativeProjectionKeys}: a refused record push leaves the
	 * image in place and the Java read path still answers every byte, so it must not fail the
	 * read that pushed the image.
	 * <p>
	 * Must be called while holding the lock of this block, immediately after a successful image
	 * push.
	 */
	private void pushNativeFileBytesChains(NativeMemoryView view, long mgr, int blockId,
			NativeMemoryView.SubSpec[] subs) {
		Set<Integer> usedOriginals = new HashSet<>();
		for (NativeMemoryView.SubSpec sub : subs) {
			if ((sub.kind() == MemoryMapDBAdapter.SUB_TYPE_FILE_BYTES
					|| sub.kind() == NativeMemoryView.SUB_KIND_FILE_BYTES_LIVE) && sub.chainId() >= 0) {
				usedOriginals.add(sub.chainId());
			}
		}
		if (usedOriginals.isEmpty()) {
			return; // no FileBytes span: nothing this image could carry a record for
		}
		List<NativeMemoryView.FileBytesChain> chains = new ArrayList<>();
		Set<FileBytes> files = Collections.newSetFromMap(new IdentityHashMap<>());
		for (SubMemoryBlock subBlock : subBlocks) {
			if (!(subBlock instanceof FileBytesSubMemoryBlock fileBytesSubBlock)) {
				continue;
			}
			FileBytes fileBytes = fileBytesSubBlock.getFileBytes();
			if (!files.add(fileBytes)) {
				continue;
			}
			int layerCount = fileBytes.getLayerCount();
			for (int layer = 0; layer < layerCount; layer++) {
				int originalChainId = fileBytes.getOriginalChainId(layer);
				if (!usedOriginals.contains(originalChainId)) {
					continue;
				}
				chains.add(new NativeMemoryView.FileBytesChain(chains.size(), originalChainId,
					fileBytes.getLayeredChainId(layer), fileBytes.getLayerLength(layer)));
			}
		}
		if (chains.isEmpty()) {
			return;
		}
		try {
			view.setFileBytesChains(mgr, blockId,
				chains.toArray(new NativeMemoryView.FileBytesChain[0]));
		}
		catch (RuntimeException e) {
			// best-effort (see above): the Java path still answers for this block
		}
	}

	/**
	 * Re-pushes this block's mapped sub-block records after an image attach or reload (C5d).
	 * The kernel drops the records with the image, so they must follow every successful push.
	 * Only a mapped block has records: the kernel's empty array clears the records of the
	 * whole handle, so a non-mapped block must not call it.
	 * <p>
	 * Must be called while holding the lock of this block, immediately after a successful image
	 * push.
	 */
	private void pushNativeMappedSubs(NativeMemoryView view, long mgr, int blockId,
			NativeMemoryView.SubSpec[] subs) {
		if (!isMapped()) {
			return;
		}
		List<NativeMemoryView.MappedSub> mapped = new ArrayList<>();
		for (int index = 0; index < subBlocks.size(); index++) {
			SubMemoryBlock subBlock = subBlocks.get(index);
			if (subBlock instanceof ByteMappedSubMemoryBlock byteMapped) {
				Address source = byteMapped.getMappedAddress();
				mapped.add(new NativeMemoryView.MappedSub(NativeMemoryView.MAPPED_KIND_BYTE_MAPPED,
					0, blockId, index, subBlock.getStartingOffset(), subBlock.getLength(),
					source.getOffset(), source.getAddressSpace().getSpaceID(),
					byteMapped.getEncodedMappingScheme(), 0L));
			}
			else if (subBlock instanceof BitMappedSubMemoryBlock bitMapped) {
				Address source = bitMapped.getMappedAddress();
				mapped.add(new NativeMemoryView.MappedSub(NativeMemoryView.MAPPED_KIND_BIT_MAPPED,
					0, blockId, index, subBlock.getStartingOffset(), subBlock.getLength(),
					source.getOffset(), source.getAddressSpace().getSpaceID(), 0,
					subBlock.getLength()));
			}
		}
		if (mapped.isEmpty()) {
			return;
		}
		view.setMappedSubs(mgr, mapped.toArray(new NativeMemoryView.MappedSub[0]));
	}

	/**
	 * Drops the kernel's image of this block, so a later read pushes a fresh one.  The image is
	 * dropped from the handle it was attached under, which may not be the current handle: after a
	 * source file switch the old manager is already disposed and the new one never saw this block.
	 * <p>
	 * Synchronized on the same lock as {@link #pushNativeImage}, so a delete or an invalidate that
	 * races an attach in another thread cannot leave an image behind that no Java side owns.
	 */
	private synchronized void detachNativeImage() {
		releaseNativeImage();
		nativeImageAttached = false;
		nativeImageHandle = 0;
		nativeImageStale = true;
	}

	private void markNativeImageDirty() {
		nativeImageStale = true;
		// a structural change gives the block a new shape, so a fault latched against the old
		// shape is worth exactly one more attempt
		nativeUnusable = false;
	}

	/**
	 * C2d: a FileBytes layered write changes the bytes behind this block without changing its
	 * shape.  Mark the attached image stale so the next native read re-pushes the written layer
	 * as a kind 6 segment keyed by the original chain; the write path already holds the map lock.
	 */
	void markNativeImageDirtyForFileBytes() {
		nativeImageStale = true;
	}

	private static NativeMemoryView getNativeView() {
		if (!nativeViewResolved) {
			nativeView = NativeMemoryView.tryLoad();
			nativeViewResolved = true;
		}
		return nativeView;
	}

	/**
	 * Ensures the kernel holds an image of this block without reading any byte. A routed
	 * block read pushes the image itself; the kernel's cross-block read walk
	 * ({@code gn_mem_get_bytes_at}) needs an image for every block it walks, and images
	 * attach lazily (J-M6), so the shell primes the blocks a read window touches first.
	 * @return true when the kernel holds an image of the current sub-block list
	 */
	boolean ensureNativeImage() {
		if (nativeUnusable) {
			return false;
		}
		NativeMemoryView view = getNativeView();
		long mgr = memMap.getNativeBufferMgrHandle();
		if (view == null || mgr == 0) {
			return false;
		}
		return pushNativeImage(view, mgr, (int) id);
	}

	protected long getBlockOffset(Address addr) throws MemoryAccessException {
		if (!addr.hasSameAddressSpace(startAddress)) {
			throw new MemoryAccessException("Address not contained in block: " + addr);
		}
		long offset = addr.subtract(startAddress);
		if (offset < 0 || offset >= length) {
			throw new MemoryAccessException("Address not contained in block: " + addr);
		}
		return offset;
	}

	/**
	 * Writes one byte.  With the native switch on (and no mapped-oracle test tree) the byte
	 * is stored by the kernel's single-block write and a refusal is an explicit failure; the
	 * Java dispatch below is the switch-off / oracle product path only (C2e deleted the
	 * switch-on Java fallback).
	 * @return true when the kernel served the write (and queued its event)
	 */
	private boolean putByte(long offset, byte b) throws MemoryAccessException {
		if (isNativeWritePath()) {
			storeSingleBlockNative(offset, new byte[] { b }, 0, 1);
			return true;
		}
		putByteJava(offset, b);
		return false;
	}

	/**
	 * The Java single-byte dispatch: the historical sub-block write, kept byte-identical
	 * for the switch-off path and the mapped-oracle test tree (DA186 Q1=a).
	 */
	private void putByteJava(long offset, byte b) throws MemoryAccessException {
		SubMemoryBlock subBlock = getSubBlock(offset);
		try (Closeable c = memMap.lock.write()) {
			subBlock.putByte(offset, b);
		}
		catch (IOException e) {
			memMap.dbError(e);
		}
	}

	private int putBytes(long offset, byte[] b, int off, int len, boolean[] nativeServed)
			throws IndexOutOfBoundsException, MemoryAccessException {
		if (off < 0 || off + len > b.length) {
			throw new IndexOutOfBoundsException();
		}
		if (offset < 0 || offset >= length) {
			throw new IndexOutOfBoundsException();
		}

		len = (int) Math.min(len, length - offset);

		if (len > 0 && isNativeWritePath()) {
			int n = storeSingleBlockNative(offset, b, off, len);
			nativeServed[0] = true;
			return n;
		}
		return putBytesJava(offset, b, off, len);
	}

	/**
	 * The Java range dispatch: the historical per-sub-block write loop, kept byte-identical
	 * for the switch-off path and the mapped-oracle test tree (DA186 Q1=a).  With the
	 * switch on the caller never reaches it: {@link #storeSingleBlockNative(long, byte[], int, int)}
	 * either stores the whole clamped range or fails explicitly.
	 */
	private int putBytesJava(long offset, byte[] b, int off, int len)
			throws IndexOutOfBoundsException, MemoryAccessException {
		int totalCopied = 0;
		try {
			while (totalCopied < len) {
				SubMemoryBlock subBlock = getSubBlock(offset + totalCopied);
				totalCopied += subBlock.putBytes(offset + totalCopied, b, off + totalCopied,
					len - totalCopied);
			}
		}
		catch (IOException e) {
			checkValid();
			memMap.dbError(e);
		}

		return totalCopied;
	}

	/**
	 * Returns whether this single-block write takes the kernel path.  With the native
	 * switch on (and no mapped-oracle test tree) the Java dispatch never runs: the write
	 * goes to the kernel's single-block store, and any block the kernel cannot serve —
	 * latched-unusable, no manager, no loaded kernel, or a {@code -12} refusal — fails
	 * explicitly instead of being rewritten from Java (C2e).  The Java pair
	 * ({@code putByteJava}/{@code putBytesJava}) is reached only with the switch off or
	 * on the mapped-oracle test tree.  There is deliberately no span-kind gate (the old
	 * buffer-only routing is deleted): the kernel decides which spans it can store and
	 * refuses the rest explicitly ({@code -12}).
	 *
	 * @return true if the write is stored by the kernel
	 */
	private boolean isNativeWritePath() {
		if (!memMap.isNativeMemSwitchOn()) {
			return false;
		}
		return !MemoryMapDB.isMappedOracleForTests();
	}

	private SubMemoryBlock getSubBlock(long offset) {
		// avoid potential thread race condition
		SubMemoryBlock last = lastSubBlock;
		if (last != null && last.contains(offset)) {
			return last;
		}
		last = findBlock(0, subBlocks.size() - 1, offset);
		lastSubBlock = last;
		return last;
	}

	private SubMemoryBlock findBlock(int minIndex, int maxIndex, long offset) {
		if (minIndex > maxIndex) {
			throw new IllegalArgumentException("address or offset out of bounds");
		}

		int index = (maxIndex + minIndex) / 2;
		SubMemoryBlock block = subBlocks.get(index);
		if (block.contains(offset)) {
			return block;
		}
		long startingOffset = block.getStartingOffset();
		if (offset < startingOffset) {
			return findBlock(minIndex, index - 1, offset);
		}
		return findBlock(index + 1, maxIndex, offset);
	}

	public void invalidate() {
		invalid = true;
		detachNativeImage(); // this block is gone, so the kernel should not keep its image
	}

	// ---- package-private state adapters used only by the test-tree structure oracle ----

	MemoryMapDBAdapter getStructureAdapter() {
		return adapter;
	}

	DBRecord getStructureRecord() {
		return record;
	}

	long getStructureLength() {
		return length;
	}

	void setStructureLength(long value) {
		length = value;
	}

	List<SubMemoryBlock> getStructureSubBlocks() {
		return subBlocks;
	}

	void clearStructureSubBlockCache() {
		lastSubBlock = null;
		markNativeImageDirty();
	}

	void markStructureNativeImageDirty() {
		markNativeImageDirty();
	}

	void detachStructureNativeImage() {
		detachNativeImage();
	}

	void invalidateStructureBlock() {
		invalidate();
	}

	void addStructureSubBlock(SubMemoryBlock sub) {
		subBlocks.add(sub);
	}

	/**
	 * T1 LS-1 C2b (A4): the Java structure algorithms live only in the test tree. A product
	 * runtime never installs one, so a structure operation with the native engine unavailable
	 * fails explicitly instead of silently running a Java algorithm. The oracle is injected by
	 * switch-off tests that still need to compare kernel rows against the original Java result.
	 */
	boolean delete() throws IOException {
		if (memMap.isNativeMemEnabled()) {
			memMap.tryNativeStructure(new NativeMemoryView.StructOp(
				NativeMemoryView.GN_MEM_STRUCT_REMOVE, (int) id, -1, 0, (byte) 0, 0));
			return true;
		}
		memMap.requireStructureOracle().delete(this);
		return false;
	}

	void setStartAddress(Address newStartAddr) throws IOException, AddressOverflowException {
		// the address projection keys on the old start, so a moved block's image is
		// stale on the spot; mark it here rather than rely on every caller remembering
		// to reload afterwards (J-M6). split/join mark the same way.
		markNativeImageDirty();
		startAddress = newStartAddr;

		// ensure that end address key has also been generated
		AddressSet set = new AddressSet(startAddress, startAddress.addNoWrap(length - 1));
		AddressMapDB addrMap = adapter.getMemoryMap().getAddressMap();
		addrMap.getKeyRanges(set, true);

		record.setLongValue(MemoryMapDBAdapter.START_ADDR_COL, addrMap.getKey(newStartAddr, true));
		if (newStartAddr instanceof SegmentedAddress) {
			SegmentedAddress imageBase = (SegmentedAddress) memMap.getAddressMap().getImageBase();
			int baseSegment = imageBase.getSegment();
			int segment = ((SegmentedAddress) startAddress).getSegment();
			record.setIntValue(MemoryMapDBAdapter.SEGMENT_COL, segment - baseSegment);
		}
		adapter.updateBlockRecord(record);
	}

	MemoryBlockDB split(Address addr) throws IOException, MemoryBlockException {
		if (memMap.isNativeMemEnabled()) {
			memMap.tryNativeStructure(new NativeMemoryView.StructOp(
				NativeMemoryView.GN_MEM_STRUCT_SPLIT, (int) id, -1,
				addr.subtract(startAddress), (byte) 0, 0));
			return null;
		}
		return memMap.requireStructureOracle().split(this, addr);
	}

	boolean initializeBlock(byte initialValue) throws IOException, MemoryBlockException {
		if (memMap.isNativeMemEnabled()) {
			memMap.tryNativeStructure(new NativeMemoryView.StructOp(
				NativeMemoryView.GN_MEM_STRUCT_TO_INITIALIZED, (int) id, -1, 0, initialValue, 0));
			return true;
		}
		memMap.requireStructureOracle().initializeBlock(this, initialValue);
		return false;
	}

	boolean join(MemoryBlockDB memBlock2) throws IOException, MemoryBlockException {
		if (memMap.isNativeMemEnabled()) {
			memMap.tryNativeStructure(new NativeMemoryView.StructOp(
				NativeMemoryView.GN_MEM_STRUCT_JOIN, (int) id, (int) memBlock2.id, 0, (byte) 0, 0));
			return true;
		}
		memMap.requireStructureOracle().join(this, memBlock2);
		return false;
	}

	boolean uninitializeBlock() throws IOException, MemoryBlockException {
		if (memMap.isNativeMemEnabled()) {
			memMap.tryNativeStructure(new NativeMemoryView.StructOp(
				NativeMemoryView.GN_MEM_STRUCT_TO_UNINITIALIZED, (int) id, -1, 0, (byte) 0, 0));
			return true;
		}
		memMap.requireStructureOracle().uninitializeBlock(this);
		return false;
	}

	// used for upgrade from old versions
	DBBuffer getBuffer() {
		if (subBlocks.size() > 1) {
			throw new IllegalStateException(
				"Old blocks to be upgraded should only have one sub block");
		}
		SubMemoryBlock subMemoryBlock = subBlocks.get(0);
		if (subMemoryBlock instanceof BufferSubMemoryBlock) {
			return ((BufferSubMemoryBlock) subMemoryBlock).buf;
		}
		throw new IllegalStateException("Old blocks to be upgraded not expected type");

	}

	@Override
	public List<MemoryBlockSourceInfo> getSourceInfos() {
		List<MemoryBlockSourceInfo> infos = new ArrayList<>(subBlocks.size());
		for (SubMemoryBlock subBlock : subBlocks) {
			infos.add(subBlock.getSourceInfo(this));
		}
		return infos;
	}

	boolean uses(FileBytes fileBytes) {
		for (SubMemoryBlock subBlock : subBlocks) {
			if (subBlock.uses(fileBytes)) {
				return true;
			}
		}
		return false;
	}

	@Override
	public String toString() {
		StringBuilder buf = new StringBuilder();
		buf.append(getName());
		buf.append("(");
		Address start = getStart();
		buf.append(start.toString());
		buf.append(" - ");
		buf.append(getEnd().toString());
		AddressSpace space = start.getAddressSpace();
		if (space instanceof OverlayAddressSpace os) {
			buf.append(", overlays: ");
			buf.append(os.getOverlayedSpace().getName());
		}
		buf.append(")");
		return buf.toString();
	}

}

