package ghidra.program.database.mem;

/**
 * MemoryMapDB 的 wire 落点（手写）：每个方法只做一次转交。
 *
 * <p>实例方法把 {@link MemoryMapHandle} 里的 Base 引用与入参送给 {@code *Body}；静态方法
 * 不带句柄，直接进 Base 的静态 {@code *Body}。helper 只接受句柄，不接受壳，且调用的名字
 * 与壳的清单成员不同名同描述符（C1），因此没有 wire 回调环。
 */
final class MemoryMapDBWire {

	private MemoryMapDBWire() {
	}

	static boolean contains(MemoryMapHandle handle, ghidra.program.model.address.Address arg0) {
		return handle.base().containsBody(arg0);
	}

	static boolean contains(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, ghidra.program.model.address.Address arg1) {
		return handle.base().containsBody(arg0, arg1);
	}

	static boolean contains(MemoryMapHandle handle, ghidra.program.model.address.AddressSetView arg0) {
		return handle.base().containsBody(arg0);
	}

	static ghidra.program.model.mem.MemoryBlock convertToInitialized(MemoryMapHandle handle, ghidra.program.model.mem.MemoryBlock arg0, byte arg1) throws ghidra.program.model.mem.MemoryBlockException, ghidra.framework.store.LockException {
		return handle.base().convertToInitializedBody(arg0, arg1);
	}

	static ghidra.program.model.mem.MemoryBlock convertToUninitialized(MemoryMapHandle handle, ghidra.program.model.mem.MemoryBlock arg0) throws ghidra.program.model.mem.MemoryBlockException, ghidra.framework.store.LockException {
		return handle.base().convertToUninitializedBody(arg0);
	}

	static ghidra.program.model.mem.MemoryBlock createBitMappedBlock(MemoryMapHandle handle, java.lang.String arg0, ghidra.program.model.address.Address arg1, ghidra.program.model.address.Address arg2, long arg3, boolean arg4) throws ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.framework.store.LockException, java.lang.IllegalArgumentException {
		return handle.base().createBitMappedBlockBody(arg0, arg1, arg2, arg3, arg4);
	}

	static ghidra.program.model.mem.MemoryBlock createBlock(MemoryMapHandle handle, ghidra.program.model.mem.MemoryBlock arg0, java.lang.String arg1, ghidra.program.model.address.Address arg2, long arg3) throws ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.framework.store.LockException {
		return handle.base().createBlockBody(arg0, arg1, arg2, arg3);
	}

	static ghidra.program.model.mem.MemoryBlock createByteMappedBlock(MemoryMapHandle handle, java.lang.String arg0, ghidra.program.model.address.Address arg1, ghidra.program.model.address.Address arg2, long arg3, ghidra.program.database.mem.ByteMappingScheme arg4, boolean arg5) throws ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.framework.store.LockException {
		return handle.base().createByteMappedBlockBody(arg0, arg1, arg2, arg3, arg4, arg5);
	}

	static ghidra.program.database.mem.FileBytes createFileBytes(MemoryMapHandle handle, java.lang.String arg0, long arg1, long arg2, java.io.InputStream arg3, ghidra.util.task.TaskMonitor arg4) throws java.io.IOException, ghidra.util.exception.CancelledException {
		return handle.base().createFileBytesBody(arg0, arg1, arg2, arg3, arg4);
	}

	static ghidra.program.model.mem.MemoryBlock createInitializedBlock(MemoryMapHandle handle, java.lang.String arg0, ghidra.program.model.address.Address arg1, long arg2, byte arg3, ghidra.util.task.TaskMonitor arg4, boolean arg5) throws ghidra.framework.store.LockException, ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.util.exception.CancelledException {
		return handle.base().createInitializedBlockBody(arg0, arg1, arg2, arg3, arg4, arg5);
	}

	static ghidra.program.model.mem.MemoryBlock createInitializedBlock(MemoryMapHandle handle, java.lang.String arg0, ghidra.program.model.address.Address arg1, ghidra.program.database.mem.FileBytes arg2, long arg3, long arg4, boolean arg5) throws ghidra.framework.store.LockException, ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, java.lang.IndexOutOfBoundsException {
		return handle.base().createInitializedBlockBody(arg0, arg1, arg2, arg3, arg4, arg5);
	}

	static ghidra.program.model.mem.MemoryBlock createInitializedBlock(MemoryMapHandle handle, java.lang.String arg0, ghidra.program.model.address.Address arg1, java.io.InputStream arg2, long arg3, ghidra.util.task.TaskMonitor arg4, boolean arg5) throws ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.util.exception.CancelledException, ghidra.framework.store.LockException {
		return handle.base().createInitializedBlockBody(arg0, arg1, arg2, arg3, arg4, arg5);
	}

	static ghidra.program.model.mem.MemoryBlock createUninitializedBlock(MemoryMapHandle handle, java.lang.String arg0, ghidra.program.model.address.Address arg1, long arg2, boolean arg3) throws ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.framework.store.LockException {
		return handle.base().createUninitializedBlockBody(arg0, arg1, arg2, arg3);
	}

	static void deleteAddressRange(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, ghidra.program.model.address.Address arg1, ghidra.util.task.TaskMonitor arg2) throws ghidra.util.exception.CancelledException {
		handle.base().deleteAddressRangeBody(arg0, arg1, arg2);
	}

	static boolean deleteFileBytes(MemoryMapHandle handle, ghidra.program.database.mem.FileBytes arg0) throws java.io.IOException {
		return handle.base().deleteFileBytesBody(arg0);
	}

	static void domainObjectReady(MemoryMapHandle handle, ghidra.framework.data.OpenMode arg0, int arg1, ghidra.util.task.TaskMonitor arg2) throws java.io.IOException, ghidra.util.exception.CancelledException {
		handle.base().domainObjectReadyBody(arg0, arg1, arg2);
	}

	static boolean equals(MemoryMapHandle handle, java.lang.Object arg0) {
		return handle.base().equalsBody(arg0);
	}

	static ghidra.program.model.address.Address findBytes(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, ghidra.program.model.address.Address arg1, byte[] arg2, byte[] arg3, boolean arg4, ghidra.util.task.TaskMonitor arg5) {
		return handle.base().findBytesBody(arg0, arg1, arg2, arg3, arg4, arg5);
	}

	static ghidra.program.model.address.Address findBytes(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, byte[] arg1, byte[] arg2, boolean arg3, ghidra.util.task.TaskMonitor arg4) {
		return handle.base().findBytesBody(arg0, arg1, arg2, arg3, arg4);
	}

	static ghidra.program.model.address.Address findFirstAddressInCommon(MemoryMapHandle handle, ghidra.program.model.address.AddressSetView arg0) {
		return handle.base().findFirstAddressInCommonBody(arg0);
	}

	static ghidra.program.model.address.AddressRangeIterator getAddressRanges(MemoryMapHandle handle) {
		return handle.base().getAddressRangesBody();
	}

	static ghidra.program.model.address.AddressRangeIterator getAddressRanges(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, boolean arg1) {
		return handle.base().getAddressRangesBody(arg0, arg1);
	}

	static ghidra.program.model.address.AddressRangeIterator getAddressRanges(MemoryMapHandle handle, boolean arg0) {
		return handle.base().getAddressRangesBody(arg0);
	}

	static ghidra.program.database.mem.AddressSourceInfo getAddressSourceInfo(MemoryMapHandle handle, ghidra.program.model.address.Address arg0) {
		return handle.base().getAddressSourceInfoBody(arg0);
	}

	static ghidra.program.model.address.AddressIterator getAddresses(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, boolean arg1) {
		return handle.base().getAddressesBody(arg0, arg1);
	}

	static ghidra.program.model.address.AddressIterator getAddresses(MemoryMapHandle handle, boolean arg0) {
		return handle.base().getAddressesBody(arg0);
	}

	static java.util.List getAllFileBytes(MemoryMapHandle handle) {
		return handle.base().getAllFileBytesBody();
	}

	static ghidra.program.model.address.AddressSetView getAllInitializedAddressSet(MemoryMapHandle handle) {
		return handle.base().getAllInitializedAddressSetBody();
	}

	static ghidra.program.model.mem.MemoryBlock getBlock(MemoryMapHandle handle, ghidra.program.model.address.Address arg0) {
		return handle.base().getBlockBody(arg0);
	}

	static ghidra.program.model.mem.MemoryBlock getBlock(MemoryMapHandle handle, java.lang.String arg0) {
		return handle.base().getBlockBody(arg0);
	}

	static ghidra.program.model.mem.MemoryBlock[] getBlocks(MemoryMapHandle handle) {
		return handle.base().getBlocksBody();
	}

	static byte getByte(MemoryMapHandle handle, ghidra.program.model.address.Address arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getByteBody(arg0);
	}

	static int getBytes(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, byte[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getBytesBody(arg0, arg1);
	}

	static int getBytes(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, byte[] arg1, int arg2, int arg3) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getBytesBody(arg0, arg1, arg2, arg3);
	}

	static ghidra.program.model.address.AddressSetView getExecuteSet(MemoryMapHandle handle) {
		return handle.base().getExecuteSetBody();
	}

	static ghidra.program.model.address.AddressRange getFirstRange(MemoryMapHandle handle) {
		return handle.base().getFirstRangeBody();
	}

	static int getInt(MemoryMapHandle handle, ghidra.program.model.address.Address arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getIntBody(arg0);
	}

	static int getInt(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, boolean arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getIntBody(arg0, arg1);
	}

	static int getInts(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, int[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getIntsBody(arg0, arg1);
	}

	static int getInts(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, int[] arg1, int arg2, int arg3) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getIntsBody(arg0, arg1, arg2, arg3);
	}

	static int getInts(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, int[] arg1, int arg2, int arg3, boolean arg4) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getIntsBody(arg0, arg1, arg2, arg3, arg4);
	}

	static ghidra.program.model.address.AddressRange getLastRange(MemoryMapHandle handle) {
		return handle.base().getLastRangeBody();
	}

	static ghidra.program.model.address.AddressSetView getLoadedAndInitializedAddressSet(MemoryMapHandle handle) {
		return handle.base().getLoadedAndInitializedAddressSetBody();
	}

	static long getLong(MemoryMapHandle handle, ghidra.program.model.address.Address arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getLongBody(arg0);
	}

	static long getLong(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, boolean arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getLongBody(arg0, arg1);
	}

	static int getLongs(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, long[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getLongsBody(arg0, arg1);
	}

	static int getLongs(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, long[] arg1, int arg2, int arg3) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getLongsBody(arg0, arg1, arg2, arg3);
	}

	static int getLongs(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, long[] arg1, int arg2, int arg3, boolean arg4) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getLongsBody(arg0, arg1, arg2, arg3, arg4);
	}

	static ghidra.program.model.address.Address getMaxAddress(MemoryMapHandle handle) {
		return handle.base().getMaxAddressBody();
	}

	static ghidra.program.model.address.Address getMinAddress(MemoryMapHandle handle) {
		return handle.base().getMinAddressBody();
	}

	static int getNumAddressRanges(MemoryMapHandle handle) {
		return handle.base().getNumAddressRangesBody();
	}

	static long getNumAddresses(MemoryMapHandle handle) {
		return handle.base().getNumAddressesBody();
	}

	static ghidra.program.model.listing.Program getProgram(MemoryMapHandle handle) {
		return handle.base().getProgramBody();
	}

	static ghidra.program.model.address.AddressRange getRangeContaining(MemoryMapHandle handle, ghidra.program.model.address.Address arg0) {
		return handle.base().getRangeContainingBody(arg0);
	}

	static short getShort(MemoryMapHandle handle, ghidra.program.model.address.Address arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getShortBody(arg0);
	}

	static short getShort(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, boolean arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getShortBody(arg0, arg1);
	}

	static int getShorts(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, short[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getShortsBody(arg0, arg1);
	}

	static int getShorts(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, short[] arg1, int arg2, int arg3) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getShortsBody(arg0, arg1, arg2, arg3);
	}

	static int getShorts(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, short[] arg1, int arg2, int arg3, boolean arg4) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getShortsBody(arg0, arg1, arg2, arg3, arg4);
	}

	static long getSize(MemoryMapHandle handle) {
		return handle.base().getSizeBody();
	}

	static boolean hasSameAddresses(MemoryMapHandle handle, ghidra.program.model.address.AddressSetView arg0) {
		return handle.base().hasSameAddressesBody(arg0);
	}

	static int hashCode(MemoryMapHandle handle) {
		return handle.base().hashCodeBody();
	}

	static ghidra.program.model.address.AddressSet intersect(MemoryMapHandle handle, ghidra.program.model.address.AddressSetView arg0) {
		return handle.base().intersectBody(arg0);
	}

	static ghidra.program.model.address.AddressSet intersectRange(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, ghidra.program.model.address.Address arg1) {
		return handle.base().intersectRangeBody(arg0, arg1);
	}

	static boolean intersects(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, ghidra.program.model.address.Address arg1) {
		return handle.base().intersectsBody(arg0, arg1);
	}

	static boolean intersects(MemoryMapHandle handle, ghidra.program.model.address.AddressSetView arg0) {
		return handle.base().intersectsBody(arg0);
	}

	static void invalidateCache(MemoryMapHandle handle, boolean arg0) throws java.io.IOException {
		handle.base().invalidateCacheBody(arg0);
	}

	static boolean isBigEndian(MemoryMapHandle handle) {
		return handle.base().isBigEndianBody();
	}

	static boolean isEmpty(MemoryMapHandle handle) {
		return handle.base().isEmptyBody();
	}

	static boolean isExternalBlockAddress(MemoryMapHandle handle, ghidra.program.model.address.Address arg0) {
		return handle.base().isExternalBlockAddressBody(arg0);
	}

	static java.util.Iterator iterator(MemoryMapHandle handle) {
		return handle.base().iteratorBody();
	}

	static java.util.Iterator iterator(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, boolean arg1) {
		return handle.base().iteratorBody(arg0, arg1);
	}

	static java.util.Iterator iterator(MemoryMapHandle handle, boolean arg0) {
		return handle.base().iteratorBody(arg0);
	}

	static ghidra.program.model.mem.MemoryBlock join(MemoryMapHandle handle, ghidra.program.model.mem.MemoryBlock arg0, ghidra.program.model.mem.MemoryBlock arg1) throws ghidra.program.model.mem.MemoryBlockException, ghidra.framework.store.LockException {
		return handle.base().joinBody(arg0, arg1);
	}

	static void moveAddressRange(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, ghidra.program.model.address.Address arg1, long arg2, ghidra.util.task.TaskMonitor arg3) throws ghidra.util.exception.CancelledException {
		handle.base().moveAddressRangeBody(arg0, arg1, arg2, arg3);
	}

	static void moveBlock(MemoryMapHandle handle, ghidra.program.model.mem.MemoryBlock arg0, ghidra.program.model.address.Address arg1, ghidra.util.task.TaskMonitor arg2) throws ghidra.program.model.mem.MemoryBlockException, ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.framework.store.LockException {
		handle.base().moveBlockBody(arg0, arg1, arg2);
	}

	static void removeBlock(MemoryMapHandle handle, ghidra.program.model.mem.MemoryBlock arg0, ghidra.util.task.TaskMonitor arg1) throws ghidra.framework.store.LockException {
		handle.base().removeBlockBody(arg0, arg1);
	}

	static void setByte(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, byte arg1) throws ghidra.program.model.mem.MemoryAccessException {
		handle.base().setByteBody(arg0, arg1);
	}

	static void setBytes(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, byte[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		handle.base().setBytesBody(arg0, arg1);
	}

	static void setBytes(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, byte[] arg1, int arg2, int arg3) throws ghidra.program.model.mem.MemoryAccessException {
		handle.base().setBytesBody(arg0, arg1, arg2, arg3);
	}

	static void setDomainObject(MemoryMapHandle handle, ghidra.program.database.ProgramDB arg0) {
		handle.base().setDomainObjectBody(arg0);
	}

	static void setInt(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, int arg1) throws ghidra.program.model.mem.MemoryAccessException {
		handle.base().setIntBody(arg0, arg1);
	}

	static void setInt(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, int arg1, boolean arg2) throws ghidra.program.model.mem.MemoryAccessException {
		handle.base().setIntBody(arg0, arg1, arg2);
	}

	static void setLanguage(MemoryMapHandle handle, ghidra.program.model.lang.Language arg0) {
		handle.base().setLanguageBody(arg0);
	}

	static void setLong(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, long arg1) throws ghidra.program.model.mem.MemoryAccessException {
		handle.base().setLongBody(arg0, arg1);
	}

	static void setLong(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, long arg1, boolean arg2) throws ghidra.program.model.mem.MemoryAccessException {
		handle.base().setLongBody(arg0, arg1, arg2);
	}

	static void setShort(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, short arg1) throws ghidra.program.model.mem.MemoryAccessException {
		handle.base().setShortBody(arg0, arg1);
	}

	static void setShort(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, short arg1, boolean arg2) throws ghidra.program.model.mem.MemoryAccessException {
		handle.base().setShortBody(arg0, arg1, arg2);
	}

	static void split(MemoryMapHandle handle, ghidra.program.model.mem.MemoryBlock arg0, ghidra.program.model.address.Address arg1) throws ghidra.program.model.mem.MemoryBlockException, ghidra.framework.store.LockException {
		handle.base().splitBody(arg0, arg1);
	}

	static ghidra.program.model.address.AddressSet subtract(MemoryMapHandle handle, ghidra.program.model.address.AddressSetView arg0) {
		return handle.base().subtractBody(arg0);
	}

	static java.lang.String toString(MemoryMapHandle handle) {
		return handle.base().toStringBody();
	}

	static ghidra.program.model.address.AddressSet union(MemoryMapHandle handle, ghidra.program.model.address.AddressSetView arg0) {
		return handle.base().unionBody(arg0);
	}

	static ghidra.program.model.address.AddressSet xor(MemoryMapHandle handle, ghidra.program.model.address.AddressSetView arg0) {
		return handle.base().xorBody(arg0);
	}

	static long getMemFallbackWarnings() {
		return MemoryMapDBBase.getMemFallbackWarningsBody();
	}

	static void resetMemFallbackWarnings() {
		MemoryMapDBBase.resetMemFallbackWarningsBody();
	}

	static db.NativeMemoryView getNativeViewHandle(MemoryMapHandle handle) {
		return handle.base().getNativeViewHandleBody();
	}

	static long getNativeBufferMgrHandle(MemoryMapHandle handle) {
		return handle.base().getNativeBufferMgrHandleBody();
	}

	static boolean isNativeMemoryRuntimeActive(MemoryMapHandle handle) {
		return handle.base().isNativeMemoryRuntimeActiveBody();
	}

	static ghidra.program.model.address.Address decodeNativeEventAddressForDispatch(MemoryMapHandle handle, long arg0) {
		return handle.base().decodeNativeEventAddressForDispatchBody(arg0);
	}

	static ghidra.program.model.mem.MemoryBlock findBlockByIdForDispatch(MemoryMapHandle handle, long arg0) {
		return handle.base().findBlockByIdForDispatchBody(arg0);
	}

	static void fireBlockChangedFromNative(MemoryMapHandle handle, ghidra.program.model.mem.MemoryBlock arg0) {
		handle.base().fireBlockChangedFromNativeBody(arg0);
	}

	static void fireBlockRemovedFromNative(MemoryMapHandle handle, ghidra.program.model.address.Address arg0) {
		handle.base().fireBlockRemovedFromNativeBody(arg0);
	}

	static void fireBlockSplitFromNative(MemoryMapHandle handle, ghidra.program.model.mem.MemoryBlock arg0, ghidra.program.model.mem.MemoryBlock arg1) {
		handle.base().fireBlockSplitFromNativeBody(arg0, arg1);
	}

	static void fireBlocksJoinedFromNative(MemoryMapHandle handle, ghidra.program.model.mem.MemoryBlock arg0, ghidra.program.model.address.Address arg1) {
		handle.base().fireBlocksJoinedFromNativeBody(arg0, arg1);
	}

	static boolean fireBytesChangedAndReport(MemoryMapHandle handle, ghidra.program.model.address.Address arg0, int arg1) {
		return handle.base().fireBytesChangedAndReportBody(arg0, arg1);
	}

	static int getCodeUnitCacheModificationCount(MemoryMapHandle handle) {
		return handle.base().getCodeUnitCacheModificationCountBody();
	}
}
