// 生成物，禁止手改。来源：ghidra.proxy.manifest/1 sha256=f09cedafb0a6a75417bd8d7c3127673a7add830c74afb6876c0f9156e529e5da
// proxygen six-tuple: manifest=f09cedafb0a6a75417bd8d7c3127673a7add830c74afb6876c0f9156e529e5da plan=5edafe09db3c195020b4815ff55e60246c6ddca4ce65f11b9362d107bb4eb76e type-map=cc7fa8a0def24fca8bd48de3461e73a98c50642fde1ea17e4a6b97cac7fb1bc6 templates=ec20357328815e85890aa97c1bbd1cea1657f3b23f65a10427a16c003b40512a generator=proxygen/1.0.0 jdk=25
// class=ghidra.program.database.mem.MemoryMapDB mode=proxy base=ghidra.program.database.mem.MemoryMapDBBase helper=ghidra.program.database.mem.MemoryMapDBWire
package ghidra.program.database.mem;

public class MemoryMapDB extends ghidra.program.database.mem.MemoryMapDBBase implements ghidra.program.model.mem.Memory, ghidra.program.database.ProgramDBModule {

	public MemoryMapDB(db.DBHandle handle, ghidra.program.database.map.AddressMapDB addrMap, ghidra.framework.data.OpenMode openMode, boolean isBigEndian, ghidra.util.Lock lock, ghidra.util.task.TaskMonitor monitor) throws java.io.IOException, ghidra.util.exception.VersionException {
		super(handle, addrMap, openMode, isBigEndian, lock, monitor);
	}

	MemoryMapDB(db.DBHandle handle, ghidra.program.database.map.AddressMapDB addrMap, boolean isBigEndian, ghidra.util.Lock lock) {
		super(handle, addrMap, isBigEndian, lock);
	}

	public boolean contains(ghidra.program.model.address.Address arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.contains(handle, arg0);
	}

	public boolean contains(ghidra.program.model.address.Address arg0, ghidra.program.model.address.Address arg1) {
		return ghidra.program.database.mem.MemoryMapDBWire.contains(handle, arg0, arg1);
	}

	public boolean contains(ghidra.program.model.address.AddressSetView arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.contains(handle, arg0);
	}

	@Override
	public ghidra.program.model.mem.MemoryBlock convertToInitialized(ghidra.program.model.mem.MemoryBlock arg0, byte arg1) throws ghidra.program.model.mem.MemoryBlockException, ghidra.framework.store.LockException {
		return ghidra.program.database.mem.MemoryMapDBWire.convertToInitialized(handle, arg0, arg1);
	}

	@Override
	public ghidra.program.model.mem.MemoryBlock convertToUninitialized(ghidra.program.model.mem.MemoryBlock arg0) throws ghidra.program.model.mem.MemoryBlockException, ghidra.framework.store.LockException {
		return ghidra.program.database.mem.MemoryMapDBWire.convertToUninitialized(handle, arg0);
	}

	@Override
	public ghidra.program.model.mem.MemoryBlock createBitMappedBlock(java.lang.String arg0, ghidra.program.model.address.Address arg1, ghidra.program.model.address.Address arg2, long arg3, boolean arg4) throws ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.framework.store.LockException, java.lang.IllegalArgumentException {
		return ghidra.program.database.mem.MemoryMapDBWire.createBitMappedBlock(handle, arg0, arg1, arg2, arg3, arg4);
	}

	@Override
	public ghidra.program.model.mem.MemoryBlock createBlock(ghidra.program.model.mem.MemoryBlock arg0, java.lang.String arg1, ghidra.program.model.address.Address arg2, long arg3) throws ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.framework.store.LockException {
		return ghidra.program.database.mem.MemoryMapDBWire.createBlock(handle, arg0, arg1, arg2, arg3);
	}

	@Override
	public ghidra.program.model.mem.MemoryBlock createByteMappedBlock(java.lang.String arg0, ghidra.program.model.address.Address arg1, ghidra.program.model.address.Address arg2, long arg3, ghidra.program.database.mem.ByteMappingScheme arg4, boolean arg5) throws ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.framework.store.LockException {
		return ghidra.program.database.mem.MemoryMapDBWire.createByteMappedBlock(handle, arg0, arg1, arg2, arg3, arg4, arg5);
	}

	@Override
	public ghidra.program.database.mem.FileBytes createFileBytes(java.lang.String arg0, long arg1, long arg2, java.io.InputStream arg3, ghidra.util.task.TaskMonitor arg4) throws java.io.IOException, ghidra.util.exception.CancelledException {
		return ghidra.program.database.mem.MemoryMapDBWire.createFileBytes(handle, arg0, arg1, arg2, arg3, arg4);
	}

	@Override
	public ghidra.program.model.mem.MemoryBlock createInitializedBlock(java.lang.String arg0, ghidra.program.model.address.Address arg1, long arg2, byte arg3, ghidra.util.task.TaskMonitor arg4, boolean arg5) throws ghidra.framework.store.LockException, ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.util.exception.CancelledException {
		return ghidra.program.database.mem.MemoryMapDBWire.createInitializedBlock(handle, arg0, arg1, arg2, arg3, arg4, arg5);
	}

	@Override
	public ghidra.program.model.mem.MemoryBlock createInitializedBlock(java.lang.String arg0, ghidra.program.model.address.Address arg1, ghidra.program.database.mem.FileBytes arg2, long arg3, long arg4, boolean arg5) throws ghidra.framework.store.LockException, ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, java.lang.IndexOutOfBoundsException {
		return ghidra.program.database.mem.MemoryMapDBWire.createInitializedBlock(handle, arg0, arg1, arg2, arg3, arg4, arg5);
	}

	@Override
	public ghidra.program.model.mem.MemoryBlock createInitializedBlock(java.lang.String arg0, ghidra.program.model.address.Address arg1, java.io.InputStream arg2, long arg3, ghidra.util.task.TaskMonitor arg4, boolean arg5) throws ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.util.exception.CancelledException, ghidra.framework.store.LockException {
		return ghidra.program.database.mem.MemoryMapDBWire.createInitializedBlock(handle, arg0, arg1, arg2, arg3, arg4, arg5);
	}

	@Override
	public ghidra.program.model.mem.MemoryBlock createUninitializedBlock(java.lang.String arg0, ghidra.program.model.address.Address arg1, long arg2, boolean arg3) throws ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.framework.store.LockException {
		return ghidra.program.database.mem.MemoryMapDBWire.createUninitializedBlock(handle, arg0, arg1, arg2, arg3);
	}

	public ghidra.program.model.address.Address decodeNativeEventAddressForDispatch(long arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.decodeNativeEventAddressForDispatch(handle, arg0);
	}

	public void deleteAddressRange(ghidra.program.model.address.Address arg0, ghidra.program.model.address.Address arg1, ghidra.util.task.TaskMonitor arg2) throws ghidra.util.exception.CancelledException {
		ghidra.program.database.mem.MemoryMapDBWire.deleteAddressRange(handle, arg0, arg1, arg2);
	}

	@Override
	public boolean deleteFileBytes(ghidra.program.database.mem.FileBytes arg0) throws java.io.IOException {
		return ghidra.program.database.mem.MemoryMapDBWire.deleteFileBytes(handle, arg0);
	}

	public void domainObjectReady(ghidra.framework.data.OpenMode arg0, int arg1, ghidra.util.task.TaskMonitor arg2) throws java.io.IOException, ghidra.util.exception.CancelledException {
		ghidra.program.database.mem.MemoryMapDBWire.domainObjectReady(handle, arg0, arg1, arg2);
	}

	public boolean equals(java.lang.Object arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.equals(handle, arg0);
	}

	public ghidra.program.model.mem.MemoryBlock findBlockByIdForDispatch(long arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.findBlockByIdForDispatch(handle, arg0);
	}

	@Override
	public ghidra.program.model.address.Address findBytes(ghidra.program.model.address.Address arg0, ghidra.program.model.address.Address arg1, byte[] arg2, byte[] arg3, boolean arg4, ghidra.util.task.TaskMonitor arg5) {
		return ghidra.program.database.mem.MemoryMapDBWire.findBytes(handle, arg0, arg1, arg2, arg3, arg4, arg5);
	}

	@Override
	public ghidra.program.model.address.Address findBytes(ghidra.program.model.address.Address arg0, byte[] arg1, byte[] arg2, boolean arg3, ghidra.util.task.TaskMonitor arg4) {
		return ghidra.program.database.mem.MemoryMapDBWire.findBytes(handle, arg0, arg1, arg2, arg3, arg4);
	}

	public ghidra.program.model.address.Address findFirstAddressInCommon(ghidra.program.model.address.AddressSetView arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.findFirstAddressInCommon(handle, arg0);
	}

	public void fireBlockChangedFromNative(ghidra.program.model.mem.MemoryBlock arg0) {
		ghidra.program.database.mem.MemoryMapDBWire.fireBlockChangedFromNative(handle, arg0);
	}

	public void fireBlockRemovedFromNative(ghidra.program.model.address.Address arg0) {
		ghidra.program.database.mem.MemoryMapDBWire.fireBlockRemovedFromNative(handle, arg0);
	}

	public void fireBlockSplitFromNative(ghidra.program.model.mem.MemoryBlock arg0, ghidra.program.model.mem.MemoryBlock arg1) {
		ghidra.program.database.mem.MemoryMapDBWire.fireBlockSplitFromNative(handle, arg0, arg1);
	}

	public void fireBlocksJoinedFromNative(ghidra.program.model.mem.MemoryBlock arg0, ghidra.program.model.address.Address arg1) {
		ghidra.program.database.mem.MemoryMapDBWire.fireBlocksJoinedFromNative(handle, arg0, arg1);
	}

	public boolean fireBytesChangedAndReport(ghidra.program.model.address.Address arg0, int arg1) {
		return ghidra.program.database.mem.MemoryMapDBWire.fireBytesChangedAndReport(handle, arg0, arg1);
	}

	public ghidra.program.model.address.AddressRangeIterator getAddressRanges() {
		return ghidra.program.database.mem.MemoryMapDBWire.getAddressRanges(handle);
	}

	public ghidra.program.model.address.AddressRangeIterator getAddressRanges(ghidra.program.model.address.Address arg0, boolean arg1) {
		return ghidra.program.database.mem.MemoryMapDBWire.getAddressRanges(handle, arg0, arg1);
	}

	public ghidra.program.model.address.AddressRangeIterator getAddressRanges(boolean arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.getAddressRanges(handle, arg0);
	}

	@Override
	public ghidra.program.database.mem.AddressSourceInfo getAddressSourceInfo(ghidra.program.model.address.Address arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.getAddressSourceInfo(handle, arg0);
	}

	public ghidra.program.model.address.AddressIterator getAddresses(ghidra.program.model.address.Address arg0, boolean arg1) {
		return ghidra.program.database.mem.MemoryMapDBWire.getAddresses(handle, arg0, arg1);
	}

	public ghidra.program.model.address.AddressIterator getAddresses(boolean arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.getAddresses(handle, arg0);
	}

	@Override
	public java.util.List<ghidra.program.database.mem.FileBytes> getAllFileBytes() {
		return ghidra.program.database.mem.MemoryMapDBWire.getAllFileBytes(handle);
	}

	@Override
	public ghidra.program.model.address.AddressSetView getAllInitializedAddressSet() {
		return ghidra.program.database.mem.MemoryMapDBWire.getAllInitializedAddressSet(handle);
	}

	@Override
	public ghidra.program.model.mem.MemoryBlock getBlock(ghidra.program.model.address.Address arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.getBlock(handle, arg0);
	}

	@Override
	public synchronized ghidra.program.model.mem.MemoryBlock getBlock(java.lang.String arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.getBlock(handle, arg0);
	}

	@Override
	public ghidra.program.model.mem.MemoryBlock[] getBlocks() {
		return ghidra.program.database.mem.MemoryMapDBWire.getBlocks(handle);
	}

	@Override
	public byte getByte(ghidra.program.model.address.Address arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getByte(handle, arg0);
	}

	@Override
	public int getBytes(ghidra.program.model.address.Address arg0, byte[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getBytes(handle, arg0, arg1);
	}

	@Override
	public int getBytes(ghidra.program.model.address.Address arg0, byte[] arg1, int arg2, int arg3) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getBytes(handle, arg0, arg1, arg2, arg3);
	}

	public int getCodeUnitCacheModificationCount() {
		return ghidra.program.database.mem.MemoryMapDBWire.getCodeUnitCacheModificationCount(handle);
	}

	@Override
	public ghidra.program.model.address.AddressSetView getExecuteSet() {
		return ghidra.program.database.mem.MemoryMapDBWire.getExecuteSet(handle);
	}

	public ghidra.program.model.address.AddressRange getFirstRange() {
		return ghidra.program.database.mem.MemoryMapDBWire.getFirstRange(handle);
	}

	@Override
	public int getInt(ghidra.program.model.address.Address arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getInt(handle, arg0);
	}

	@Override
	public int getInt(ghidra.program.model.address.Address arg0, boolean arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getInt(handle, arg0, arg1);
	}

	@Override
	public int getInts(ghidra.program.model.address.Address arg0, int[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getInts(handle, arg0, arg1);
	}

	@Override
	public int getInts(ghidra.program.model.address.Address arg0, int[] arg1, int arg2, int arg3) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getInts(handle, arg0, arg1, arg2, arg3);
	}

	@Override
	public int getInts(ghidra.program.model.address.Address arg0, int[] arg1, int arg2, int arg3, boolean arg4) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getInts(handle, arg0, arg1, arg2, arg3, arg4);
	}

	public ghidra.program.model.address.AddressRange getLastRange() {
		return ghidra.program.database.mem.MemoryMapDBWire.getLastRange(handle);
	}

	@Override
	public ghidra.program.model.address.AddressSetView getLoadedAndInitializedAddressSet() {
		return ghidra.program.database.mem.MemoryMapDBWire.getLoadedAndInitializedAddressSet(handle);
	}

	@Override
	public long getLong(ghidra.program.model.address.Address arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getLong(handle, arg0);
	}

	@Override
	public long getLong(ghidra.program.model.address.Address arg0, boolean arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getLong(handle, arg0, arg1);
	}

	@Override
	public int getLongs(ghidra.program.model.address.Address arg0, long[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getLongs(handle, arg0, arg1);
	}

	@Override
	public int getLongs(ghidra.program.model.address.Address arg0, long[] arg1, int arg2, int arg3) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getLongs(handle, arg0, arg1, arg2, arg3);
	}

	@Override
	public int getLongs(ghidra.program.model.address.Address arg0, long[] arg1, int arg2, int arg3, boolean arg4) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getLongs(handle, arg0, arg1, arg2, arg3, arg4);
	}

	public ghidra.program.model.address.Address getMaxAddress() {
		return ghidra.program.database.mem.MemoryMapDBWire.getMaxAddress(handle);
	}

	public static long getMemFallbackWarnings() {
		return ghidra.program.database.mem.MemoryMapDBWire.getMemFallbackWarnings();
	}

	public ghidra.program.model.address.Address getMinAddress() {
		return ghidra.program.database.mem.MemoryMapDBWire.getMinAddress(handle);
	}

	public long getNativeBufferMgrHandle() {
		return ghidra.program.database.mem.MemoryMapDBWire.getNativeBufferMgrHandle(handle);
	}

	public db.NativeMemoryView getNativeViewHandle() {
		return ghidra.program.database.mem.MemoryMapDBWire.getNativeViewHandle(handle);
	}

	public int getNumAddressRanges() {
		return ghidra.program.database.mem.MemoryMapDBWire.getNumAddressRanges(handle);
	}

	public long getNumAddresses() {
		return ghidra.program.database.mem.MemoryMapDBWire.getNumAddresses(handle);
	}

	@Override
	public ghidra.program.model.listing.Program getProgram() {
		return ghidra.program.database.mem.MemoryMapDBWire.getProgram(handle);
	}

	public ghidra.program.model.address.AddressRange getRangeContaining(ghidra.program.model.address.Address arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.getRangeContaining(handle, arg0);
	}

	@Override
	public short getShort(ghidra.program.model.address.Address arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getShort(handle, arg0);
	}

	@Override
	public short getShort(ghidra.program.model.address.Address arg0, boolean arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getShort(handle, arg0, arg1);
	}

	@Override
	public int getShorts(ghidra.program.model.address.Address arg0, short[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getShorts(handle, arg0, arg1);
	}

	@Override
	public int getShorts(ghidra.program.model.address.Address arg0, short[] arg1, int arg2, int arg3) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getShorts(handle, arg0, arg1, arg2, arg3);
	}

	@Override
	public int getShorts(ghidra.program.model.address.Address arg0, short[] arg1, int arg2, int arg3, boolean arg4) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryMapDBWire.getShorts(handle, arg0, arg1, arg2, arg3, arg4);
	}

	@Override
	public long getSize() {
		return ghidra.program.database.mem.MemoryMapDBWire.getSize(handle);
	}

	public boolean hasSameAddresses(ghidra.program.model.address.AddressSetView arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.hasSameAddresses(handle, arg0);
	}

	public int hashCode() {
		return ghidra.program.database.mem.MemoryMapDBWire.hashCode(handle);
	}

	public ghidra.program.model.address.AddressSet intersect(ghidra.program.model.address.AddressSetView arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.intersect(handle, arg0);
	}

	public ghidra.program.model.address.AddressSet intersectRange(ghidra.program.model.address.Address arg0, ghidra.program.model.address.Address arg1) {
		return ghidra.program.database.mem.MemoryMapDBWire.intersectRange(handle, arg0, arg1);
	}

	public boolean intersects(ghidra.program.model.address.Address arg0, ghidra.program.model.address.Address arg1) {
		return ghidra.program.database.mem.MemoryMapDBWire.intersects(handle, arg0, arg1);
	}

	public boolean intersects(ghidra.program.model.address.AddressSetView arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.intersects(handle, arg0);
	}

	public void invalidateCache(boolean arg0) throws java.io.IOException {
		ghidra.program.database.mem.MemoryMapDBWire.invalidateCache(handle, arg0);
	}

	@Override
	public boolean isBigEndian() {
		return ghidra.program.database.mem.MemoryMapDBWire.isBigEndian(handle);
	}

	public boolean isEmpty() {
		return ghidra.program.database.mem.MemoryMapDBWire.isEmpty(handle);
	}

	@Override
	public boolean isExternalBlockAddress(ghidra.program.model.address.Address arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.isExternalBlockAddress(handle, arg0);
	}

	public boolean isNativeMemoryRuntimeActive() {
		return ghidra.program.database.mem.MemoryMapDBWire.isNativeMemoryRuntimeActive(handle);
	}

	public java.util.Iterator<ghidra.program.model.address.AddressRange> iterator() {
		return ghidra.program.database.mem.MemoryMapDBWire.iterator(handle);
	}

	public java.util.Iterator<ghidra.program.model.address.AddressRange> iterator(ghidra.program.model.address.Address arg0, boolean arg1) {
		return ghidra.program.database.mem.MemoryMapDBWire.iterator(handle, arg0, arg1);
	}

	public java.util.Iterator<ghidra.program.model.address.AddressRange> iterator(boolean arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.iterator(handle, arg0);
	}

	@Override
	public ghidra.program.model.mem.MemoryBlock join(ghidra.program.model.mem.MemoryBlock arg0, ghidra.program.model.mem.MemoryBlock arg1) throws ghidra.program.model.mem.MemoryBlockException, ghidra.framework.store.LockException {
		return ghidra.program.database.mem.MemoryMapDBWire.join(handle, arg0, arg1);
	}

	public void moveAddressRange(ghidra.program.model.address.Address arg0, ghidra.program.model.address.Address arg1, long arg2, ghidra.util.task.TaskMonitor arg3) throws ghidra.util.exception.CancelledException {
		ghidra.program.database.mem.MemoryMapDBWire.moveAddressRange(handle, arg0, arg1, arg2, arg3);
	}

	@Override
	public void moveBlock(ghidra.program.model.mem.MemoryBlock arg0, ghidra.program.model.address.Address arg1, ghidra.util.task.TaskMonitor arg2) throws ghidra.program.model.mem.MemoryBlockException, ghidra.program.model.mem.MemoryConflictException, ghidra.program.model.address.AddressOverflowException, ghidra.framework.store.LockException {
		ghidra.program.database.mem.MemoryMapDBWire.moveBlock(handle, arg0, arg1, arg2);
	}

	@Override
	public void removeBlock(ghidra.program.model.mem.MemoryBlock arg0, ghidra.util.task.TaskMonitor arg1) throws ghidra.framework.store.LockException {
		ghidra.program.database.mem.MemoryMapDBWire.removeBlock(handle, arg0, arg1);
	}

	public static void resetMemFallbackWarnings() {
		ghidra.program.database.mem.MemoryMapDBWire.resetMemFallbackWarnings();
	}

	@Override
	public void setByte(ghidra.program.model.address.Address arg0, byte arg1) throws ghidra.program.model.mem.MemoryAccessException {
		ghidra.program.database.mem.MemoryMapDBWire.setByte(handle, arg0, arg1);
	}

	@Override
	public void setBytes(ghidra.program.model.address.Address arg0, byte[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		ghidra.program.database.mem.MemoryMapDBWire.setBytes(handle, arg0, arg1);
	}

	@Override
	public void setBytes(ghidra.program.model.address.Address arg0, byte[] arg1, int arg2, int arg3) throws ghidra.program.model.mem.MemoryAccessException {
		ghidra.program.database.mem.MemoryMapDBWire.setBytes(handle, arg0, arg1, arg2, arg3);
	}

	public void setDomainObject(ghidra.program.database.ProgramDB arg0) {
		ghidra.program.database.mem.MemoryMapDBWire.setDomainObject(handle, arg0);
	}

	@Override
	public void setInt(ghidra.program.model.address.Address arg0, int arg1) throws ghidra.program.model.mem.MemoryAccessException {
		ghidra.program.database.mem.MemoryMapDBWire.setInt(handle, arg0, arg1);
	}

	@Override
	public void setInt(ghidra.program.model.address.Address arg0, int arg1, boolean arg2) throws ghidra.program.model.mem.MemoryAccessException {
		ghidra.program.database.mem.MemoryMapDBWire.setInt(handle, arg0, arg1, arg2);
	}

	public void setLanguage(ghidra.program.model.lang.Language arg0) {
		ghidra.program.database.mem.MemoryMapDBWire.setLanguage(handle, arg0);
	}

	@Override
	public void setLong(ghidra.program.model.address.Address arg0, long arg1) throws ghidra.program.model.mem.MemoryAccessException {
		ghidra.program.database.mem.MemoryMapDBWire.setLong(handle, arg0, arg1);
	}

	@Override
	public void setLong(ghidra.program.model.address.Address arg0, long arg1, boolean arg2) throws ghidra.program.model.mem.MemoryAccessException {
		ghidra.program.database.mem.MemoryMapDBWire.setLong(handle, arg0, arg1, arg2);
	}

	@Override
	public void setShort(ghidra.program.model.address.Address arg0, short arg1) throws ghidra.program.model.mem.MemoryAccessException {
		ghidra.program.database.mem.MemoryMapDBWire.setShort(handle, arg0, arg1);
	}

	@Override
	public void setShort(ghidra.program.model.address.Address arg0, short arg1, boolean arg2) throws ghidra.program.model.mem.MemoryAccessException {
		ghidra.program.database.mem.MemoryMapDBWire.setShort(handle, arg0, arg1, arg2);
	}

	@Override
	public void split(ghidra.program.model.mem.MemoryBlock arg0, ghidra.program.model.address.Address arg1) throws ghidra.program.model.mem.MemoryBlockException, ghidra.framework.store.LockException {
		ghidra.program.database.mem.MemoryMapDBWire.split(handle, arg0, arg1);
	}

	public ghidra.program.model.address.AddressSet subtract(ghidra.program.model.address.AddressSetView arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.subtract(handle, arg0);
	}

	public final java.lang.String toString() {
		return ghidra.program.database.mem.MemoryMapDBWire.toString(handle);
	}

	public ghidra.program.model.address.AddressSet union(ghidra.program.model.address.AddressSetView arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.union(handle, arg0);
	}

	public ghidra.program.model.address.AddressSet xor(ghidra.program.model.address.AddressSetView arg0) {
		return ghidra.program.database.mem.MemoryMapDBWire.xor(handle, arg0);
	}

	static void setMappedOracleForTests(boolean arg0) {
		ghidra.program.database.mem.MemoryMapDBBase.setMappedOracleForTestsBody(arg0);
	}

}
