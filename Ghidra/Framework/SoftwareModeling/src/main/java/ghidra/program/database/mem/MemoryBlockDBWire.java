package ghidra.program.database.mem;

/**
 * Mode B 的 wire 落点（手写）：每个方法只做一次转交，把 {@link MemoryBlockHandle} 里的
 * Base 引用与入参送给对应的 {@code *Body}。
 *
 * <p>helper 只接受句柄，不接受 {@code MemoryBlockDB}；它调用的都是 Base 的包可见
 * {@code *Body}，这些名字与壳的清单成员不同名同描述符（C1），也不会回调壳，因此没有
 * wire 回调环。
 */
final class MemoryBlockDBWire {

	private MemoryBlockDBWire() {
	}

	static int compareTo(MemoryBlockHandle handle, ghidra.program.model.mem.MemoryBlock arg0) {
		return handle.base().compareToBody(arg0);
	}

	static boolean contains(MemoryBlockHandle handle, ghidra.program.model.address.Address arg0) {
		return handle.base().containsBody(arg0);
	}

	static ghidra.program.model.address.AddressRange getAddressRange(MemoryBlockHandle handle) {
		return handle.base().getAddressRangeBody();
	}

	static long getBlockOffset(MemoryBlockHandle handle, ghidra.program.model.address.Address arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getBlockOffsetBody(arg0);
	}

	static byte getByte(MemoryBlockHandle handle, long arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getByteBody(arg0);
	}

	static byte getByte(MemoryBlockHandle handle, ghidra.program.model.address.Address arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getByteBody(arg0);
	}

	static int getBytes(MemoryBlockHandle handle, long arg0, byte[] arg1, int arg2, int arg3) throws java.lang.IndexOutOfBoundsException, ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getBytesBody(arg0, arg1, arg2, arg3);
	}

	static int getBytes(MemoryBlockHandle handle, ghidra.program.model.address.Address arg0, byte[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getBytesBody(arg0, arg1);
	}

	static int getBytes(MemoryBlockHandle handle, ghidra.program.model.address.Address arg0, byte[] arg1, int arg2, int arg3) throws java.lang.IndexOutOfBoundsException, ghidra.program.model.mem.MemoryAccessException {
		return handle.base().getBytesBody(arg0, arg1, arg2, arg3);
	}

	static java.lang.String getComment(MemoryBlockHandle handle) {
		return handle.base().getCommentBody();
	}

	static java.io.InputStream getData(MemoryBlockHandle handle) {
		return handle.base().getDataBody();
	}

	static ghidra.program.model.address.Address getEnd(MemoryBlockHandle handle) {
		return handle.base().getEndBody();
	}

	static int getFlags(MemoryBlockHandle handle) {
		return handle.base().getFlagsBody();
	}

	static java.lang.String getName(MemoryBlockHandle handle) {
		return handle.base().getNameBody();
	}

	static long getSize(MemoryBlockHandle handle) {
		return handle.base().getSizeBody();
	}

	static java.math.BigInteger getSizeAsBigInteger(MemoryBlockHandle handle) {
		return handle.base().getSizeAsBigIntegerBody();
	}

	static java.util.List getSourceInfos(MemoryBlockHandle handle) {
		return handle.base().getSourceInfosBody();
	}

	static java.lang.String getSourceName(MemoryBlockHandle handle) {
		return handle.base().getSourceNameBody();
	}

	static ghidra.program.model.address.Address getStart(MemoryBlockHandle handle) {
		return handle.base().getStartBody();
	}

	static ghidra.program.model.mem.MemoryBlockType getType(MemoryBlockHandle handle) {
		return handle.base().getTypeBody();
	}

	static void invalidate(MemoryBlockHandle handle) {
		handle.base().invalidateBody();
	}

	static boolean isArtificial(MemoryBlockHandle handle) {
		return handle.base().isArtificialBody();
	}

	static boolean isExecute(MemoryBlockHandle handle) {
		return handle.base().isExecuteBody();
	}

	static boolean isInitialized(MemoryBlockHandle handle) {
		return handle.base().isInitializedBody();
	}

	static boolean isLoaded(MemoryBlockHandle handle) {
		return handle.base().isLoadedBody();
	}

	static boolean isMapped(MemoryBlockHandle handle) {
		return handle.base().isMappedBody();
	}

	static boolean isOverlay(MemoryBlockHandle handle) {
		return handle.base().isOverlayBody();
	}

	static boolean isRead(MemoryBlockHandle handle) {
		return handle.base().isReadBody();
	}

	static boolean isVolatile(MemoryBlockHandle handle) {
		return handle.base().isVolatileBody();
	}

	static boolean isWrite(MemoryBlockHandle handle) {
		return handle.base().isWriteBody();
	}

	static void putByte(MemoryBlockHandle handle, ghidra.program.model.address.Address arg0, byte arg1) throws ghidra.program.model.mem.MemoryAccessException {
		handle.base().putByteBody(arg0, arg1);
	}

	static int putBytes(MemoryBlockHandle handle, ghidra.program.model.address.Address arg0, byte[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return handle.base().putBytesBody(arg0, arg1);
	}

	static int putBytes(MemoryBlockHandle handle, ghidra.program.model.address.Address arg0, byte[] arg1, int arg2, int arg3) throws java.lang.IndexOutOfBoundsException, ghidra.program.model.mem.MemoryAccessException {
		return handle.base().putBytesBody(arg0, arg1, arg2, arg3);
	}

	static void setArtificial(MemoryBlockHandle handle, boolean arg0) {
		handle.base().setArtificialBody(arg0);
	}

	static void setComment(MemoryBlockHandle handle, java.lang.String arg0) {
		handle.base().setCommentBody(arg0);
	}

	static void setExecute(MemoryBlockHandle handle, boolean arg0) {
		handle.base().setExecuteBody(arg0);
	}

	static void setName(MemoryBlockHandle handle, java.lang.String arg0) throws ghidra.framework.store.LockException {
		handle.base().setNameBody(arg0);
	}

	static void setPermissions(MemoryBlockHandle handle, boolean arg0, boolean arg1, boolean arg2) {
		handle.base().setPermissionsBody(arg0, arg1, arg2);
	}

	static void setRead(MemoryBlockHandle handle, boolean arg0) {
		handle.base().setReadBody(arg0);
	}

	static void setSourceName(MemoryBlockHandle handle, java.lang.String arg0) {
		handle.base().setSourceNameBody(arg0);
	}

	static void setVolatile(MemoryBlockHandle handle, boolean arg0) {
		handle.base().setVolatileBody(arg0);
	}

	static void setWrite(MemoryBlockHandle handle, boolean arg0) {
		handle.base().setWriteBody(arg0);
	}

	static java.lang.String toString(MemoryBlockHandle handle) {
		return handle.base().toStringBody();
	}
}
