// 生成物，禁止手改。来源：ghidra.proxy.manifest/1 sha256=f09cedafb0a6a75417bd8d7c3127673a7add830c74afb6876c0f9156e529e5da
// proxygen six-tuple: manifest=f09cedafb0a6a75417bd8d7c3127673a7add830c74afb6876c0f9156e529e5da plan=44b3f901e90eaceb9b2415194c7cd4ec8f65765601f549bb9e843028c5d67657 type-map=62f5965f7119d2f3562197bcab51afeb55221b7de68de276469bee05b10e9d79 templates=ec20357328815e85890aa97c1bbd1cea1657f3b23f65a10427a16c003b40512a generator=proxygen/1.0.0 jdk=25
// class=ghidra.program.database.mem.MemoryBlockDB mode=proxy base=ghidra.program.database.mem.MemoryBlockDBBase helper=ghidra.program.database.mem.MemoryBlockDBWire
package ghidra.program.database.mem;

public class MemoryBlockDB extends ghidra.program.database.mem.MemoryBlockDBBase implements ghidra.program.model.mem.MemoryBlock {

	protected ghidra.program.database.mem.MemoryMapDB memMap;

	protected db.DBRecord record;

	MemoryBlockDB(ghidra.program.database.mem.MemoryMapDBAdapter adapter, db.DBRecord record, java.util.List subBlocks) {
		super(adapter, record, subBlocks);
	}

	public int compareTo(ghidra.program.model.mem.MemoryBlock arg0) {
		return ghidra.program.database.mem.MemoryBlockDBWire.compareTo(handle, arg0);
	}

	@Override
	public boolean contains(ghidra.program.model.address.Address arg0) {
		return ghidra.program.database.mem.MemoryBlockDBWire.contains(handle, arg0);
	}

	@Override
	public ghidra.program.model.address.AddressRange getAddressRange() {
		return ghidra.program.database.mem.MemoryBlockDBWire.getAddressRange(handle);
	}

	protected long getBlockOffset(ghidra.program.model.address.Address arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryBlockDBWire.getBlockOffset(handle, arg0);
	}

	public byte getByte(long arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryBlockDBWire.getByte(handle, arg0);
	}

	@Override
	public byte getByte(ghidra.program.model.address.Address arg0) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryBlockDBWire.getByte(handle, arg0);
	}

	public int getBytes(long arg0, byte[] arg1, int arg2, int arg3) throws java.lang.IndexOutOfBoundsException, ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryBlockDBWire.getBytes(handle, arg0, arg1, arg2, arg3);
	}

	@Override
	public int getBytes(ghidra.program.model.address.Address arg0, byte[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryBlockDBWire.getBytes(handle, arg0, arg1);
	}

	@Override
	public int getBytes(ghidra.program.model.address.Address arg0, byte[] arg1, int arg2, int arg3) throws java.lang.IndexOutOfBoundsException, ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryBlockDBWire.getBytes(handle, arg0, arg1, arg2, arg3);
	}

	@Override
	public java.lang.String getComment() {
		return ghidra.program.database.mem.MemoryBlockDBWire.getComment(handle);
	}

	@Override
	public java.io.InputStream getData() {
		return ghidra.program.database.mem.MemoryBlockDBWire.getData(handle);
	}

	@Override
	public ghidra.program.model.address.Address getEnd() {
		return ghidra.program.database.mem.MemoryBlockDBWire.getEnd(handle);
	}

	@Override
	public int getFlags() {
		return ghidra.program.database.mem.MemoryBlockDBWire.getFlags(handle);
	}

	@Override
	public java.lang.String getName() {
		return ghidra.program.database.mem.MemoryBlockDBWire.getName(handle);
	}

	@Override
	public long getSize() {
		return ghidra.program.database.mem.MemoryBlockDBWire.getSize(handle);
	}

	@Override
	public java.math.BigInteger getSizeAsBigInteger() {
		return ghidra.program.database.mem.MemoryBlockDBWire.getSizeAsBigInteger(handle);
	}

	@Override
	public java.util.List<ghidra.program.model.mem.MemoryBlockSourceInfo> getSourceInfos() {
		return ghidra.program.database.mem.MemoryBlockDBWire.getSourceInfos(handle);
	}

	@Override
	public java.lang.String getSourceName() {
		return ghidra.program.database.mem.MemoryBlockDBWire.getSourceName(handle);
	}

	@Override
	public ghidra.program.model.address.Address getStart() {
		return ghidra.program.database.mem.MemoryBlockDBWire.getStart(handle);
	}

	@Override
	public ghidra.program.model.mem.MemoryBlockType getType() {
		return ghidra.program.database.mem.MemoryBlockDBWire.getType(handle);
	}

	public void invalidate() {
		ghidra.program.database.mem.MemoryBlockDBWire.invalidate(handle);
	}

	@Override
	public boolean isArtificial() {
		return ghidra.program.database.mem.MemoryBlockDBWire.isArtificial(handle);
	}

	@Override
	public boolean isExecute() {
		return ghidra.program.database.mem.MemoryBlockDBWire.isExecute(handle);
	}

	@Override
	public boolean isInitialized() {
		return ghidra.program.database.mem.MemoryBlockDBWire.isInitialized(handle);
	}

	@Override
	public boolean isLoaded() {
		return ghidra.program.database.mem.MemoryBlockDBWire.isLoaded(handle);
	}

	@Override
	public boolean isMapped() {
		return ghidra.program.database.mem.MemoryBlockDBWire.isMapped(handle);
	}

	@Override
	public boolean isOverlay() {
		return ghidra.program.database.mem.MemoryBlockDBWire.isOverlay(handle);
	}

	@Override
	public boolean isRead() {
		return ghidra.program.database.mem.MemoryBlockDBWire.isRead(handle);
	}

	@Override
	public boolean isVolatile() {
		return ghidra.program.database.mem.MemoryBlockDBWire.isVolatile(handle);
	}

	@Override
	public boolean isWrite() {
		return ghidra.program.database.mem.MemoryBlockDBWire.isWrite(handle);
	}

	@Override
	public void putByte(ghidra.program.model.address.Address arg0, byte arg1) throws ghidra.program.model.mem.MemoryAccessException {
		ghidra.program.database.mem.MemoryBlockDBWire.putByte(handle, arg0, arg1);
	}

	@Override
	public int putBytes(ghidra.program.model.address.Address arg0, byte[] arg1) throws ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryBlockDBWire.putBytes(handle, arg0, arg1);
	}

	@Override
	public int putBytes(ghidra.program.model.address.Address arg0, byte[] arg1, int arg2, int arg3) throws java.lang.IndexOutOfBoundsException, ghidra.program.model.mem.MemoryAccessException {
		return ghidra.program.database.mem.MemoryBlockDBWire.putBytes(handle, arg0, arg1, arg2, arg3);
	}

	@Override
	public void setArtificial(boolean arg0) {
		ghidra.program.database.mem.MemoryBlockDBWire.setArtificial(handle, arg0);
	}

	@Override
	public void setComment(java.lang.String arg0) {
		ghidra.program.database.mem.MemoryBlockDBWire.setComment(handle, arg0);
	}

	@Override
	public void setExecute(boolean arg0) {
		ghidra.program.database.mem.MemoryBlockDBWire.setExecute(handle, arg0);
	}

	@Override
	public void setName(java.lang.String arg0) throws ghidra.framework.store.LockException {
		ghidra.program.database.mem.MemoryBlockDBWire.setName(handle, arg0);
	}

	@Override
	public void setPermissions(boolean arg0, boolean arg1, boolean arg2) {
		ghidra.program.database.mem.MemoryBlockDBWire.setPermissions(handle, arg0, arg1, arg2);
	}

	@Override
	public void setRead(boolean arg0) {
		ghidra.program.database.mem.MemoryBlockDBWire.setRead(handle, arg0);
	}

	@Override
	public void setSourceName(java.lang.String arg0) {
		ghidra.program.database.mem.MemoryBlockDBWire.setSourceName(handle, arg0);
	}

	@Override
	public void setVolatile(boolean arg0) {
		ghidra.program.database.mem.MemoryBlockDBWire.setVolatile(handle, arg0);
	}

	@Override
	public void setWrite(boolean arg0) {
		ghidra.program.database.mem.MemoryBlockDBWire.setWrite(handle, arg0);
	}

	public java.lang.String toString() {
		return ghidra.program.database.mem.MemoryBlockDBWire.toString(handle);
	}

}
