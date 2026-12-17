// 生成物，禁止手改。来源：ghidra.proxy.manifest/1 sha256=f09cedafb0a6a75417bd8d7c3127673a7add830c74afb6876c0f9156e529e5da
// proxygen six-tuple: manifest=f09cedafb0a6a75417bd8d7c3127673a7add830c74afb6876c0f9156e529e5da plan=44b3f901e90eaceb9b2415194c7cd4ec8f65765601f549bb9e843028c5d67657 type-map=62f5965f7119d2f3562197bcab51afeb55221b7de68de276469bee05b10e9d79 templates=ec20357328815e85890aa97c1bbd1cea1657f3b23f65a10427a16c003b40512a generator=proxygen/1.0.0 jdk=25
// class=ghidra.program.database.mem.MemoryMapDBAdapterV3 mode=proxy base=ghidra.program.database.mem.MemoryMapDBAdapterV3Base helper=ghidra.program.database.mem.MemoryMapDBAdapterV3Wire
package ghidra.program.database.mem;

public class MemoryMapDBAdapterV3 extends ghidra.program.database.mem.MemoryMapDBAdapterV3Base {

	public MemoryMapDBAdapterV3(db.DBHandle dbHandle, ghidra.program.database.mem.MemoryMapDB memMap, long maxSubBlockSize, boolean create) throws ghidra.util.exception.VersionException, java.io.IOException {
		super(dbHandle, memMap, maxSubBlockSize, create);
	}

	protected ghidra.program.database.mem.MemoryBlockDB createBlock(java.lang.String arg0, ghidra.program.model.address.Address arg1, long arg2, int arg3, java.util.List<ghidra.program.database.mem.SubMemoryBlock> arg4) throws java.io.IOException {
		return ghidra.program.database.mem.MemoryMapDBAdapterV3Wire.createBlock(handle, arg0, arg1, arg2, arg3, arg4);
	}

	protected ghidra.program.database.mem.MemoryBlockDB createFileBytesBlock(java.lang.String arg0, ghidra.program.model.address.Address arg1, long arg2, ghidra.program.database.mem.FileBytes arg3, long arg4, int arg5) throws java.io.IOException, ghidra.program.model.address.AddressOverflowException {
		return ghidra.program.database.mem.MemoryMapDBAdapterV3Wire.createFileBytesBlock(handle, arg0, arg1, arg2, arg3, arg4, arg5);
	}

	protected void updateSubBlockRecord(db.DBRecord arg0) throws java.io.IOException {
		ghidra.program.database.mem.MemoryMapDBAdapterV3Wire.updateSubBlockRecord(handle, arg0);
	}

}
