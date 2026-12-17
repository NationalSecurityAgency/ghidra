package ghidra.program.database.mem;

import java.io.IOException;
import java.util.List;

import db.DBRecord;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;

/** M4 staging：V3 三个 protected 面成员的转交；helper 只拿句柄，不拿壳。 */
final class MemoryMapDBAdapterV3Wire {

	private MemoryMapDBAdapterV3Wire() {
	}

	static MemoryBlockDB createBlock(MemoryMapAdapterHandle handle, String name,
			Address startAddress, long length, int flags, List<SubMemoryBlock> splitBlocks)
			throws IOException {
		return handle.base()
				.createBlockBody(name, startAddress, length, flags, splitBlocks);
	}

	static MemoryBlockDB createFileBytesBlock(MemoryMapAdapterHandle handle, String name,
			Address startAddress, long length, FileBytes fileBytes, long offset, int flags)
			throws IOException, AddressOverflowException {
		return handle.base()
				.createFileBytesBlockBody(name, startAddress, length, fileBytes, offset, flags);
	}

	static void updateSubBlockRecord(MemoryMapAdapterHandle handle, DBRecord record)
			throws IOException {
		handle.base().updateSubBlockRecordBody(record);
	}
}
