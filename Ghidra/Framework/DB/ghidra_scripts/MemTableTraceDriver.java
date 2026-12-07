// Deterministic row-operation driver for the storage trace.
//
// The import workload is not row-deterministic: two runs of the very same engine differ in
// a few thousand events (0.2 %) because the loader interleaves its work differently, so raw
// trace equality cannot be required of it.  This driver performs a fixed sequence of memory
// table operations instead - create, write, rename, comment, split, remove, and a rolled
// back transaction - so that the same sequence run under the Java engine and under the
// kernel must produce identical trace files if the two engines agree at row level.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

public class MemTableTraceDriver extends GhidraScript {

	private static final long BASE = 0x10000000L;
	private static final long SECOND = 0x10010000L;
	private static final long THIRD = 0x10020000L;

	@Override
	public void run() throws Exception {
		// start a fresh trace file: everything before this point is the import, which is not
		// row-deterministic and is deliberately not part of the comparison
		db.TraceSink.close();

		Memory memory = currentProgram.getMemory();
		Address baseAddress = address(BASE);

		int id = currentProgram.startTransaction("trace driver");
		boolean commit = false;
		try {
			MemoryBlock block = memory.createInitializedBlock("TRACE_A", baseAddress, 4096,
				(byte) 0x5a, monitor, false);
			block.putBytes(address(BASE + 0x10), new byte[] { 1, 2, 3, 4 });
			block.putByte(address(BASE + 0x20), (byte) 0x77);
			block.setName("TRACE_A1");
			block.setComment("trace driver block");

			MemoryBlock second = memory.createInitializedBlock("TRACE_B", address(SECOND), 1024,
				(byte) 0x11, monitor, false);
			second.setName("TRACE_B1");

			memory.split(block, address(BASE + 0x800));

			byte[] readBack = new byte[8];
			memory.getBytes(address(BASE + 0x10), readBack);

			memory.removeBlock(second, monitor);
			commit = true;
		}
		finally {
			currentProgram.endTransaction(id, commit);
		}

		int rollback = currentProgram.startTransaction("trace driver rollback");
		try {
			memory.createInitializedBlock("TRACE_C", address(THIRD), 512, (byte) 0x22, monitor,
				false);
		}
		finally {
			currentProgram.endTransaction(rollback, false);
		}
	}

	private Address address(long offset) {
		return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}
}