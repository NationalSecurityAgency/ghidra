// LS-1 D4 second-corpus workload (post-C2b reduced variant of MemD4Workload.java).
//
// Why a reduced variant: after C2b the product shell installs no Java structure
// oracle (MemoryMapDB.requireStructureOracle() throws
// "T1: native structure runtime is unavailable and no Java oracle is installed"
// when the switch is off). So the switch-off leg can no longer execute the U4
// split/join steps of MemD4Workload.java. This script keeps the SAME public-API
// sequence on both legs and drops only those structure steps:
//   * putBytes of a 64-byte fixed pattern at start+0x20 of the first initialized,
//     writable, non-overlay block of >= 0x2000 bytes (U5 layered write; on
//     notepad++.exe that block is .data and is FileBytes-backed, so the write
//     really exercises the FileBytes layered chain in both legs);
//   * createUninitializedBlock "d4_gap" at the first 0x1000-aligned address >=
//     max block end, size 0x800 (U1 block-row add; allowed with the switch off).
// The U4 split/join coverage stays at the test level (MemoryMapStructureNativeTest
// and the C2/C5 oracle comparisons); the switch-off "explicit failure" for the
// structure entry points is itself verified in the C2f evidence.
//
// Marker lines all start with MEMD4_ (same as MemD4Workload.java), so
// run-ls1-d4-bytecompare.ps1's checks still apply:
//   MEMD4_SWITCH nativeMem=<true|false> onMap=<true|false>
//   MEMD4_OP <step> <detail...>
//   MEMD4_DONE blocks=<n> bytesChanged=<n>
//
// @category ProgramDB / Validation

import java.util.Arrays;

import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.MemoryMapDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

public class MemD4ReducedWorkload extends GhidraScript {

	@Override
	public void run() throws Exception {
		Memory mem = currentProgram.getMemory();
		boolean switchProp = Boolean.parseBoolean(
			System.getProperty("ghidra.db.nativeMem.enabled", "false"));
		boolean onMap = (mem instanceof MemoryMapDB) &&
			((MemoryMapDB) mem).isNativeMemoryRuntimeActive();
		println("MEMD4_SWITCH nativeMem=" + switchProp + " onMap=" + onMap);

		// First initialized, writable, non-overlay block with >= 0x2000 bytes.
		MemoryBlock target = null;
		for (MemoryBlock b : mem.getBlocks()) {
			if (b.isInitialized() && b.isWrite() && !b.isOverlay() && b.getSize() >= 0x2000) {
				target = b;
				break;
			}
		}
		if (target == null) {
			throw new IllegalStateException("no initialized writable non-overlay block >= 0x2000");
		}
		Address s = target.getStart();
		println("MEMD4_OP target name=" + target.getName() + " start=" + s +
			" size=0x" + Long.toHexString(target.getSize()) +
			" fileBytes=" + hasFileBytes(target));

		int tx = currentProgram.startTransaction("LS-1 D4 reduced memory workload");
		boolean committed = false;
		try {
			// -- U4 split/join intentionally dropped: post-C2b switch-off has no Java structure oracle
			MemoryBlock joined = target;
			println("MEMD4_OP split/join skipped (C2b: no product Java structure oracle)");

			// -- U5: layered write, 64 bytes at +0x20 ------------------------------
			byte[] pattern = new byte[64];
			for (int i = 0; i < pattern.length; i++) {
				pattern[i] = (byte) (0xA0 + (i & 0x0F));
			}
			Address w = joined.getStart().add(0x20);
			int written = joined.putBytes(w, pattern);
			byte[] readBack = new byte[64];
			int read = joined.getBytes(w, readBack);
			if (written != 64 || read != 64 || !Arrays.equals(pattern, readBack)) {
				throw new IllegalStateException("putBytes/readback mismatch written=" + written +
					" read=" + read);
			}
			println("MEMD4_OP putBytes bytes=64 at=+" +
				Long.toHexString(w.getOffset() - joined.getStart().getOffset()) +
				" readback=ok");

			// -- U1: add an uninitialized block in the first aligned gap ----------
			long end = 0;
			for (MemoryBlock b : mem.getBlocks()) {
				long e = b.getEnd() == null ? b.getStart().getOffset() :
					b.getEnd().getOffset() + 1;
				if (e > end) {
					end = e;
				}
			}
			long gapStart = (end + 0xFFF) & ~0xFFFL;
			Address gapAddr = currentProgram.getAddressFactory().getDefaultAddressSpace()
				.getAddress(gapStart);
			MemoryBlock created = mem.createUninitializedBlock("d4_gap", gapAddr, 0x800, false);
			println("MEMD4_OP createUninitializedBlock name=" + created.getName() +
				" start=" + created.getStart() + " size=0x" +
				Long.toHexString(created.getSize()) + " init=" + created.isInitialized());
			committed = true;
		}
		finally {
			currentProgram.endTransaction(tx, committed);
		}

		// GhidraScript holds its own transaction open around run(); end it before save
		// (same pattern as CodeCrossOpenMutate.java).
		end(true);
		currentProgram.save("LS-1 D4 reduced memory workload", monitor);

		long blocks = mem.getBlocks().length;
		println("MEMD4_DONE blocks=" + blocks + " bytesChanged=64");
		println("MEMD4_FILEBYTES " + hasAnyFileBytes(mem));
	}

	private static boolean hasFileBytes(MemoryBlock block) {
		for (MemoryBlockSourceInfo info : block.getSourceInfos()) {
			if (info.getFileBytes().isPresent()) {
				return true;
			}
		}
		return false;
	}

	private static boolean hasAnyFileBytes(Memory mem) {
		for (MemoryBlock b : mem.getBlocks()) {
			if (hasFileBytes(b)) {
				return true;
			}
		}
		return false;
	}
}
