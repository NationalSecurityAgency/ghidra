// LS-1 D4 evidence workload: deterministic memory-slice mutations, then save.
//
// The same public-API sequence runs against whichever ghidra.db.nativeMem.enabled
// value the caller pinned, so an off/on pair of headless runs can be compared
// file by file (`*.gbf`/`*.prp`/`*~index*` SHA-256 + first differing offset);
// see docs/programdb/tools/run-ls1-d4-bytecompare.ps1. Nothing here changes any
// product default: the switch is the caller's one variable, exactly as in
// run-l1-mem-slice.ps1. All addresses/names are derived from the imported
// program's own blocks so the identical sequence is valid on any corpus.
//
// Determinism discipline (why these steps and no others):
//   * resolved via the first initialized, writable, non-overlay block of the
//     import — the same block in both legs, because both legs import the same
//     corpus with the same loader (`-noanalysis`).
//   * split at start+0x1000, then join the two halves back: exercises U4
//     plan/commit without leaving the split in the saved database.
//   * putBytes of a 64-byte fixed pattern at start+0x20 (U5 layered write path;
//     the pattern avoids 0x00 so the write is not mistaken for the original).
//   * createUninitializedBlock "d4_gap" at the first 0x1000-aligned gap of at
//     least 0x800 bytes after the largest block end, if such a gap exists
//     (U1 block-row add). The name is fixed; the address is the first gap, the
//     same in both legs because the imported layout is identical.
//   * NO timestamps, NO random ids, NO setComment on listing data: the only
//     wall-clock values a save can embed are the `.prp` FILE_ID and the
//     `~index*` records, which the runner reports separately instead of
//     normalizing away silently (see d4/CONTRACT.md).
//
// Marker lines all start with MEMD4_ so they survive in the headless logs:
//   MEMD4_SWITCH nativeMem=<true|false> onMap=<true|false>
//   MEMD4_OP <step> <detail...>
//   MEMD4_DONE blocks=<n> bytesChanged=<n>
// A step that throws aborts the script (headless reports REPORT SCRIPT ERROR and
// the runner treats the leg as failed); nothing is swallowed.
//
// @category ProgramDB / Validation

import java.util.Arrays;

import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.MemoryMapDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

public class MemD4Workload extends GhidraScript {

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

		int tx = currentProgram.startTransaction("LS-1 D4 memory workload");
		boolean committed = false;
		try {
			// -- U4: split at +0x1000, join back -----------------------------------
			Address splitAddr = s.add(0x1000);
			mem.split(target, splitAddr);
			MemoryBlock second = mem.getBlock(splitAddr);
			if (second == null) {
				throw new IllegalStateException("split produced no block at " + splitAddr);
			}
			println("MEMD4_OP split at=+" + Long.toHexString(splitAddr.getOffset() - s.getOffset()) +
				" second=" + second.getName() + " size=0x" +
				Long.toHexString(second.getSize()) +
				" fileBytes=" + hasFileBytes(second));
			MemoryBlock joined = mem.join(target, second);
			println("MEMD4_OP join name=" + joined.getName() + " size=0x" +
				Long.toHexString(joined.getSize()));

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
		currentProgram.save("LS-1 D4 memory workload", monitor);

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
