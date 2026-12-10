// Deterministic code-table mutation workload, then digests of the code tables.
//
// Why this exists: `LS-2` code-M2 must prove that routing the Instructions / Data /
// Comments writes through the kernel leaves the program unchanged. The only judgeable
// form of that claim is the `-noanalysis` baseline (design `l2-slice-code.md` §4.2):
// full analysis is order-sensitive (ON deviated in 2 of 8 runs), and whole-file byte
// equality is permanently retired by DA27 (the same engine differs from itself by
// 27,387 bytes across runs).
//
// The same public-API sequence runs against whichever storage engine the JVM started
// with, so two runs (native on / off) can be compared line by line. Nothing is saved:
// headless does not persist a script's program changes (a script-side `save` throws
// ReadOnlyException), so the digest is computed in memory right after the mutations.
//
// What is digested, and why in this form:
//   * `Instructions` / `Data` — semantic listing view: (address, mnemonic or type name,
//     length, value bytes). The raw rows are NOT compared because both tables carry a
//     record key into `Prototypes` / `Data Type Manager`, and the engine choice changes
//     that key-to-name mapping (DA86: 73/131 keys differed on shell32 while all 1,218
//     resolved type names matched). Comparing keys would produce a stable false red.
//   * `Comments` — raw table rows, all five columns. The columns are plain strings with
//     no key references, so byte equality is meaningful here.
//   * row counts for both forms, so a silent row loss can not hide behind a matching hash.
//
//@category Storage
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;

import java.util.ArrayList;
import java.util.List;

import db.DBHandle;
import db.DBRecord;
import db.RecordIterator;
import db.Table;

public class CodeMutationDriver extends GhidraScript {

	@Override
	public void run() throws Exception {
		Program program = currentProgram;
		Listing listing = program.getListing();

		Address codeBase = firstExecutableStart(program).add(0x100);
		Address dataBase = codeBase.add(0x200);
		Address d1 = dataBase;
		Address d2 = dataBase.add(0x10);
		Address d3 = dataBase.add(0x20);

		// x86 instructions are variable length (up to 15 bytes), so a fixed stride can land
		// inside the previous instruction and yield an offcut (null). The first three
		// instructions are therefore placed back to back using their real lengths; the
		// fourth is the one that gets deleted, parked well clear of them.
		Address i1 = codeBase;
		Address i2 = null;
		Address i3 = null;
		Address iDel = null;

		int txn = program.startTransaction("code mutation workload");
		boolean commit = false;
		try {
			// The loader may already own these addresses; clear first so the workload below
			// is the only thing that decides what lives here.
			listing.clearCodeUnits(codeBase, dataBase.add(0x80), false);

			// --- instructions: create three, delete a fourth -------------------------
			disassembleAt(i1);
			Instruction made1 = listing.getInstructionAt(i1);
			if (made1 == null) {
				throw new IllegalStateException("no instruction at " + i1);
			}

			i2 = i1.add(made1.getLength());
			disassembleAt(i2);
			Instruction made2 = listing.getInstructionAt(i2);
			if (made2 == null) {
				throw new IllegalStateException("no instruction at " + i2);
			}

			i3 = i2.add(made2.getLength());
			disassembleAt(i3);
			if (listing.getInstructionAt(i3) == null) {
				throw new IllegalStateException("no instruction at " + i3);
			}

			iDel = i3.add(0x40);
			disassembleAt(iDel);
			boolean delMade = listing.getInstructionAt(iDel) != null;
			listing.clearCodeUnits(iDel, iDel, false);
			boolean delGone = listing.getInstructionAt(iDel) == null;

			// --- data: create three, delete one -------------------------------------
			createTypedData(d1, new ByteDataType());
			createTypedData(d2, new WordDataType());
			createTypedData(d3, new DWordDataType());

			listing.clearCodeUnits(d3, d3, false);

			// --- comments: all five types, then one update and one clear -------------
			listing.setComment(i1, CommentType.EOL, "CODEMUT eol");
			listing.setComment(i1, CommentType.PRE, "CODEMUT pre");
			listing.setComment(i1, CommentType.POST, "CODEMUT post");
			listing.setComment(i1, CommentType.PLATE, "CODEMUT plate");
			listing.setComment(i1, CommentType.REPEATABLE, "CODEMUT repeatable");
			listing.setComment(i1, CommentType.EOL, "CODEMUT eol-updated");
			listing.setComment(i1, CommentType.POST, null);

			// In-transaction readback: the writes must be visible before the commit.
			check("instr1", listing.getInstructionAt(i1) != null);
			check("instr2", listing.getInstructionAt(i2) != null);
			check("instr3", listing.getInstructionAt(i3) != null);
			check("instr-deleted-made", delMade);
			check("instr-deleted", delGone);
			check("data1", listing.getDefinedDataAt(d1) != null);
			check("data2", listing.getDefinedDataAt(d2) != null);
			check("data3-created-then-deleted", listing.getDefinedDataAt(d3) == null);

			commit = true;
		}
		finally {
			program.endTransaction(txn, commit);
		}

		// A rolled-back write must leave nothing behind. Headless is known not to honour
		// script-side rollback (design/l2-slice-symbol-design.md §9.9), so this is reported
		// rather than asserted; the two engines must merely agree on it.
		Address cRollback = i1.add(0x60);
		int txn2 = program.startTransaction("rolled back comment");
		try {
			listing.setComment(cRollback, CommentType.EOL, "CODEMUT rolled back");
		}
		finally {
			program.endTransaction(txn2, false);
		}

		// --- readback after commit ------------------------------------------------
		println("READBACK i1=" + i1 + " i2=" + i2 + " i3=" + i3
				+ " instr1=" + (listing.getInstructionAt(i1) != null)
				+ " instr2=" + (listing.getInstructionAt(i2) != null)
				+ " instr3=" + (listing.getInstructionAt(i3) != null)
				+ " instrDeleted=" + (listing.getInstructionAt(iDel) == null)
				+ " data1=" + (listing.getDefinedDataAt(d1) != null)
				+ " data2=" + (listing.getDefinedDataAt(d2) != null)
				+ " data3=" + (listing.getDefinedDataAt(d3) != null)
				+ " eol=" + quote(listing.getComment(CommentType.EOL, i1))
				+ " pre=" + quote(listing.getComment(CommentType.PRE, i1))
				+ " post=" + quote(listing.getComment(CommentType.POST, i1))
				+ " plate=" + quote(listing.getComment(CommentType.PLATE, i1))
				+ " repeatable=" + quote(listing.getComment(CommentType.REPEATABLE, i1))
				+ " rolledBack=" + quote(listing.getComment(CommentType.EOL, cRollback)));

		// Post-commit expectations. These are the guard against a false green: an engine
		// that silently dropped every write would produce two matching digests of an
		// untouched program, which must not be able to pass.
		check("commit-instr1", listing.getInstructionAt(i1) != null);
		check("commit-instr2", listing.getInstructionAt(i2) != null);
		check("commit-instr3", listing.getInstructionAt(i3) != null);
		check("commit-instr-deleted", listing.getInstructionAt(iDel) == null);
		check("commit-data1", listing.getDefinedDataAt(d1) != null);
		check("commit-data2", listing.getDefinedDataAt(d2) != null);
		check("commit-data3-deleted", listing.getDefinedDataAt(d3) == null);
		check("commit-eol", "CODEMUT eol-updated".equals(
			listing.getComment(CommentType.EOL, i1)));
		check("commit-post-cleared", listing.getComment(CommentType.POST, i1) == null);
		check("commit-plate", "CODEMUT plate".equals(
			listing.getComment(CommentType.PLATE, i1)));

		dumpInstructions(listing);
		dumpData(listing);
		dumpComments(program);
		dumpCounters(program);
	}

	// A matching digest pair is only meaningful if the two legs actually took different
	// code paths. These counters are the proof: the ON leg must show native reads, and the
	// OFF leg must show zero of them. Without this line the whole comparison is vacuous
	// (the same false green that hid the build-id mismatch on 2026-12-10).
	private void dumpCounters(Program program) throws Exception {
		Object codeMgr = program.getClass().getMethod("getCodeManager").invoke(program);
		Class<?> c = codeMgr.getClass();
		println("COUNTERS javaPoints=" + c.getMethod("getJavaPointReads").invoke(codeMgr)
				+ " javaIterations=" + c.getMethod("getJavaIterationReads").invoke(codeMgr)
				+ " nativePoints=" + c.getMethod("getNativePointReads").invoke(codeMgr)
				+ " nativeBatches=" + c.getMethod("getNativeIterationBatches").invoke(codeMgr)
				+ " nativeRows=" + c.getMethod("getNativeIterationRows").invoke(codeMgr));
	}

	private void disassembleAt(Address a) {
		DisassembleCommand cmd = new DisassembleCommand(a, null, false);
		cmd.applyTo(currentProgram, monitor);
	}

	private void createTypedData(Address a, DataType type) throws Exception {
		DataType resolved = currentProgram.getDataTypeManager()
				.resolve(type, DataTypeConflictHandler.DEFAULT_HANDLER);
		currentProgram.getListing().createData(a, resolved);
	}

	private void dumpInstructions(Listing listing) throws Exception {
		List<String> rows = new ArrayList<>();
		for (InstructionIterator it = listing.getInstructions(true); it.hasNext();) {
			Instruction ins = it.next();
			rows.add(ins.getAddress() + "\t" + ins.getMnemonicString() + "\t" + ins.getLength()
					+ "\t" + hex(ins.getBytes()));
		}
		println("DIGEST Instructions rows=" + rows.size() + " fnv=" + fnv(rows));
	}

	private void dumpData(Listing listing) throws Exception {
		List<String> rows = new ArrayList<>();
		for (DataIterator it = listing.getDefinedData(true); it.hasNext();) {
			Data d = it.next();
			rows.add(d.getAddress() + "\t" + d.getDataType().getName() + "\t" + d.getLength()
					+ "\t" + hex(d.getBytes()));
		}
		println("DIGEST Data rows=" + rows.size() + " fnv=" + fnv(rows));
	}

	private void dumpComments(Program program) throws Exception {
		Object handle = program.getClass().getMethod("getDBHandle").invoke(program);
		Table table = ((DBHandle) handle).getTable("Comments");
		if (table == null) {
			println("DIGEST Comments missing");
			return;
		}
		List<String> rows = new ArrayList<>();
		int columns = table.getSchema().getFieldCount();
		for (RecordIterator it = table.iterator(); it.hasNext();) {
			DBRecord rec = it.next();
			StringBuilder sb = new StringBuilder();
			sb.append(rec.getKey()).append('\t');
			for (int i = 0; i < columns; i++) {
				sb.append(hex(rec.getBinaryData(i))).append('|');
			}
			rows.add(sb.toString());
		}
		println("DIGEST Comments rows=" + rows.size() + " fnv=" + fnv(rows));
	}

	private Address firstExecutableStart(Program program) {
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (block.isExecute() && block.isInitialized()) {
				return block.getStart();
			}
		}
		throw new IllegalStateException("no executable initialized block");
	}

	private void check(String what, boolean ok) {
		println("ASSERT " + what + "=" + (ok ? "ok" : "FAIL"));
	}

	private static String quote(String s) {
		return s == null ? "<null>" : "'" + s + "'";
	}

	private static String hex(byte[] b) {
		if (b == null) {
			return "null";
		}
		StringBuilder sb = new StringBuilder();
		for (byte x : b) {
			sb.append(String.format("%02x", x));
		}
		return sb.toString();
	}

	private static String fnv(List<String> rows) {
		long h = 0xcbf29ce484222325L;
		for (String row : rows) {
			for (byte b : row.getBytes(java.nio.charset.StandardCharsets.UTF_8)) {
				h ^= (b & 0xff);
				h *= 0x100000001b3L;
			}
			h ^= 0x0a;
			h *= 0x100000001b3L;
		}
		return String.format("%016x", h);
	}
}
