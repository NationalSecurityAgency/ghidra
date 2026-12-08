// Deterministic symbol workload, then row digests of the symbol tables (comparison aid).
// The same public-API sequence runs against whichever storage engine the JVM was started with,
// so two runs (native on / off) can be compared line by line.
//@category Storage
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

import java.util.ArrayList;
import java.util.List;

import db.DBHandle;
import db.DBRecord;
import db.RecordIterator;
import db.Table;

public class SymbolTraceDriver extends GhidraScript {

	@Override
	public void run() throws Exception {
		Program program = currentProgram;
		SymbolTable symbols = program.getSymbolTable();
		Address base = program.getImageBase();

		int txn = program.startTransaction("symbol workload");
		boolean commit = false;
		try {
			Address a = base.add(0x100);
			Symbol s1 = symbols.createLabel(a, "SYMTRACE_A", SourceType.USER_DEFINED);
			s1.setName("SYMTRACE_A1", SourceType.USER_DEFINED);
			s1.setName("SYMTRACE_A2", SourceType.USER_DEFINED);

			Address b = base.add(0x200);
			Symbol s2 = symbols.createLabel(b, "SYMTRACE_B", SourceType.USER_DEFINED);
			symbols.removeSymbolSpecial(s2);

			symbols.createLabel(base.add(0x300), "SYMTRACE_C", SourceType.USER_DEFINED);
			commit = true;
		}
		finally {
			program.endTransaction(txn, commit);
		}

		int txn2 = program.startTransaction("rolled back label");
		try {
			symbols.createLabel(base.add(0x400), "SYMTRACE_ROLLED_BACK", SourceType.USER_DEFINED);
		}
		finally {
			program.endTransaction(txn2, false);
		}

				// Read after write: the API must already see the committed writes and must not see the
		// rolled back one. A stale cache entry or a lagging index shows up here as a wrong count.
		Address reA = base.add(0x100);
		Address reB = base.add(0x200);
		Symbol primaryA = symbols.getPrimarySymbol(reA);
		println("READBACK A2=" + symbols.getGlobalSymbols("SYMTRACE_A2").size()
			+ " A1=" + symbols.getGlobalSymbols("SYMTRACE_A1").size()
			+ " atRemovedAddress=" + symbols.getSymbols(reB).length
			+ " rolledBack=" + symbols.getGlobalSymbols("SYMTRACE_ROLLED_BACK").size()
			+ " primaryName=" + (primaryA == null ? "null" : primaryA.getName()));
Object handle = program.getClass().getMethod("getDBHandle").invoke(program);
		for (String name : new String[] { "Symbols", "Label History" }) {
			dump((DBHandle) handle, name);
		}
	}

	private void dump(DBHandle handle, String name) throws Exception {
		Table table = handle.getTable(name);
		if (table == null) {
			println("DIGEST " + name + " missing");
			return;
		}
		// Label History carries wall-clock timestamps and the current user, so only the
		// deterministic columns (Address, Action, Labels) take part in the comparison.
		int columns = name.equals("Label History") ? 3 : table.getSchema().getFieldCount();
		List<String> rows = new ArrayList<>();
		RecordIterator it = table.iterator();
		while (it.hasNext()) {
			DBRecord rec = it.next();
			StringBuilder sb = new StringBuilder();
			sb.append(rec.getKey()).append('\t');
			for (int i = 0; i < columns; i++) {
				sb.append(hex(rec.getBinaryData(i))).append('|');
			}
			rows.add(sb.toString());
		}
		println("DIGEST " + name + " rows=" + rows.size() + " fnv=" + fnv(rows));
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