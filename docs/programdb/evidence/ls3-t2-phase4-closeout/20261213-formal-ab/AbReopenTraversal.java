// Read-only A/B traversal probe. Reopen a project with -readOnly -noanalysis and
// pass a leg tag as the first argument. No writes, no transactions.
//@category Storage
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

import java.util.ArrayList;
import java.util.List;

import db.DBFieldIterator;
import db.DBHandle;
import db.Field;
import db.LongField;
import db.NativeIndexFieldIterator;
import db.Table;

public class AbReopenTraversal extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		String tag = args.length > 0 ? args[0] : "none";
		long t0 = System.currentTimeMillis();
		// Bounded/reverse windows are derived from the sampled symbol
		// addresses below (run-1/run-2 guessed offsets and hit nothing).

		long served0 = NativeIndexFieldIterator.servedRows();
		long point0 = NativeIndexFieldIterator.pointQueries();
		long maint0 = NativeIndexFieldIterator.maintenanceWrites();
		long fallback0 = NativeIndexFieldIterator.fallbackWarnings();
		long unsupported0 = NativeIndexFieldIterator.unsupportedIterators();
		String breakdown0 = NativeIndexFieldIterator.unsupportedBreakdown();

		Program program = currentProgram;
		SymbolTable symbolTable = program.getSymbolTable();

		List<Address> sampleAddresses = new ArrayList<>();
		List<String> sampleNames = new ArrayList<>();
		long allSymbols = 0;
		long firstAddr = Long.MAX_VALUE;
		long lastAddr = Long.MIN_VALUE;
		int addrCount = 0;
		SymbolIterator all = symbolTable.getAllSymbols(true);
		while (all.hasNext()) {
			Symbol s = all.next();
			allSymbols++;
			if (s.getAddress() != null) {
				long off = s.getAddress().getOffset();
				if (off < firstAddr) {
					firstAddr = off;
				}
				if (off > lastAddr) {
					lastAddr = off;
				}
				addrCount++;
			}
			if (sampleAddresses.size() < 8 && s.getAddress() != null) {
				sampleAddresses.add(s.getAddress());
			}
			if (sampleNames.size() < 8 && s.getName() != null && !s.getName().isEmpty()) {
				sampleNames.add(s.getName());
			}
		}

		DBHandle dbh = (DBHandle) program.getClass().getMethod("getDBHandle").invoke(program);
		Table symbols = dbh.getTable("Symbols");
		if (symbols == null) {
			throw new IllegalStateException("Symbols table missing");
		}

		// Symbols column 1 (Address, fixed-width Long) is the index surface:
		// column 0 (Name) is variable-length and the Java IndexFieldIterator
		// refuses it outright (FieldIndexTable.java:414-417).
		// Data-driven window from REAL encoded field values: capture the
		// full-index value sequence, then take its middle 25% as bounds.
		// (Bare numeric LongField windows miss because Symbols column 1
		// stores space-tagged encoded addresses, not bare offsets.)
		java.util.List<Long> indexValues = new java.util.ArrayList<>();
		db.DBFieldIterator fullIt = symbols.indexFieldIterator(1);
		while (fullIt.hasNext()) {
			Field f = fullIt.next();
			if (f instanceof LongField) {
				indexValues.add(((LongField) f).getLongValue());
			}
			else {
				indexValues.add(Long.MIN_VALUE + indexValues.size());
			}
		}
		long fullIndexDistinct = indexValues.size();
		long rangeIndex = 0;
		long reverseIndex = 0;
		if (indexValues.size() >= 4) {
			long lo = indexValues.get(indexValues.size() / 4);
			long hi = indexValues.get((indexValues.size() * 3) / 4);
			rangeIndex = countNext(symbols.indexFieldIterator(
				new LongField(lo), new LongField(hi), true, 1));
			reverseIndex = countPrevious(symbols.indexFieldIterator(
				new LongField(lo), new LongField(hi), false, 1));
		}

		long pointLookups = 0;
		for (Address a : sampleAddresses) {
			if (symbolTable.getSymbols(a).length > 0) {
				pointLookups++;
			}
		}
		for (String name : sampleNames) {
			if (!symbolTable.getGlobalSymbols(name).isEmpty()) {
				pointLookups++;
			}
		}

		long scriptMillis = System.currentTimeMillis() - t0;
		long servedDelta = NativeIndexFieldIterator.servedRows() - served0;
		long pointDelta = NativeIndexFieldIterator.pointQueries() - point0;
		long maintDelta = NativeIndexFieldIterator.maintenanceWrites() - maint0;
		long fallbackDelta = NativeIndexFieldIterator.fallbackWarnings() - fallback0;
		long unsupportedDelta = NativeIndexFieldIterator.unsupportedIterators() - unsupported0;

		println(String.format(
			"ABTRAV tag=%s allSymbols=%d fullIndexDistinct=%d rangeIndex=%d reverseIndex=%d " +
			"pointLookups=%d scriptMillis=%d servedDelta=%d pointDelta=%d maintDelta=%d " +
			"fallbackDelta=%d unsupportedDelta=%d",
			tag, allSymbols, fullIndexDistinct, rangeIndex, reverseIndex, pointLookups,
			scriptMillis, servedDelta, pointDelta, maintDelta, fallbackDelta, unsupportedDelta));

		String breakdown = NativeIndexFieldIterator.unsupportedBreakdown();
		if (breakdown != null && !breakdown.isEmpty() && !breakdown.equals(breakdown0)) {
			for (String line : breakdown.split("\\R")) {
				if (!line.isEmpty() && !line.equals("REASON") && !line.equals("COLUMN")) {
					println("ABTRAV-UNSUPPORTED " + line);
				}
			}
		}
	}

	private long countNext(DBFieldIterator it) throws Exception {
		long n = 0;
		try {
			while (it.hasNext()) {
				Field f = it.next();
				if (f == null) {
					break;
				}
				n++;
			}
		}
		finally {
			// DBFieldIterator has no close() in this API; do not call delete().
		}
		return n;
	}

	private long countPrevious(DBFieldIterator it) throws Exception {
		long n = 0;
		try {
			while (it.hasPrevious()) {
				Field f = it.previous();
				if (f == null) {
					break;
				}
				n++;
			}
		}
		finally {
			// DBFieldIterator has no close() in this API; do not call delete().
		}
		return n;
	}
}
