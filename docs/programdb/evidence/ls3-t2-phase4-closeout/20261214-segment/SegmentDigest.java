// Segment-tagged digest probe (LS-3 T2 Phase 4, mechanism-B localization).
// Read-only: no writes, no transactions. Open with -noanalysis -readOnly.
//
// Segment key choice (justified):
//   Primary segment = Symbols col3 SymbolType (Byte) x col4 Flags (Byte),
//   decoded from raw DBRecord rows (DBRecord.getByteValue, DBRecord.java:345-347).
//   Symbols schema V6: col0 Name(String), col1 Address(Long), col2 Namespace(Long),
//   col3 Symbol Type(Byte), col4 Flags(Byte) -- SymbolDatabaseAdapterV6.java:40-44,69-76.
//   SymbolType ids: 0=Label,1=Library,3=Namespace,4=Class,5=Function,6=Parameter,
//   7=LocalVar,8=GlobalVar -- SymbolType.java:28,62,80,105,134,168,188,213.
//   DA144/ANALYSIS-2.md:22 and multiset-diff.txt:10,18: the OFF-vs-ON missing rows
//   concentrate in type06 (159) + type07 (167) [+ type00 Label 88 in ON-1] with
//   flags02=325, flags00=103 -- i.e. exactly (type,flags) segments. A (type,flags)
//   histogram therefore localizes mechanism-B divergence to the producing
//   analyzer family (param/local creation vs label creation) without a full
//   analysis rerun. Address-space/run keys were rejected: encoded col1 mixes
//   space tags (AbReopenTraversal.java:78-81) and keys drift per run
//   (ANALYSIS-2.md:8), so they confound slot drift with true row loss.
//   Label-History pairing was rejected: timestamps/user pollute it
//   (SymbolTraceDriver.java:77-79) and it has no type column.
//
// Paths computed (all read-only):
//   RAW   : Table.iterator() over "Symbols" (SymbolsDump.java:37 /
//           SymbolTraceDriver.java:81 pattern) -- rows as stored, no API filtering.
//   PATH  : SymbolTable.getAllSymbols(true) -- API view; delta vs RAW exposes
//           rows the kernel path / API hides.
//   INDEX : Table.indexFieldIterator(1) full scan (col1 Address, fixed Long;
//           col0 Name is varlen and refused per FieldIndexTable.java:414-417,
//           AbReopenTraversal.java:75-77). The iterator DEDUPLICATES by index
//           value (FieldIndexTable.java:499-510 hasNext skips same-value keys;
//           next() returns only getIndexedField(), :553), so no primaryKey is
//           reachable through the public API. INDEX therefore reports the
//           distinct-address count and the per-address multiplicity implied by
//           RAW (rows sharing one encoded col1 value), not a per-row segment
//           join. Any failure prints INDEX-FAIL verbatim; RAW/PATH still stand.
//
// Output (one line per segment, sorted by type then flags):
//   SEGMENTRAW  tag=<arg0> type=<d> flags=<d> count=<n>
//   SEGMENTPATH tag=<arg0> type=<d> flags=<d> count=<n>
//   SEGMENTIDX  tag=<arg0> type=<d> flags=<d> distinctAddr=<n>  (addresses touching segment, via iterator distinct count + RAW join)
//   SEGMENT     tag=<arg0> totalRaw=<n> totalPath=<n> idxDistinctAddr=<n> millis=<n>
//   SEGMENT-WARN <text>   (non-fatal anomalies, printed verbatim)
//
// Usage: -postScript SegmentDigest.java <tag>   (tag e.g. off-smoke / on-smoke)
//@paramcategory Storage
//@category Storage
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;

import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;

import db.DBFieldIterator;
import db.DBHandle;
import db.DBRecord;
import db.Field;
import db.LongField;
import db.RecordIterator;
import db.Table;

public class SegmentDigest extends GhidraScript {

	// V6 Symbols columns (SymbolDatabaseAdapterV6.java:40-44). Hard-coded because
	// the constants are package-private to ghidra.program.database.symbol.
	static final int COL_NAME = 0;
	static final int COL_ADDR = 1;
	static final int COL_TYPE = 3;
	static final int COL_FLAGS = 4;

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		String tag = args.length > 0 ? args[0] : "none";
		long t0 = System.currentTimeMillis();

		Program program = currentProgram;
		DBHandle dbh = (DBHandle) program.getClass().getMethod("getDBHandle").invoke(program);
		Table symbols = dbh.getTable("Symbols");
		if (symbols == null) {
			println("SEGMENT-WARN Symbols table missing");
			return;
		}
		println("SEGMENT-INFO tag=" + tag + " schemaFields=" + symbols.getSchema().getFieldCount()
			+ " version=" + symbols.getSchema().getVersion());

		// ---- RAW path: db Table raw rows (SymbolsDump.java:37 pattern) ----
		// Segment key = (col3,col4).
		Map<Integer, Long> rawSeg = new TreeMap<>(); // packed (type<<8|flags) -> count
		long rawTotal = 0;
		RecordIterator rit = symbols.iterator();
		while (rit.hasNext()) {
			DBRecord rec = rit.next();
			int type = rec.getByteValue(COL_TYPE) & 0xff;
			int flags = rec.getByteValue(COL_FLAGS) & 0xff;
			rawSeg.merge(pack(type, flags), 1L, Long::sum);
			rawTotal++;
		}

		// ---- PATH path: SymbolTable API view ----
		Map<Integer, Long> pathSeg = new TreeMap<>();
		long pathTotal = 0;
		long pathNullType = 0;
		SymbolTable st = program.getSymbolTable();
		SymbolIterator all = st.getAllSymbols(true);
		while (all.hasNext()) {
			Symbol s = all.next();
			SymbolType t = s.getSymbolType();
			if (t == null) {
				pathNullType++;
				continue;
			}
			int type = t.getID() & 0xff;
			// Flags byte encodes SourceType in split bits
			// (SymbolDatabaseAdapter.java:266-287): lo bits 0-1, hi bit at shift.
			// Re-encode via the public SourceType storage id so PATH and RAW
			// share one flags space. Pinned bit is not exposed via this API
			// encoding path; note it as a limit (see SUMMARY-SEG.md).
			SourceType src = s.getSource();
			int flags = (src == null) ? -1 : encodeFlags(src.getStorageId());
			pathSeg.merge(pack(type, flags), 1L, Long::sum);
			pathTotal++;
		}

		// ---- INDEX path: col1 indexFieldIterator (deduped by design) ----
		// indexFieldIterator deduplicates consecutive equal col1 values and
		// next() returns only the indexed field (FieldIndexTable.java:499-510,
		// :553), so the count here is the DISTINCT encoded-address count --
		// the same quantity AbReopenTraversal.java:93 calls fullIndexDistinct.
		// Per-segment index distribution is NOT derivable from this iterator
		// without the primary key, which the public API does not expose; the
		// RAW histogram grouped by encoded col1 (below) is the join substitute.
		long idxDistinctAddr = 0;
		boolean idxOk = true;
		String idxFail = "";
		Map<Integer, Long> idxSeg = new TreeMap<>(); // (type,flags) -> distinct addrs touching segment
		try {
			Map<Long, java.util.Set<Integer>> addrSegs = new HashMap<>();
			// Re-walk RAW rows grouped by encoded col1 for the join substitute:
			// for each distinct encoded address, which segments have >=1 row.
			RecordIterator rit2 = symbols.iterator();
			while (rit2.hasNext()) {
				DBRecord rec = rit2.next();
				long encAddr = rec.getLongValue(COL_ADDR);
				int pk2 = pack(rec.getByteValue(COL_TYPE) & 0xff, rec.getByteValue(COL_FLAGS) & 0xff);
				addrSegs.computeIfAbsent(encAddr, k -> new java.util.HashSet<>()).add(pk2);
			}
			for (java.util.Set<Integer> segs : addrSegs.values()) {
				for (int p : segs) {
					idxSeg.merge(p, 1L, Long::sum);
				}
			}
			DBFieldIterator fullIt = symbols.indexFieldIterator(COL_ADDR);
			while (fullIt.hasNext()) {
				Field f = fullIt.next();
				if (f instanceof LongField) {
					idxDistinctAddr++;
				}
			}
		}
		catch (Throwable e) {
			idxOk = false;
			idxFail = e.getClass().getName() + ": " + e.getMessage();
		}

		long millis = System.currentTimeMillis() - t0;

		for (Map.Entry<Integer, Long> e : rawSeg.entrySet()) {
			println(String.format("SEGMENTRAW tag=%s type=%d flags=%d count=%d",
				tag, unpackType(e.getKey()), unpackFlags(e.getKey()), e.getValue()));
		}
		for (Map.Entry<Integer, Long> e : pathSeg.entrySet()) {
			println(String.format("SEGMENTPATH tag=%s type=%d flags=%d count=%d",
				tag, unpackType(e.getKey()), unpackFlags(e.getKey()), e.getValue()));
		}
		if (idxOk) {
			for (Map.Entry<Integer, Long> e : idxSeg.entrySet()) {
				println(String.format("SEGMENTIDX tag=%s type=%d flags=%d distinctAddr=%d",
					tag, unpackType(e.getKey()), unpackFlags(e.getKey()), e.getValue()));
			}
		}
		else {
			println("SEGMENT-WARN INDEX-FAIL " + idxFail);
		}
		if (pathNullType > 0) {
			println("SEGMENT-WARN pathNullType=" + pathNullType);
		}
		println(String.format(
			"SEGMENT tag=%s totalRaw=%d totalPath=%d idxDistinctAddr=%d millis=%d",
			tag, rawTotal, pathTotal, idxDistinctAddr, millis));
	}

	// Mirror of SymbolDatabaseAdapter.getSourceTypeFlagsBits
	// (SymbolDatabaseAdapter.java:266-275): lo bits 0-1 at shift 0
	// (SYMBOL_SOURCE_LO_BITS_SHIFT=0, :71), remaining hi bit at shift 3
	// (SYMBOL_SOURCE_HI_BIT_SHIFT=3, :72; hi-bit mask 0x8, :67). Kept local
	// because the constants are package-private.
	private static int encodeFlags(int sourceTypeId) {
		int lo = (sourceTypeId & 0x3);
		int hi = (sourceTypeId >>> 2) << 3;
		return (hi | lo) & 0xff;
	}

	private static int pack(int type, int flags) {
		return ((type & 0xff) << 8) | (flags & 0xff);
	}

	private static int unpackType(int packed) {
		return (packed >>> 8) & 0xff;
	}

	private static int unpackFlags(int packed) {
		return packed & 0xff;
	}
}
