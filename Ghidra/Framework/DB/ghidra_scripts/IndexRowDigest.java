// Compares the index ROW stream Java produces with the one the kernel serves, table by
// table and indexed column by indexed column, on a real program.
//
// Args: optional table names (comma separated); with no args every table of the program is
// visited. Every run digests the rows twice on the same open program:
//   JROWS <table>#<column> count=<n> fnv=<hex16>          switch off: Java B-tree rows
//   KROWS <table>#<column> count=<n> fnv=<hex16> served=.. unsupported=.. fallback=..
// The row digest is FNV-1a 64 over the indexed field's bytes, in visit order, exactly the
// values Table.indexFieldIterator(column) hands out; the kernel path must reproduce it.
//
// Counters come from the iterator itself, so a fallback can not hide behind Java rows:
//   served       rows the kernel handed out
//   unsupported  scans refused before the kernel was asked (variable-length keys, bounds)
//   fallback     scans the kernel was asked for and refused, answered by Java
// A refused column (FieldIndexTable refuses variable-length indexed columns) prints
// REFUSED on both sides and must be refused identically: the kernel must not mask it.
//
// Output order is the table order of DBHandle.getTables(), then the column order of
// Table.getIndexedColumns(), so two runs of the same program compare line by line.
//
// The script switches the kernel on and off in-process through
// NativeIndexFieldIterator.ENABLED_PROPERTY; the native buffer manager must already be on
// (GHIDRA_JAVA_OPTIONS in verify-index-stream.ps1) or every scan falls back and the
// counters say so.

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import db.DBFieldIterator;
import db.DBHandle;
import db.Field;
import db.LongField;
import db.NativeIndexFieldIterator;
import db.Table;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.map.AddressIndexKeyIterator;
import ghidra.program.database.map.AddressMap;
import ghidra.program.model.address.AddressSetView;

public class IndexRowDigest extends GhidraScript {

	private static final long FNV_OFFSET = 0xcbf29ce484222325L;
	private static final long FNV_PRIME = 0x100000001b3L;

	private static long fnv(long state, byte[] bytes) {
		for (byte b : bytes) {
			state ^= b & 0xffL;
			state *= FNV_PRIME;
		}
		return state;
	}

	private static final class Rows {
		long fnv = FNV_OFFSET;
		int count;
		boolean refused;
		String reason = "";
	}

	private static Rows collect(Table table, int column) {
		Rows rows = new Rows();
		try {
			DBFieldIterator iterator = table.indexFieldIterator(column);
			while (iterator.hasNext()) {
				Field field = iterator.next();
				// NativeIndexFieldIterator yields the indexed field of the current row, the
				// same object type FieldIndexTable.IndexFieldIterator yields; its bytes are
				// the row identity for this comparison.
				rows.fnv = fnv(rows.fnv, field.getBinaryData());
				rows.count++;
			}
		}
		catch (UnsupportedOperationException e) {
			rows.refused = true;
			rows.reason = e.getMessage() == null ? "unsupported" : e.getMessage();
		}
		catch (IOException e) {
			rows.refused = true;
			rows.reason = e.toString();
		}
		return rows;
	}

	/**
	 * Rows of one real-endpoint scan, the way production code asks for index rows.
	 */
	private static final class AddressRows {
		long fnv = FNV_OFFSET;
		int count;
		String reason;
	}

	private static long fnvLong(long state, long value) {
		byte[] bytes = new byte[8];
		for (int i = 0; i < 8; i++) {
			bytes[i] = (byte) (value >>> (56 - 8 * i));
		}
		return fnv(state, bytes);
	}

	private static AddressRows collectAddresses(AddressIndexKeyIterator iterator) {
		AddressRows rows = new AddressRows();
		try {
			while (iterator.hasNext()) {
				long key = iterator.next();
				rows.fnv = fnvLong(rows.fnv, key);
				rows.count++;
			}
		}
		catch (UnsupportedOperationException e) {
			rows.reason = e.getMessage() == null ? "unsupported" : e.getMessage();
		}
		catch (IOException e) {
			rows.reason = e.toString();
		}
		return rows;
	}

	@Override
	public void run() throws Exception {
		List<String> names = new ArrayList<>();
		for (String arg : getScriptArgs()) {
			for (String name : arg.split(",")) {
				if (!name.isBlank()) {
					names.add(name.trim());
				}
			}
		}
		Object dbh = currentProgram.getClass().getMethod("getDBHandle").invoke(currentProgram);
		DBHandle handle = (DBHandle) dbh;
		Map<String, Table> tables = new LinkedHashMap<>();
		if (names.isEmpty()) {
			for (Table table : handle.getTables()) {
				tables.put(table.getName(), table);
			}
		}
		else {
			for (String name : names) {
				Table table = handle.getTable(name);
				if (table == null) {
					println("MISSING " + name);
					continue;
				}
				tables.put(name, table);
			}
		}
		if (tables.isEmpty()) {
			printerr("no table to visit");
			return;
		}

		long servedTotal = 0;
		long unsupportedTotal = 0;
		long fallbackTotal = 0;
		int columns = 0;
		int refused = 0;
		int mismatches = 0;

		for (Table table : tables.values()) {
			int[] indexed = table.getIndexedColumns();
			if (indexed.length == 0) {
				continue;
			}
			for (int column : indexed) {
				columns++;
				String id = table.getName() + "#" + column;

				System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
				Rows javaRows = collect(table, column);
				if (javaRows.refused) {
					refused++;
					println("REFUSED " + id + " count=" + javaRows.count + " reason=" +
						javaRows.reason.replace(' ', '_'));
				}
				else {
					println("JROWS " + id + " count=" + javaRows.count + " fnv=" +
						Long.toHexString(javaRows.fnv));
				}

				long servedBefore = NativeIndexFieldIterator.servedRows();
				long unsupportedBefore = NativeIndexFieldIterator.unsupportedIterators();
				long fallbackBefore = NativeIndexFieldIterator.fallbackWarnings();
				System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
				Rows kernelRows = collect(table, column);
				long served = NativeIndexFieldIterator.servedRows() - servedBefore;
				long unsupported = NativeIndexFieldIterator.unsupportedIterators() - unsupportedBefore;
				long fallback = NativeIndexFieldIterator.fallbackWarnings() - fallbackBefore;
				servedTotal += served;
				unsupportedTotal += unsupported;
				fallbackTotal += fallback;

				if (kernelRows.refused) {
					if (!javaRows.refused || kernelRows.count != javaRows.count) {
						mismatches++;
						println("MISMATCH " + id + " java=refused:" + javaRows.refused +
							" kernel=refused:" + kernelRows.refused);
					}
					else {
						println("KROWS " + id + " count=" + kernelRows.count + " refused=1 served=" +
							served + " unsupported=" + unsupported + " fallback=" + fallback);
					}
					continue;
				}
				if (kernelRows.count != javaRows.count || kernelRows.fnv != javaRows.fnv) {
					mismatches++;
					println("MISMATCH " + id + " java count=" + javaRows.count + " fnv=" +
						Long.toHexString(javaRows.fnv) + " kernel count=" + kernelRows.count + " fnv=" +
						Long.toHexString(kernelRows.fnv));
					continue;
				}
				println("KROWS " + id + " count=" + kernelRows.count + " fnv=" +
					Long.toHexString(kernelRows.fnv) + " served=" + served + " unsupported=" +
					unsupported + " fallback=" + fallback);
			}
		}
		// Real endpoint: AddressIndexKeyIterator asks for a bounded numeric range per key
		// range - Table.indexFieldIterator(new LongField(minKey), new LongField(maxKey), true,
		// column) - which is the scan production code performs. Measuring the endpoint keeps a
		// gate on the unbounded overload from passing while the product path still falls back.
		AddressMap addrMap = ((ProgramDB) currentProgram).getAddressMap();
		AddressSetView addrSet = currentProgram.getMemory().getAllInitializedAddressSet();
		long addrServed = 0;
		long addrUnsupported = 0;
		long addrFallback = 0;
		long addrRowCount = 0;
		int addrColumns = 0;
		int addrMismatches = 0;
		for (Table table : tables.values()) {
			for (int column : table.getIndexedColumns()) {
				addrColumns++;
				String id = table.getName() + "#" + column;

				// A variable-length indexed column is refused by the Java iterator itself
				// (truncation), so this endpoint cannot be measured there: record the refusal
				// instead of letting the constructor throw out of the loop.
				if (table.getSchema().getFields()[column].isVariableLength()) {
					println("REFUSEDADDR " + id + " reason=variable_length_indexed_column");
					continue;
				}
				// AddressIndexKeyIterator bounds every scan with LongField(min/max), so the
				// endpoint exists only for a column indexed over a long value; any other
				// family cannot even build the Java bounds, let alone compare them.
				if (!(table.getSchema().getFields()[column] instanceof LongField)) {
					println("REFUSEDADDR " + id + " reason=address_endpoint_requires_long_index");
					continue;
				}

				System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
				AddressRows javaRows;
				try {
					javaRows = collectAddresses(
						new AddressIndexKeyIterator(table, column, addrMap, addrSet, true));
				}
				catch (IOException e) {
					println("MISMATCHADDR " + id + " java=" + e);
					addrMismatches++;
					continue;
				}
				println("JADDR " + id + " count=" + javaRows.count + " fnv=" +
					Long.toHexString(javaRows.fnv) + (javaRows.reason == null ? ""
							: " reason=" + javaRows.reason.replace(' ', '_')));

				long servedBefore = NativeIndexFieldIterator.servedRows();
				long unsupportedBefore = NativeIndexFieldIterator.unsupportedIterators();
				long fallbackBefore = NativeIndexFieldIterator.fallbackWarnings();
				System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
				AddressRows kernelRows;
				try {
					kernelRows = collectAddresses(
						new AddressIndexKeyIterator(table, column, addrMap, addrSet, true));
				}
				catch (IOException e) {
					println("MISMATCHADDR " + id + " kernel=" + e);
					addrMismatches++;
					continue;
				}
				long served = NativeIndexFieldIterator.servedRows() - servedBefore;
				long unsupported = NativeIndexFieldIterator.unsupportedIterators() - unsupportedBefore;
				long fallback = NativeIndexFieldIterator.fallbackWarnings() - fallbackBefore;
				addrServed += served;
				addrUnsupported += unsupported;
				addrFallback += fallback;
				addrRowCount += javaRows.count;

				boolean javaRefused = javaRows.reason != null;
				boolean kernelRefused = kernelRows.reason != null;
				if (javaRefused != kernelRefused || kernelRows.count != javaRows.count ||
					kernelRows.fnv != javaRows.fnv) {
					addrMismatches++;
					println("MISMATCHADDR " + id + " java count=" + javaRows.count + " fnv=" +
						Long.toHexString(javaRows.fnv) + " refused=" + javaRefused + " kernel count=" +
						kernelRows.count + " fnv=" + Long.toHexString(kernelRows.fnv) + " refused=" +
						kernelRefused);
					continue;
				}
				println("KADDR " + id + " count=" + kernelRows.count + " fnv=" +
					Long.toHexString(kernelRows.fnv) + " served=" + served + " unsupported=" +
					unsupported + " fallback=" + fallback +
					(kernelRefused ? " refused=1" : ""));
			}
		}
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
		println("TOTALADDR tables=" + tables.size() + " columns=" + addrColumns + " rows=" +
			addrRowCount + " served=" + addrServed + " unsupported=" + addrUnsupported +
			" fallback=" + addrFallback + " mismatch=" + addrMismatches);
		if (addrMismatches != 0) {
			throw new RuntimeException(
				addrMismatches + " address index stream(s) disagree with Java");
		}

		println("TOTAL tables=" + tables.size() + " columns=" + columns + " served=" + servedTotal +
			" unsupported=" + unsupportedTotal + " fallback=" + fallbackTotal + " refused=" + refused +
			" mismatch=" + mismatches);
		if (mismatches != 0) {
			throw new RuntimeException(mismatches + " index row stream(s) disagree with Java");
		}
		if (servedTotal == 0) {
			throw new RuntimeException("no row was served by the kernel: the switch or the DLL is off");
		}
	}
}
