// Reports, for every table a program's database knows about, which storage backend
// serves its rows.  Read-only: this is the baseline probe for M3 (LS-1 table ownership),
// and it exists to answer one question honestly - are the memory tables already native,
// or is there still work to do?
//
// The table registry on DBHandle, Table.nativeStorage and Schema.keyType are all private,
// so the report goes through reflection on purpose: it must not add an API to the product
// just to be observed.  Nothing is modified.

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Hashtable;
import java.util.List;

import db.Schema;
import db.Table;
import ghidra.app.script.GhidraScript;

public class TableReport extends GhidraScript {

	@Override
	public void run() throws Exception {
		Method getDbh = currentProgram.getClass().getMethod("getDBHandle");
		Object dbh = getDbh.invoke(currentProgram);
		Field tablesField = dbh.getClass().getDeclaredField("tables");
		tablesField.setAccessible(true);
		Hashtable<?, ?> tables = (Hashtable<?, ?>) tablesField.get(dbh);
		Field schemaField = Table.class.getDeclaredField("schema");
		schemaField.setAccessible(true);
		Field storageField = Table.class.getDeclaredField("nativeStorage");
		storageField.setAccessible(true);
		Field keyTypeField = Schema.class.getDeclaredField("keyType");
		keyTypeField.setAccessible(true);
		Field varLenField = Schema.class.getDeclaredField("forceUseVariableLengthKeyNodes");
		varLenField.setAccessible(true);

		List<String> names = new ArrayList<>();
		for (Object key : tables.keySet()) {
			names.add(String.valueOf(key));
		}
		Collections.sort(names);

		int nativeCount = 0;
		for (String name : names) {
			Table table = (Table) tables.get(name);
			Schema schema = (Schema) schemaField.get(table);
			Object storage = storageField.get(table);
			int rows;
			try {
				rows = table.getRecordCount();
			}
			catch (Throwable t) {
				rows = -1;
			}
			String keyName = "none";
			boolean variable = false;
			int fields = -1;
			int version = -1;
			if (schema != null) {
				Object keyType = keyTypeField.get(schema);
				if (keyType != null) {
					keyName = keyType.getClass().getSimpleName();
				}
				variable = Boolean.TRUE.equals(varLenField.get(schema));
				fields = schema.getFieldCount();
				version = schema.getVersion();
			}
			boolean nativeEngine = storage != null;
			if (nativeEngine) {
				nativeCount++;
			}
			println("[TBL] name=\"" + name + "\" ver=" + version + " fields=" + fields + " key="
					+ keyName + " varLen=" + variable + " rows=" + rows + " engine="
					+ (nativeEngine ? "native" : "java"));
		}
		println("[TBLSUM] total=" + names.size() + " native=" + nativeCount + " java="
				+ (names.size() - nativeCount));
	}
}