// Dump Symbols / Label History table rows (key + column bytes) of the open program
// to <evidence>\symbols-<tag>.txt. Temporary LS-3 T2 closeout aid; not a repo script.
// Usage: -postScript SymbolsDump.java <tag>
//@category Storage
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Program;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

import db.DBHandle;
import db.DBRecord;
import db.RecordIterator;
import db.Table;

public class SymbolsDump extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		String tag = args.length > 0 ? args[0] : "dump";
		Program program = currentProgram;
		Object handle = program.getClass().getMethod("getDBHandle").invoke(program);
		DBHandle dbh = (DBHandle) handle;
		File dir = new File(System.getProperty("dump.dir", System.getProperty("user.dir")));
		for (String name : new String[] { "Symbols", "Label History" }) {
			Table table = dbh.getTable(name);
			if (table == null) {
				println("DUMP " + name + " missing");
				continue;
			}
			int columns = name.equals("Label History") ? 3 : table.getSchema().getFieldCount();
			List<String> rows = new ArrayList<>();
			RecordIterator it = table.iterator();
			while (it.hasNext()) {
				DBRecord rec = it.next();
				StringBuilder sb = new StringBuilder();
				sb.append(rec.getKey());
				for (int i = 0; i < columns; i++) {
					sb.append('\t').append(hex(rec.getBinaryData(i)));
				}
				rows.add(sb.toString());
			}
			rows.sort(null);
			String file = name.equals("Symbols") ? "symbols-" + tag + ".txt"
					: "labelhistory-" + tag + ".txt";
			File out = new File(dir, file);
			Files.write(out.toPath(), rows, StandardCharsets.UTF_8);
			println("DUMP " + name + " tag=" + tag + " rows=" + rows.size() + " file=" +
				out.getAbsolutePath());
		}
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
}
