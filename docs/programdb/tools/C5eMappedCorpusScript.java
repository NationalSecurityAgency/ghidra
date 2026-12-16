//@category ProgramDB.C5e
// C5e mapped corpus builder (test-tree/oracle-only driver, not product code).
//
// Creates the mapped corpus required by design t1-ls1-c5-mapped-sink-design.md §4.2 in the
// currently open program (an imported raw binary) and writes a schema.json describing the
// block and sub-block rows it produced.  The script flips the test-only mapped oracle bit so
// that the per-block mapping (hidden inside MemoryMapDBAdapterV3) is accepted; the product
// switch (ghidra.db.nativeMem.enabled) is left at its default (off) in the headless JVM.
//
// The DB tables are read through reflection only: this script lives outside the DB bundle's
// ghidra_scripts directory, so db.* is not on its bundle classpath.
//
// Args: <schema.json path> (optional; defaults to C5e-mapped-schema.json in the cwd)
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.ByteMappingScheme;
import ghidra.program.database.mem.MemoryMapDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

public class C5eMappedCorpusScript extends GhidraScript {

	@Override
	public void run() throws Exception {
		String outPath = getScriptArgs().length > 0 ? getScriptArgs()[0] : "C5e-mapped-schema.json";
		Memory memory = currentProgram.getMemory();
		AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
		StringBuilder sb = new StringBuilder();
		sb.append("{\n");

		MemoryMapDB.setMappedOracleForTests(true);
		int tx = currentProgram.startTransaction("C5e mapped corpus");
		int patched = 0;
		try {
			// The source block: 256 deterministic bytes, with 0x81 at offset 0x80 for the
			// bit-mapped view (LSB-first: bit0=1, bit7=1).
			MemoryBlock src = memory.createInitializedBlock("C5E_SRC",
				space.getAddress(0x1000), 0x100, (byte) 0, TaskMonitor.DUMMY, false);
			byte[] data = new byte[0x100];
			for (int i = 0; i < data.length; i++) {
				data[i] = (byte) (i * 7 + 1);
			}
			data[0x80] = (byte) 0x81;
			memory.setBytes(src.getStart(), data);

			// byte-mapped: 1:1 (canonical enc 0), 1:2 (enc 130), 2:4 (enc 260),
			// 127:127 (enc 16383).  enc 129 (non-canonical 1:1) is patched below.
			memory.createByteMappedBlock("C5E_BM_1_1", space.getAddress(0x2000),
				space.getAddress(0x1000), 0x40, null, false);
			memory.createByteMappedBlock("C5E_BM_1_2", space.getAddress(0x2040),
				space.getAddress(0x1000), 0x20, new ByteMappingScheme(1, 2), false);
			memory.createByteMappedBlock("C5E_BM_2_4", space.getAddress(0x2080),
				space.getAddress(0x1000), 0x20, new ByteMappingScheme(2, 4), false);
			memory.createByteMappedBlock("C5E_BM_127_127", space.getAddress(0x20C0),
				space.getAddress(0x1000), 0x40, new ByteMappingScheme(127, 127), false);

			// bit-mapped: 8 bits viewed from source byte 0x81.
			memory.createBitMappedBlock("C5E_BIT", space.getAddress(0x2100),
				space.getAddress(0x1080), 8, false);

			// Self-mapping ring: the mapped block maps its own address range.
			memory.createByteMappedBlock("C5E_SELF", space.getAddress(0x2200),
				space.getAddress(0x2200), 0x20, null, false);

			// Missing source: no block exists at 0x3000.
			memory.createByteMappedBlock("C5E_NOSRC", space.getAddress(0x2300),
				space.getAddress(0x3000), 0x20, null, false);

			// Mutual ring: A maps into B's range, B maps back into A's range.
			memory.createByteMappedBlock("C5E_MUT_A", space.getAddress(0x2400),
				space.getAddress(0x2420), 0x20, null, false);
			memory.createByteMappedBlock("C5E_MUT_B", space.getAddress(0x2420),
				space.getAddress(0x2400), 0x20, null, false);

			// Non-canonical 1:1 (enc 129) cannot be produced through the Java API: the
			// ByteMappingScheme 1:1 encoding normalises to 0.  Patch the persisted
			// sub-block row of the 1:1 block directly so the corpus carries enc 129.
			Object blockTable = table("Memory Blocks");
			Object subTable = table("Sub Memory Blocks");
			long key11 = -1;
			for (Object rec : rows(blockTable)) {
				if ("C5E_BM_1_1".equals(call(rec, "getString", 0))) {
					key11 = ((Number) call(rec, "getKey")).longValue();
				}
			}
			for (Object rec : rows(subTable)) {
				long parent = ((Number) call(rec, "getLongValue", 0)).longValue();
				int subType = ((Byte) call(rec, "getByteValue", 1)).byteValue() & 0xff;
				int data1 = ((Number) call(rec, "getIntValue", 4)).intValue();
				if (parent == key11 && subType == 1 && data1 == 0) {
					call(rec, "setIntValue", new Class<?>[] { int.class, int.class }, 4, 129);
					putRecord(subTable, rec);
					patched++;
				}
			}
		}
		finally {
			currentProgram.endTransaction(tx, true);
			MemoryMapDB.setMappedOracleForTests(false);
		}
		sb.append("  \"patchedEnc129Rows\": ").append(patched).append(",\n");

		// Persisted rows after the transaction commit.
		Object blockTable = table("Memory Blocks");
		Object subTable = table("Sub Memory Blocks");
		List<String> blockLines = new ArrayList<>();
		for (Object rec : rows(blockTable)) {
			String name = (String) call(rec, "getString", 0);
			if (!name.startsWith("C5E_")) {
				continue;
			}
			blockLines.add(String.format(
				"    {\"key\":%d,\"name\":\"%s\",\"flags\":%d,\"startKey\":%d,\"length\":%d}",
				((Number) call(rec, "getKey")).longValue(), name,
				((Byte) call(rec, "getByteValue", 3)).byteValue() & 0xff,
				((Number) call(rec, "getLongValue", 4)).longValue(),
				((Number) call(rec, "getLongValue", 5)).longValue()));
		}
		List<String> subLines = new ArrayList<>();
		for (Object rec : rows(subTable)) {
			subLines.add(String.format(
				"    {\"key\":%d,\"parentId\":%d,\"subType\":%d,\"length\":%d,\"startOffset\":%d,\"data1\":%d,\"data2\":%d}",
				((Number) call(rec, "getKey")).longValue(),
				((Number) call(rec, "getLongValue", 0)).longValue(),
				((Byte) call(rec, "getByteValue", 1)).byteValue() & 0xff,
				((Number) call(rec, "getLongValue", 2)).longValue(),
				((Number) call(rec, "getLongValue", 3)).longValue(),
				((Number) call(rec, "getIntValue", 4)).intValue(),
				((Number) call(rec, "getLongValue", 5)).longValue()));
		}
		sb.append("  \"blocks\": [\n").append(String.join(",\n", blockLines)).append("\n  ],\n");
		sb.append("  \"subBlocks\": [\n").append(String.join(",\n", subLines)).append("\n  ],\n");

		// Java oracle reads of the non-cyclic blocks (the default switch is off here, so
		// these are the Java mapped path).  The ring blocks are not read here: the oracle
		// recurses on rings, the kernel refuses them with -21 (registered O3 difference).
		sb.append("  \"javaReads\": [\n");
		sb.append(readEntry(memory, space, "C5E_BM_1_1", 0x2000, 0x40));
		sb.append(",\n").append(readEntry(memory, space, "C5E_BM_1_2", 0x2040, 0x20));
		sb.append(",\n").append(readEntry(memory, space, "C5E_BM_2_4", 0x2080, 0x20));
		sb.append(",\n").append(readEntry(memory, space, "C5E_BM_127_127", 0x20C0, 0x40));
		sb.append(",\n").append(readEntry(memory, space, "C5E_BIT", 0x2100, 8));
		sb.append(",\n").append(readEntry(memory, space, "C5E_NOSRC", 0x2300, 8));
		sb.append("\n  ]\n}\n");

		File out = new File(outPath);
		File parentDir = out.getParentFile();
		if (parentDir != null) {
			parentDir.mkdirs();
		}
		try (PrintWriter pw = new PrintWriter(new FileWriter(out))) {
			pw.print(sb.toString());
		}
		println("C5E corpus written: " + out.getAbsolutePath());
	}

	// ---- DB table access through reflection -------------------------------------------

	private Object handle() throws Exception {
		Method m = nearestPublic(currentProgram.getClass(), "getDBHandle");
		return m.invoke(currentProgram);
	}

	private static Class<?> loadDbClass(String name) throws Exception {
		return Class.forName(name);
	}

	private static void putRecord(Object table, Object rec) throws Exception {
		for (Method m : table.getClass().getMethods()) {
			if ("putRecord".equals(m.getName()) && m.getParameterCount() == 1
				&& m.getParameterTypes()[0].isInstance(rec)) {
				m.setAccessible(true);
				m.invoke(table, rec);
				return;
			}
		}
		throw new NoSuchMethodException("putRecord");
	}

	private Object table(String name) throws Exception {
		Object h = handle();
		Method m = h.getClass().getMethod("getTable", String.class);
		m.setAccessible(true);
		return m.invoke(h, name);
	}

	private static List<Object> rows(Object table) throws Exception {
		Method m = nearestPublic(table.getClass(), "iterator");
		m.setAccessible(true);
		Object it = m.invoke(table);
		List<Object> out = new ArrayList<>();
		for (int guard = 0; guard < 100000; guard++) {
			Method hasNext = it.getClass().getMethod("hasNext");
			hasNext.setAccessible(true);
			if (!Boolean.TRUE.equals(hasNext.invoke(it))) {
				break;
			}
			Method next = it.getClass().getMethod("next");
			next.setAccessible(true);
			out.add(next.invoke(it));
		}
		return out;
	}

	private static Method nearestPublic(Class<?> type, String name, Class<?>... types)
			throws NoSuchMethodException {
		for (Class<?> c = type; c != null; c = c.getSuperclass()) {
			try {
				Method m = c.getDeclaredMethod(name, types);
				m.setAccessible(true);
				return m;
			}
			catch (NoSuchMethodException e) {
				// keep looking
			}
		}
		for (Class<?> i : type.getInterfaces()) {
			try {
				Method m = i.getMethod(name, types);
				m.setAccessible(true);
				return m;
			}
			catch (NoSuchMethodException e) {
				// keep looking
			}
		}
		throw new NoSuchMethodException(type.getName() + "." + name);
	}

	private static Object call(Object target, String name, Object... args) throws Exception {
		Class<?>[] types = new Class<?>[args.length];
		for (int i = 0; i < args.length; i++) {
			types[i] = args[i].getClass();
			if (args[i] instanceof Byte) {
				types[i] = byte.class;
			}
			else if (args[i] instanceof Integer) {
				types[i] = int.class;
			}
			else if (args[i] instanceof Long) {
				types[i] = long.class;
			}
		}
		return call(target, name, types, args);
	}

	private static Object call(Object target, String name, Class<?>[] types, Object... args)
			throws Exception {
		Method m = nearestPublic(target.getClass(), name, types);
		m.setAccessible(true);
		return m.invoke(target, args);
	}

	// ---- Java oracle reads -------------------------------------------------------------

	private static String readEntry(Memory memory, AddressSpace space, String name, long start,
			int length) {
		MemoryBlock block = memory.getBlock(name);
		StringBuilder hex = new StringBuilder();
		String note = "";
		try {
			if (block == null) {
				return String.format("    {\"name\":\"%s\",\"missingBlock\":true}", name);
			}
			byte[] buf = new byte[length];
			int n = block.getBytes(space.getAddress(start), buf);
			for (int i = 0; i < n; i++) {
				if (i > 0) {
					hex.append(',');
				}
				hex.append(buf[i] & 0xff);
			}
			note = "\"readCount\":" + n;
		}
		catch (MemoryAccessException e) {
			note = "\"exception\":\"MemoryAccessException\",\"message\":\""
				+ String.valueOf(e.getMessage()).replace('"', '\'') + "\"";
		}
		catch (Exception e) {
			note = "\"exception\":\"" + e.getClass().getSimpleName() + "\",\"message\":\""
				+ String.valueOf(e.getMessage()).replace('"', '\'') + "\"";
		}
		return String.format("    {\"name\":\"%s\",%s,\"bytes\":[%s]}", name, note, hex);
	}
}
