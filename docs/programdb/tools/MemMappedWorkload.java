// LS-1 C5e T11 workload -- memory-slice workload that creates and operates MAPPED
// memory blocks through the public Memory API.  It is the postScript of
// run-ls1-d4-bytecompare.ps1 (-Workload MemMappedWorkload.java), so the two legs
// (ghidra.db.nativeMem.enabled=false|true, the switch-on leg also pinning
// ghidra.db.nativeTable.enabled=true) run the SAME public-API sequence and the
// resulting databases are compared byte for byte and by table digest.
//
// Covered (design §4.1 T11 / O2 / O5):
//   * byte-mapped blocks: 1:1 (canonical enc 0), non-canonical 1:1 (enc 129, patched
//     into the Sub Memory Blocks row because the Java 1:1 encoding normalises to 0),
//     1:2 (enc 130), 2:4 (enc 260), 127:127 (enc 16383)
//   * bit-mapped block viewed over a source byte with bit pattern 0b1000_0001
//   * per block getBytes/putBytes; putBytes into the SOURCE block followed by a read
//     of the mapped view (read-through); putBytes into the mapped view followed by a
//     read of the source block (write-through)
//   * 1:1 mapped split (allowed by both oracles), join of the two mapped halves
//     (refused by both oracles: "Cannot join mapped blocks")
//   * convertToInitialized/convertToUninitialized on a mapped block (refused) and on
//     an ordinary uninitialized block (allowed, round trip)
//   * self-mapping ring, mutual ring (creation succeeds in both oracles; the read is
//     attempted and its failure recorded: the Java oracle recurses, the kernel
//     refuses), and a mapped block whose source address has no block (read fails)
//
// The adapter-level mapped test bit (MemoryMapDB.setMappedOracleForTests) is needed
// only while the mapped blocks are CREATED (the product adapter refuses mapped
// creation when the bit is off).  It is cleared immediately after creation so every
// read/write/structure step below runs the real leg path: Java walk with the switch
// off, kernel with the switch on.
//
// Marker lines all start with MEMD4_ (same contract as MemD4Workload.java), so
// run-ls1-d4-bytecompare.ps1's checks still apply:
//   MEMD4_SWITCH nativeMem=<true|false> onMap=<true|false>
//   MEMD4_OP <step> <detail...>
//   MEMD4_DONE blocks=<n> bytesChanged=<n>
// Per-step failures are recorded as "result=error class=... message=..." and never
// abort the workload, so the database comparison shows what actually happened.
//
// @category ProgramDB / Validation

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.ByteMappingScheme;
import ghidra.program.database.mem.MemoryMapDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

public class MemMappedWorkload extends GhidraScript {

	private Memory mem;
	private AddressSpace space;
	private long base;

	@Override
	public void run() throws Exception {
		mem = currentProgram.getMemory();
		space = currentProgram.getAddressFactory().getDefaultAddressSpace();
		boolean switchProp = Boolean.parseBoolean(
			System.getProperty("ghidra.db.nativeMem.enabled", "false"));
		boolean onMap = (mem instanceof MemoryMapDB) &&
			((MemoryMapDB) mem).isNativeMemEnabled();
		println("MEMD4_SWITCH nativeMem=" + switchProp + " onMap=" + onMap);

		base = regionBase();
		println("MEMD4_REGION base=0x" + Long.toHexString(base));

		long bytesChanged = 0;
		int tx = currentProgram.startTransaction("LS-1 C5e mapped workload");
		boolean committed = false;
		try {
			// ---- creation: the mapped test bit is on only for the create calls ------
			MemoryMapDB.setMappedOracleForTests(true);
			try {
				createBlocks();
			}
			finally {
				MemoryMapDB.setMappedOracleForTests(false);
			}
			// isMappedOracleForTests() is package-private; the bit was cleared in the
			// finally above, so this marker records that the per-step path is the real leg
			println("MEMD4_ORACLE creation=true post=cleared");

			// ---- reads: source, every mapped kind, bit view, rings, missing source ----
			readOp("C5E_SRC", 0, 0x100);
			readOp("C5E_BM_1_1", 0, 0x40);
			readOp("C5E_BM_129", 0, 0x40);
			readOp("C5E_BM_1_2", 0, 0x20);
			readOp("C5E_BM_2_4", 0, 0x20);
			readOp("C5E_BM_127_127", 0, 0x40);
			readOp("C5E_BIT", 0, 8);
			readOp("C5E_NOSRC", 0, 8);
			println("MEMD4_OP ringread begin name=C5E_SELF");
			readOp("C5E_SELF", 0, 8);
			println("MEMD4_OP ringread begin name=C5E_MUT_A");
			readOp("C5E_MUT_A", 0, 8);

			// ---- writes: source -> mapped read-through -----------------------------
			bytesChanged += writeOp("C5E_SRC", 0x10, new byte[] { (byte) 0xDE, (byte) 0xAD,
				(byte) 0xBE, (byte) 0xEF });
			readOp("C5E_BM_1_1", 0x10, 4);
			readOp("C5E_BM_129", 0x10, 4);

			// ---- writes: mapped -> source write-through ----------------------------
			bytesChanged += writeOp("C5E_BM_1_1", 0x20, new byte[] { 1, 2, 3, 4 });
			readOp("C5E_BM_1_1", 0x20, 4);
			readOp("C5E_SRC", 0x20, 4);

			bytesChanged += writeOp("C5E_BM_129", 0x08, new byte[] { 5, 6, 7, 8 });
			readOp("C5E_BM_129", 0x08, 4);
			readOp("C5E_SRC", 0x48, 4);

			bytesChanged += writeOp("C5E_BM_1_2", 0x00, new byte[] { 0x11, 0x12 });
			readOp("C5E_BM_1_2", 0x00, 4);
			readOp("C5E_SRC", 0x00, 8);

			bytesChanged += writeOp("C5E_BM_2_4", 0x00, new byte[] { 0x21, 0x22 });
			readOp("C5E_BM_2_4", 0x00, 4);
			readOp("C5E_SRC", 0x00, 8);

			// 127:127 needs a whole pattern (127 source bytes) per write: Java's
			// ByteMappingScheme.setBytes (ByteMappingScheme.java:290-296) computes
			// i = mappedByteCount - partialByteCount and never clamps it to len-cnt,
			// so a short write throws IndexOutOfBoundsException there. That Java-side
			// quirk is recorded in the README; the workload itself uses whole patterns
			// so both legs can be compared byte for byte.
			byte[] fullPattern = new byte[127];
			for (int i = 0; i < fullPattern.length; i++) {
				fullPattern[i] = (byte) (0x40 + i);
			}
			bytesChanged += writeOp("C5E_BM_127_127", 0x00, fullPattern);
			readOp("C5E_BM_127_127", 0x00, 0x40);
			readOp("C5E_SRC", 0x00, 8);

			bytesChanged += writeOp("C5E_BIT", 1, new byte[] { 1 });
			readOp("C5E_BIT", 0, 8);
			readOp("C5E_SRC", 0x80, 1);

			// ---- 1:1 mapped split, then join (both oracles refuse mapped join) ------
			splitOp();
			readOp("C5E_BM_1_1", 0, 0x20);
			readOp("C5E_BM_1_1.split", 0, 0x20);
			joinOp();

			// ---- init/uninit: mapped refused, ordinary block round trip --------------
			uninitOp("C5E_BM_2_4");
			initOp("C5E_BM_127_127");
			initOp("C5E_UNINIT");
			readOp("C5E_UNINIT", 0, 0x10);
			uninitOp("C5E_UNINIT");
			readOp("C5E_UNINIT", 0, 0x10);

			committed = true;
		}
		finally {
			currentProgram.endTransaction(tx, committed);
		}

		// GhidraScript holds its own transaction open around run(); end it before save.
		end(true);
		boolean saved = false;
		String saveErr = "";
		try {
			currentProgram.save("LS-1 C5e mapped workload", monitor);
			saved = true;
		}
		catch (Throwable t) {
			saveErr = t.getClass().getName() + ": " + oneLine(t.getMessage());
		}
		println("MEMD4_SAVE ok=" + saved + (saved ? "" : " error=" + saveErr));
		println("MEMD4_DONE blocks=" + mem.getBlocks().length + " bytesChanged=" +
			bytesChanged);
		println("MEMD4_FILEBYTES " + hasAnyFileBytes(mem));
		println("MEMD4_MAPPEDBLOCKS " + countMapped(mem));
	}

	// ---- region and block creation -----------------------------------------------

	private Address addr(long off) {
		return space.getAddress(base + off);
	}

	/** First 0x10000-aligned address at or above the highest default-space block end. */
	private long regionBase() {
		long end = 0;
		for (MemoryBlock b : mem.getBlocks()) {
			if (b.getStart().getAddressSpace() != space) {
				continue;
			}
			long e = b.getEnd() != null ? b.getEnd().getOffset() + 1 : b.getStart().getOffset();
			if (e > end) {
				end = e;
			}
		}
		long b = (end + 0xFFFFL) & ~0xFFFFL;
		// 64-bit default spaces end at 0xffffffffffffffff, which reads back as -1 here;
		// test the top of the chosen region by asking the space for it instead of doing
		// signed arithmetic on the max offset.
		if (b < 0) {
			throw new IllegalStateException("region base overflow above 0x" +
				Long.toHexString(end));
		}
		try {
			space.getAddress(b + 0x5000L);
		}
		catch (RuntimeException e) {
			throw new IllegalStateException("no free 0x5000-byte region above 0x" +
				Long.toHexString(end) + ": " + e.getMessage());
		}
		return b;
	}

	private void createBlocks() throws Exception {
		byte[] data = new byte[0x100];
		for (int i = 0; i < data.length; i++) {
			data[i] = (byte) (i * 7 + 1);
		}
		data[0x80] = (byte) 0x81;
		MemoryBlock src = mem.createInitializedBlock("C5E_SRC", addr(0), 0x100, (byte) 0,
			monitor, false);
		src.setPermissions(true, true, false);
		mem.setBytes(src.getStart(), data);
		println("MEMD4_CREATE name=C5E_SRC start=0x" + Long.toHexString(base) +
			" size=0x100 initialized=" + src.isInitialized());

		MemoryBlock f11 = createByte("C5E_BM_1_1", 0x1000, 0x00, 0x40, null);
		MemoryBlock f129 = createByte("C5E_BM_129", 0x1040, 0x40, 0x40, null);
		createByte("C5E_BM_1_2", 0x1080, 0x00, 0x20, new ByteMappingScheme(1, 2));
		createByte("C5E_BM_2_4", 0x10C0, 0x00, 0x20, new ByteMappingScheme(2, 4));
		createByte("C5E_BM_127_127", 0x1100, 0x00, 0x7F, new ByteMappingScheme(127, 127));

		MemoryBlock bit = mem.createBitMappedBlock("C5E_BIT", addr(0x1200),
			src.getStart().add(0x80), 8, false);
		bit.setPermissions(true, true, false);
		println("MEMD4_CREATE name=C5E_BIT start=0x" + Long.toHexString(base + 0x1200) +
			" size=0x8 source=0x" + Long.toHexString(src.getStart().getOffset() + 0x80) +
			" type=" + bit.getType());

		// rings: creation is accepted; reads are attempted above and their failures recorded
		createByte("C5E_SELF", 0x2000, 0x2000, 0x20, null);
		createByte("C5E_MUT_A", 0x2020, 0x2040, 0x20, null);
		createByte("C5E_MUT_B", 0x2040, 0x2020, 0x20, null);

		// missing source: base+0x3800 has no block
		createByte("C5E_NOSRC", 0x3000, 0x3800, 0x20, null);

		MemoryBlock uninit = mem.createUninitializedBlock("C5E_UNINIT", addr(0x4000), 0x100,
			false);
		println("MEMD4_CREATE name=C5E_UNINIT start=0x" + Long.toHexString(base + 0x4000) +
			" size=0x100 initialized=" + uninit.isInitialized());

		// non-canonical 1:1 (enc 129): patch the persisted sub-block row's data1 column
		int patched = patchEnc129(f129, 129);
		println("MEMD4_PATCH block=C5E_BM_129 data1=129 rows=" + patched);
		println("MEMD4_PATCH block=C5E_BM_1_1 data1=0 rows=1");
	}

	private MemoryBlock createByte(String name, long startOff, long sourceOff, long len,
			ByteMappingScheme scheme) throws Exception {
		MemoryBlock b = mem.createByteMappedBlock(name, addr(startOff), addr(sourceOff), len,
			scheme, false);
		b.setPermissions(true, true, false);
		println("MEMD4_CREATE name=" + name + " start=0x" +
			Long.toHexString(base + startOff) + " source=0x" + Long.toHexString(base + sourceOff) +
			" size=0x" + Long.toHexString(len) + " scheme=" +
			(scheme == null ? "1:1(null)" : scheme.toString()) + " type=" + b.getType());
		return b;
	}

	// ---- per-step operations (failures recorded, never fatal) ---------------------

	private void readOp(String name, long offset, int len) {
		String head = "MEMD4_OP read name=" + name + " offset=0x" + Long.toHexString(offset) +
			" len=" + len;
		try {
			MemoryBlock b = mem.getBlock(name);
			if (b == null) {
				println(head + " result=missing-block");
				return;
			}
			byte[] buf = new byte[len];
			int n = b.getBytes(b.getStart().add(offset), buf);
			println(head + " result=ok n=" + n + " hex=" + hex(buf, n));
		}
		catch (Throwable t) {
			println(head + " result=error class=" + t.getClass().getName() + " message=" +
				oneLine(t.getMessage()));
		}
	}

	private long writeOp(String name, long offset, byte[] bytes) {
		String head = "MEMD4_OP write name=" + name + " offset=0x" + Long.toHexString(offset) +
			" len=" + bytes.length;
		try {
			MemoryBlock b = mem.getBlock(name);
			if (b == null) {
				println(head + " result=missing-block");
				return 0;
			}
			int n = b.putBytes(b.getStart().add(offset), bytes);
			println(head + " result=ok written=" + n);
			return n;
		}
		catch (Throwable t) {
			println(head + " result=error class=" + t.getClass().getName() + " message=" +
				oneLine(t.getMessage()));
			return 0;
		}
	}

	private void splitOp() {
		try {
			MemoryBlock b = mem.getBlock("C5E_BM_1_1");
			mem.split(b, b.getStart().add(0x20));
			MemoryBlock first = mem.getBlock("C5E_BM_1_1");
			MemoryBlock second = mem.getBlock("C5E_BM_1_1.split");
			println("MEMD4_OP split name=C5E_BM_1_1 at=+0x20 result=ok first=" +
				describe(first) + " second=" + describe(second));
		}
		catch (Throwable t) {
			println("MEMD4_OP split name=C5E_BM_1_1 at=+0x20 result=error class=" +
				t.getClass().getName() + " message=" + oneLine(t.getMessage()));
		}
	}

	private void joinOp() {
		try {
			MemoryBlock first = mem.getBlock("C5E_BM_1_1");
			MemoryBlock second = mem.getBlock("C5E_BM_1_1.split");
			MemoryBlock joined = mem.join(first, second);
			println("MEMD4_OP join first=C5E_BM_1_1 second=C5E_BM_1_1.split result=ok size=0x" +
				Long.toHexString(joined.getSize()));
		}
		catch (Throwable t) {
			println("MEMD4_OP join first=C5E_BM_1_1 second=C5E_BM_1_1.split result=error class=" +
				t.getClass().getName() + " message=" + oneLine(t.getMessage()));
		}
	}

	private void initOp(String name) {
		String head = "MEMD4_OP init name=" + name + " value=0x5a";
		try {
			MemoryBlock b = mem.getBlock(name);
			mem.convertToInitialized(b, (byte) 0x5A);
			println(head + " result=ok initialized=" + mem.getBlock(name).isInitialized());
		}
		catch (Throwable t) {
			println(head + " result=error class=" + t.getClass().getName() + " message=" +
				oneLine(t.getMessage()));
		}
	}

	private void uninitOp(String name) {
		String head = "MEMD4_OP uninit name=" + name;
		try {
			MemoryBlock b = mem.getBlock(name);
			mem.convertToUninitialized(b);
			println(head + " result=ok initialized=" + mem.getBlock(name).isInitialized());
		}
		catch (Throwable t) {
			println(head + " result=error class=" + t.getClass().getName() + " message=" +
				oneLine(t.getMessage()));
		}
	}

	// ---- enc 129 patch: Sub Memory Blocks data1 column (col 4) ---------------------

	private int patchEnc129(MemoryBlock block, int newData1) throws Exception {
		Object blockTable = table("Memory Blocks");
		Object subTable = table("Sub Memory Blocks");
		long key = -1;
		for (Object rec : rows(blockTable)) {
			if (block.getName().equals(call(rec, "getString", 0))) {
				key = ((Number) call(rec, "getKey")).longValue();
			}
		}
		int patched = 0;
		for (Object rec : rows(subTable)) {
			long parent = ((Number) call(rec, "getLongValue", 0)).longValue();
			int subType = ((Byte) call(rec, "getByteValue", 1)).byteValue() & 0xff;
			int data1 = ((Number) call(rec, "getIntValue", 4)).intValue();
			if (parent == key && subType == 1 && data1 == 0) {
				call(rec, "setIntValue", new Class<?>[] { int.class, int.class }, 4, newData1);
				putRecord(subTable, rec);
				patched++;
			}
		}
		return patched;
	}

	// ---- DB table access through reflection -------------------------------------------

	private Object handle() throws Exception {
		Method m = nearestPublic(currentProgram.getClass(), "getDBHandle");
		return m.invoke(currentProgram);
	}

	private static void putRecord(Object table, Object rec) throws Exception {
		for (Method m : table.getClass().getMethods()) {
			if ("putRecord".equals(m.getName()) && m.getParameterCount() == 1 &&
				m.getParameterTypes()[0].isInstance(rec)) {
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

	// ---- small helpers ---------------------------------------------------------------

	private static String hex(byte[] buf, int n) {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < n; i++) {
			if (i > 0) {
				sb.append(' ');
			}
			sb.append(String.format("%02x", buf[i] & 0xff));
		}
		return sb.toString();
	}

	private static String oneLine(String s) {
		return s == null ? "null" : s.replace('\r', ' ').replace('\n', ' ');
	}

	private static String describe(MemoryBlock b) {
		if (b == null) {
			return "null";
		}
		return b.getName() + "@0x" + Long.toHexString(b.getStart().getOffset()) + "+0x" +
			Long.toHexString(b.getSize());
	}

	private static boolean hasAnyFileBytes(Memory memory) {
		for (MemoryBlock b : memory.getBlocks()) {
			for (ghidra.program.model.mem.MemoryBlockSourceInfo info : b.getSourceInfos()) {
				if (info.getFileBytes().isPresent()) {
					return true;
				}
			}
		}
		return false;
	}

	private static int countMapped(Memory memory) {
		int n = 0;
		for (MemoryBlock b : memory.getBlocks()) {
			if (b.isMapped()) {
				n++;
			}
		}
		return n;
	}
}
