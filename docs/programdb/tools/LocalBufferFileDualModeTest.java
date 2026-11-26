package db.buffers;

import java.io.File;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Dual-mode test driver for {@link LocalBufferFile}.
 * <p>
 * Runs the same scenarios against the Java implementation and against the native
 * implementation (selected with -Dghidra.db.nativeBuffers.enabled=true) so that the two
 * modes can be compared.  Plain main(), no JUnit.
 * <p>
 * Usage:
 *
 * <pre>
 * java -cp &lt;cp&gt; -Dghidra.db.nativeBuffers.enabled=&lt;true|false&gt; \
 *      --enable-native-access=ALL-UNNAMED db.buffers.LocalBufferFileDualModeTest \
 *      write &lt;outDir&gt;
 * java -cp &lt;cp&gt; -Dghidra.db.nativeBuffers.enabled=&lt;true|false&gt; \
 *      --enable-native-access=ALL-UNNAMED db.buffers.LocalBufferFileDualModeTest \
 *      read &lt;file.gbf&gt;
 * </pre>
 *
 * The write command produces two files: {@code mode.gbf} (no free blocks) and
 * {@code mode-free.gbf} (free chain 6 -> 7) so the on-disk free-list region can be
 * compared between modes as well.
 */
public class LocalBufferFileDualModeTest {

	/** bufferSize used by the scenarios; blockSize is BUFFER_SIZE + 5 = 4096 */
	private static final int BUFFER_SIZE = 4091;

	/** number of payload blocks in the no-free-file scenario */
	private static final int PAYLOAD_BLOCKS = 5;

	/** number of payload blocks in the free-list-file scenario */
	private static final int FREE_PAYLOAD_BLOCKS = 6;

	/** buffer count of the free-list-file scenario (payload 0..5 + free 6,7) */
	private static final int FREE_BUFFER_COUNT = 8;

	private static int failures = 0;

	private LocalBufferFileDualModeTest() {
		// no instances
	}

	/**
	 * Driver entry point.
	 * @param args command and path
	 * @throws Exception on any failure
	 */
	public static void main(String[] args) throws Exception {
		if (args.length < 2) {
			System.err.println(
				"usage: LocalBufferFileDualModeTest write <outDir> | read <file.gbf>");
			System.exit(2);
		}
		System.out.println("PROPERTY_NATIVE_ENABLED="
			+ System.getProperty("ghidra.db.nativeBuffers.enabled"));
		String command = args[0];
		File path = new File(args[1]);
		if ("write".equals(command)) {
			write(path);
		}
		else if ("read".equals(command)) {
			read(path);
		}
		else {
			System.err.println("unknown command: " + command);
			System.exit(2);
		}
	}

	/**
	 * Run both write scenarios: a buffer file without free blocks, then a buffer file
	 * with a two-block free chain written to disk.
	 * @param outDir output directory
	 * @throws Exception on any failure
	 */
	private static void write(File outDir) throws Exception {
		if (!outDir.isDirectory() && !outDir.mkdirs()) {
			throw new IllegalStateException("cannot create directory " + outDir);
		}
		writePlainFile(outDir);
		writeFreeListFile(outDir);
		System.out.println("RESULT " + (failures == 0 ? "PASS" : "FAIL"));
	}

	/**
	 * Scenario 1: no free blocks, two parameters.
	 * @param outDir output directory
	 * @throws Exception on any failure
	 */
	private static void writePlainFile(File outDir) throws Exception {
		File file = new File(outDir, "mode.gbf");
		if (file.exists() && !file.delete()) {
			throw new IllegalStateException("cannot delete " + file);
		}

		LocalBufferFile bf = new LocalBufferFile(file, BUFFER_SIZE);
		step("create", file.isFile(), file.getAbsolutePath());
		System.out.println("NATIVE_BACKED=" + bf.isNativeBacked());

		byte[][] expected = new byte[PAYLOAD_BLOCKS][];
		for (int i = 0; i < PAYLOAD_BLOCKS; i++) {
			byte[] payload = new byte[BUFFER_SIZE];
			Arrays.fill(payload, (byte) (i * 31 + 7));
			DataBuffer buf = new DataBuffer(BUFFER_SIZE);
			buf.setData(payload);
			buf.setId(100 + i);
			buf.setEmpty(false);
			bf.put(buf, i);
			expected[i] = payload;
		}
		step("put-blocks", bf.getIndexCount() == PAYLOAD_BLOCKS,
			"count=" + bf.getIndexCount());

		DataBuffer empty = new DataBuffer();
		empty.setEmpty(true);
		empty.setId(-1);
		bf.put(empty, PAYLOAD_BLOCKS);
		step("put-empty", bf.getIndexCount() == PAYLOAD_BLOCKS + 1,
			"index=" + PAYLOAD_BLOCKS + " count=" + bf.getIndexCount());

		bf.putFreeBlock(PAYLOAD_BLOCKS + 1, -1);
		bf.truncate(PAYLOAD_BLOCKS + 1);
		step("free-then-truncate", bf.getIndexCount() == PAYLOAD_BLOCKS + 1,
			"count=" + bf.getIndexCount() + " frees=" + join(bf.getFreeIndexes()));

		bf.setParameter("alpha", 1);
		bf.setParameter("beta", 2);
		step("params", bf.getParameterNames().length == 2
				&& bf.getParameter("alpha") == 1 && bf.getParameter("beta") == 2,
			"names=" + join(bf.getParameterNames()));

		bf.close();
		step("close", true, "");

		LocalBufferFile readBf = new LocalBufferFile(file, true);
		System.out.println("REOPEN_NATIVE_BACKED=" + readBf.isNativeBacked());
		step("reopen-count", readBf.getIndexCount() == PAYLOAD_BLOCKS + 1,
			"count=" + readBf.getIndexCount());
		step("reopen-bufsize", readBf.getBufferSize() == BUFFER_SIZE,
			"bufsize=" + readBf.getBufferSize());

		boolean blocksOK = true;
		StringBuilder blockDetail = new StringBuilder();
		for (int i = 0; i < PAYLOAD_BLOCKS; i++) {
			DataBuffer buf = new DataBuffer(BUFFER_SIZE);
			readBf.get(buf, i);
			boolean ok = !buf.isEmpty() && buf.getId() == 100 + i
					&& Arrays.equals(buf.getData(), expected[i]);
			blocksOK &= ok;
			blockDetail.append(i).append(ok ? ":PASS" : ":FAIL").append(' ');
		}
		step("reopen-blocks", blocksOK, blockDetail.toString().trim());

		DataBuffer block5 = new DataBuffer(BUFFER_SIZE);
		readBf.get(block5, PAYLOAD_BLOCKS);
		step("reopen-empty-block5", block5.isEmpty() && block5.getId() == -1,
			"empty=" + block5.isEmpty() + " id=" + block5.getId());

		int[] frees = readBf.getFreeIndexes();
		System.out.println("FREES=" + join(frees));
		step("reopen-frees", frees.length == 0, "frees=" + join(frees));

		String[] names = readBf.getParameterNames();
		System.out.println("REOPEN_PARAMS=" + join(names));
		step("reopen-params", names.length == 2 && readBf.getParameter("alpha") == 1
				&& readBf.getParameter("beta") == 2,
			"names=" + join(names) + " alpha=" + readBf.getParameter("alpha")
					+ " beta=" + readBf.getParameter("beta"));

		int bufferSize = readBf.getBufferSize();
		readBf.close();

		byte[] bytes = Files.readAllBytes(file.toPath());
		System.out.println("SIZE=" + bytes.length + " BUFSIZE=" + bufferSize);
		System.out.println("LEN=" + bytes.length);
		System.out.println("SHA=" + sha256(bytes));
		System.out.println("SHA_NOFILEID=" + sha256(zeroFileId(bytes)));
	}

	/**
	 * Scenario 2: blocks 0..5 plus an explicit two-block free chain 6 -> 7.
	 * @param outDir output directory
	 * @throws Exception on any failure
	 */
	private static void writeFreeListFile(File outDir) throws Exception {
		File file = new File(outDir, "mode-free.gbf");
		if (file.exists() && !file.delete()) {
			throw new IllegalStateException("cannot delete " + file);
		}

		LocalBufferFile bf = new LocalBufferFile(file, BUFFER_SIZE);
		System.out.println("NATIVE_BACKED_FREE=" + bf.isNativeBacked());
		byte[][] expected = new byte[FREE_PAYLOAD_BLOCKS][];
		for (int i = 0; i < FREE_PAYLOAD_BLOCKS; i++) {
			byte[] payload = new byte[BUFFER_SIZE];
			Arrays.fill(payload, (byte) (i * 31 + 7));
			DataBuffer buf = new DataBuffer(BUFFER_SIZE);
			buf.setData(payload);
			buf.setId(200 + i);
			buf.setEmpty(false);
			bf.put(buf, i);
			expected[i] = payload;
		}
		bf.putFreeBlock(6, 7);
		bf.putFreeBlock(7, -1);
		bf.setFreeIndexes(new int[] {6, 7});
		step("free-put", bf.getIndexCount() == FREE_BUFFER_COUNT,
			"count=" + bf.getIndexCount());
		bf.close();

		LocalBufferFile readBf = new LocalBufferFile(file, true);
		step("free-reopen-count", readBf.getIndexCount() == FREE_BUFFER_COUNT,
			"count=" + readBf.getIndexCount());
		int[] frees = readBf.getFreeIndexes();
		System.out.println("FREES2=" + join(frees));
		step("free-reopen-frees", Arrays.equals(frees, new int[] {6, 7}),
			"frees=" + join(frees));
		boolean blocksOK = true;
		for (int i = 0; i < FREE_PAYLOAD_BLOCKS; i++) {
			DataBuffer buf = new DataBuffer(BUFFER_SIZE);
			readBf.get(buf, i);
			blocksOK &= !buf.isEmpty() && buf.getId() == 200 + i
					&& Arrays.equals(buf.getData(), expected[i]);
		}
		step("free-reopen-blocks", blocksOK, "0.." + (FREE_PAYLOAD_BLOCKS - 1));
		boolean freeEmpty = true;
		for (int i = FREE_PAYLOAD_BLOCKS; i < FREE_BUFFER_COUNT; i++) {
			DataBuffer buf = new DataBuffer(BUFFER_SIZE);
			readBf.get(buf, i);
			freeEmpty &= buf.isEmpty() && buf.getId() == -1;
		}
		step("free-reopen-free-blocks", freeEmpty,
			"blocks " + FREE_PAYLOAD_BLOCKS + ".." + (FREE_BUFFER_COUNT - 1) + " empty");
		readBf.close();

		byte[] bytes = Files.readAllBytes(file.toPath());
		System.out.println("LEN2=" + bytes.length);
		System.out.println("SHA2=" + sha256(bytes));
		System.out.println("SHA2_NOFILEID=" + sha256(zeroFileId(bytes)));
	}

	/**
	 * Run the read scenario against an existing buffer file.  Both write layouts are
	 * detected via {@link LocalBufferFile#getIndexCount()}.
	 * @param file buffer file (.gbf)
	 * @throws Exception on any failure
	 */
	private static void read(File file) throws Exception {
		LocalBufferFile bf = new LocalBufferFile(file, true);
		System.out.println("NATIVE_BACKED=" + bf.isNativeBacked());
		int count = bf.getIndexCount();
		System.out.println("COUNT=" + count);
		System.out.println("BUFSIZE=" + bf.getBufferSize());

		boolean freeLayout = count == FREE_BUFFER_COUNT;
		int payloadBlocks = freeLayout ? FREE_PAYLOAD_BLOCKS : PAYLOAD_BLOCKS;
		int idBase = freeLayout ? 200 : 100;

		String[] names = bf.getParameterNames();
		String[] sortedNames = names.clone();
		Arrays.sort(sortedNames);
		StringBuilder params = new StringBuilder();
		for (String name : sortedNames) {
			if (params.length() > 0) {
				params.append(',');
			}
			params.append(name).append('=').append(bf.getParameter(name));
		}
		System.out.println("PARAMS=" + params);
		System.out.println("FREES=" + join(bf.getFreeIndexes()));

		boolean allOK = (freeLayout || count >= PAYLOAD_BLOCKS)
				&& bf.getBufferSize() == BUFFER_SIZE;
		for (int i = 0; i < payloadBlocks; i++) {
			byte[] payload = new byte[BUFFER_SIZE];
			Arrays.fill(payload, (byte) (i * 31 + 7));
			DataBuffer buf = new DataBuffer(BUFFER_SIZE);
			bf.get(buf, i);
			boolean ok = !buf.isEmpty() && buf.getId() == idBase + i
					&& Arrays.equals(buf.getData(), payload);
			System.out.println("BLOCK" + i + " " + (ok ? "PASS" : "FAIL"));
			allOK &= ok;
		}
		if (freeLayout) {
			int[] frees = bf.getFreeIndexes();
			boolean freesOK = Arrays.equals(frees, new int[] {6, 7});
			System.out.println("FREES_CHECK " + (freesOK ? "PASS" : "FAIL"));
			allOK &= freesOK;
			boolean freeEmpty = true;
			for (int i = FREE_PAYLOAD_BLOCKS; i < FREE_BUFFER_COUNT; i++) {
				DataBuffer buf = new DataBuffer(BUFFER_SIZE);
				bf.get(buf, i);
				boolean ok = buf.isEmpty() && buf.getId() == -1;
				System.out.println("FREE_BLOCK" + i + " " + (ok ? "PASS" : "FAIL"));
				freeEmpty &= ok;
			}
			allOK &= freeEmpty;
		}
		else {
			boolean paramsOK = names.length == 2
					&& Integer.valueOf(1).equals(bf.getParameter("alpha"))
					&& Integer.valueOf(2).equals(bf.getParameter("beta"));
			System.out.println("PARAMS_CHECK " + (paramsOK ? "PASS" : "FAIL"));
			allOK &= paramsOK;
		}
		bf.close();
		System.out.println("RESULT " + (allOK ? "PASS" : "FAIL"));
	}

	/**
	 * Record a scenario step result.
	 * @param name step name
	 * @param pass true when the step succeeded
	 * @param detail step detail
	 */
	private static void step(String name, boolean pass, String detail) {
		if (!pass) {
			failures++;
		}
		System.out.println("STEP " + name + " " + (pass ? "PASS" : "FAIL") + " " + detail);
	}

	private static byte[] zeroFileId(byte[] bytes) {
		byte[] normalized = bytes.clone();
		int limit = Math.min(16, normalized.length);
		for (int i = 8; i < limit; i++) {
			normalized[i] = 0;
		}
		return normalized;
	}

	private static String join(int[] values) {
		StringBuilder sb = new StringBuilder();
		for (int value : values) {
			if (sb.length() > 0) {
				sb.append(',');
			}
			sb.append(value);
		}
		return sb.toString();
	}

	private static String join(String[] values) {
		StringBuilder sb = new StringBuilder();
		for (String value : values) {
			if (sb.length() > 0) {
				sb.append(',');
			}
			sb.append(value);
		}
		return sb.toString();
	}

	private static String sha256(byte[] bytes) throws Exception {
		MessageDigest digest = MessageDigest.getInstance("SHA-256");
		byte[] hash = digest.digest(bytes);
		StringBuilder sb = new StringBuilder();
		for (byte b : hash) {
			sb.append(String.format("%02x", b));
		}
		return sb.toString();
	}
}