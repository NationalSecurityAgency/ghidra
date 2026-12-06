/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package db;

import static org.junit.Assert.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import org.junit.*;

import db.buffers.BufferMgr;
import db.buffers.LocalBufferFile;
import generic.test.AbstractGenericTest;
import ghidra.util.exception.AssertException;
import ghidra.util.task.TaskMonitor;

/**
 * Differential test of the kernel chained buffer against the Java implementation.
 * <p>
 * One fixed operation script is applied twice, once to a Java-backed buffer manager and
 * once to a native-backed one, in two fresh managers with the same buffer size.  Two
 * things are compared:
 * <ol>
 * <li>the trace of every chain content the script reads back, in order, so a semantic
 * difference is reported at the operation which produced it;</li>
 * <li>the buffer file written by {@code saveAs}, byte for byte, so the stored result is
 * compared and not only the in-memory view.  The only bytes excluded are the random file
 * id of the file header (offset 8, 8 bytes), which differs for every file by design.</li>
 * </ol>
 * A mismatch fails with the first differing offset and, for the file, the block which
 * contains it.
 */
public class ChainedBufferNativeDifferentialTest extends AbstractGenericTest {

	/** Block size of the saved file; 512 is the smallest size a buffer file accepts. */
	private static final int BUFFER_SIZE = 512;
	private static final int CACHE_SIZE = 4 * 1024 * 1024;

	/** File header: magic (8) then the random file id (8). */
	private static final int FILE_ID_OFFSET = 8;
	private static final int FILE_ID_LENGTH = 8;

	private static final String NATIVE_SWITCH = ChainedBufferNativeTest.NATIVE_SWITCH;
	private static final String DLL_PROPERTY = ChainedBufferNativeTest.DLL_PROPERTY;

	private static String savedSwitch;
	private static String savedDll;

	@BeforeClass
	public static void enableNativeImplementation() {
		savedSwitch = System.getProperty(NATIVE_SWITCH);
		savedDll = System.getProperty(DLL_PROPERTY);

		File dll = ChainedBufferNativeTest.findNativeDll();
		Assume.assumeTrue("native kernel DLL not found - build and install it first",
			dll != null);

		System.setProperty(DLL_PROPERTY, dll.getAbsolutePath());
	}

	@AfterClass
	public static void restoreProperties() {
		restore(NATIVE_SWITCH, savedSwitch);
		restore(DLL_PROPERTY, savedDll);
	}

	private static void restore(String name, String value) {
		if (value == null) {
			System.clearProperty(name);
		}
		else {
			System.setProperty(name, value);
		}
	}

	/**
	 * Run the script on both implementations and compare the read-back content and the
	 * stored buffer file.
	 * @throws Exception if the script or the comparison fails
	 */
	@Test
	public void testScriptedOperationsMatchTheJavaEngine() throws Exception {
		// LocalBufferFile refuses an existing file, so only the unique name is kept
		File javaFile = File.createTempFile("chained-java", ".gbf");
		File nativeFile = File.createTempFile("chained-native", ".gbf");
		assertTrue(javaFile.delete());
		assertTrue(nativeFile.delete());
		javaFile.deleteOnExit();
		nativeFile.deleteOnExit();
		try {
			Run javaRun = runScript(false, javaFile);
			Run nativeRun = runScript(true, nativeFile);

			assertEquals("buffer size of the two runs", javaRun.bufferSize,
				nativeRun.bufferSize);
			assertBytes("read-back trace", javaRun, nativeRun);

			assertBytes("saved buffer file", javaRun.file, nativeRun.file,
				FILE_ID_OFFSET, FILE_ID_OFFSET + FILE_ID_LENGTH);
		}
		finally {
			javaFile.delete();
			nativeFile.delete();
		}
	}

	/**
	 * Pin the one operation where the kernel answers differently from the Java
	 * implementation: {@code setSize(0, true)}.
	 * <p>
	 * Java reaches {@code shrink(0, ...)} and returns normally, leaving a chain whose
	 * length field is zero and which the same object can no longer be re-opened from (the
	 * constructor and the kernel {@code create} both reject a zero length chain). The kernel
	 * rejects the request with {@code Zero length buffer not permitted} and the shell wraps
	 * that in {@link AssertException}. The divergence is kept on purpose - a zero length
	 * chain is meaningless in this format and no product code asks for one - and pinned
	 * here so a future change has to make the decision again instead of drifting.
	 * <p>
	 * The random sequence generator never produces zero (see
	 * {@code randomSize(Random)}), so without this case the divergence would be uncovered.
	 * @throws Exception if the managers cannot be created
	 */
	@Test
	public void testKnownDivergenceOnZeroLengthSetSize() throws Exception {
		assertEquals("the Java implementation accepts a zero length buffer", "ok",
			zeroLengthOutcome(false));
		assertEquals("the kernel rejects a zero length buffer (known divergence)",
			AssertException.class.getName(), zeroLengthOutcome(true));
	}

	/**
	 * Shrink a 200 byte chain to zero on one implementation and report what happened.
	 * @param nativeImpl true to select the kernel buffer manager
	 * @return {@code "ok"}, or the class name of the exception that was thrown
	 * @throws Exception if the manager itself cannot be created
	 */
	private String zeroLengthOutcome(boolean nativeImpl) throws Exception {
		if (nativeImpl) {
			System.setProperty(NATIVE_SWITCH, "true");
		}
		else {
			System.clearProperty(NATIVE_SWITCH);
		}

		BufferMgr bufferMgr =
			new BufferMgr(BUFFER_SIZE, CACHE_SIZE, BufferMgr.DEFAULT_CHECKPOINT_COUNT);
		try {
			assertEquals("buffer manager implementation", nativeImpl,
				bufferMgr.getNativeHandle() != 0);

			ChainedBuffer cb = new ChainedBuffer(200, false, null, 0, bufferMgr);
			try {
				cb.put(0, pattern(200, 0x21));
				cb.setSize(0, true);
				assertEquals("length of the zero length chain", 0, cb.length());
				return "ok";
			}
			catch (RuntimeException e) {
				return e.getClass().getName();
			}
			finally {
				cb.delete();
			}
		}
		finally {
			bufferMgr.dispose();
		}
	}

	/**
	 * One run of the script against a fresh manager of the requested implementation.
	 * @param nativeImpl true to select the kernel buffer manager
	 * @param outFile file which receives the saved buffer file
	 * @return the read-back trace and the saved file content
	 * @throws Exception if the script fails
	 */
	private Run runScript(boolean nativeImpl, File outFile) throws Exception {
		if (nativeImpl) {
			System.setProperty(NATIVE_SWITCH, "true");
		}
		else {
			System.clearProperty(NATIVE_SWITCH);
		}

		BufferMgr bufferMgr =
			new BufferMgr(BUFFER_SIZE, CACHE_SIZE, BufferMgr.DEFAULT_CHECKPOINT_COUNT);
		try {
			boolean isNative = bufferMgr.getNativeHandle() != 0;
			assertEquals("buffer manager implementation", nativeImpl, isNative);

			ByteArrayOutputStream trace = new ByteArrayOutputStream();
			List<Snapshot> snapshots = new ArrayList<>();
			applyScript(bufferMgr, trace, snapshots);

			// The saved file must carry the block size this manager actually uses; both runs
			// are required to agree on it, otherwise the byte comparison is meaningless.
			int bufferSize = bufferMgr.getBufferSize();
			bufferMgr.saveAs(new LocalBufferFile(outFile, bufferSize), false,
				TaskMonitor.DUMMY);
			byte[] file = Files.readAllBytes(outFile.toPath());
			return new Run(trace.toByteArray(), file, bufferSize, snapshots);
		}
		finally {
			bufferMgr.dispose();
		}
	}

	/**
	 * The fixed operation script.  Every operation is deterministic, so both runs issue
	 * exactly the same sequence of buffer manager calls.
	 * @param mgr manager under test
	 * @param trace receives the content of every chain after each group of operations
	 * @throws IOException if an operation fails
	 */
	private void applyScript(BufferMgr mgr, ByteArrayOutputStream trace,
			List<Snapshot> snapshots) throws IOException {
		// A single-node chain: 200 bytes fit in one 512-byte node (507 data bytes)
		ChainedBuffer small = new ChainedBuffer(200, false, null, 0, mgr);
		snapshot("small created", small, trace, snapshots);
		small.put(0, pattern(200, 0x11));
		snapshot("small written", small, trace, snapshots);
		small.putInt(100, 0x11223344);
		small.putShort(198, (short) 0xbeef);
		small.putByte(0, (byte) 0x99);
		snapshot("small typed writes", small, trace, snapshots);
		small.fill(10, 190, (byte) 0x77);
		snapshot("small filled", small, trace, snapshots);
		small.fill(new ByteArrayInputStream(pattern(180, 0x44)));
		snapshot("small stream filled", small, trace, snapshots);

		// An index chain: 6 data nodes of 511 bytes plus a partial node
		int bigSize = ((BUFFER_SIZE - 1) * 6) + 3;
		ChainedBuffer big = new ChainedBuffer(bigSize, false, null, 0, mgr);
		snapshot("big created", big, trace, snapshots);
		big.put(0, pattern(bigSize, 0x22));
		snapshot("big written", big, trace, snapshots);
		big.put(BUFFER_SIZE - 16, pattern(64, 0x55));
		big.putLong(BUFFER_SIZE - 4, 0x0102030405060708L);
		big.fill(1, 1500, (byte) 0x33);
		big.fill(new ByteArrayInputStream(pattern(900, 0x66)));
		snapshot("big filled", big, trace, snapshots);

		// Structural operations: grow across the single-node boundary, shrink back and
		// grow again without preservation
		big.setSize(bigSize + (BUFFER_SIZE * 2), true);
		snapshot("big grown, data preserved", big, trace, snapshots);
		big.setSize(900, true);
		snapshot("big shrunk, data preserved", big, trace, snapshots);
		// Growing without preservation over a chain that was shrunk first leaves the ids of
		// the deleted nodes in the index page: the Java engine only rewrites a slot when it
		// allocates the node, so the page keeps naming nodes that are gone. Its in-memory
		// table says -1 (and reads zeros), while reopening the same id from those pages
		// throws "Invalid buffer" on every engine. Both runs must still produce the same
		// pages and the same bytes through the object, which is what a caller sees.
		big.setSize(1200, false);
		snapshot("big grown, data not preserved", big, trace, snapshots);

		// Split and append back
		ChainedBuffer tail = big.split(500);
		snapshot("big after split", big, trace, snapshots);
		snapshot("split tail", tail, trace, snapshots);
		big.append(tail);
		snapshot("big after append", big, trace, snapshots);

		// Deleting one chain must leave the other intact
		small.delete();
		snapshot("big after unrelated delete", big, trace, snapshots);
	}

	/**
	 * Number of random operations of one random run.
	 */
	private static final int RANDOM_STEPS = 200;

	/**
	 * Seeds of the random runs.  Every seed drives one independent comparison.
	 */
	private static final long[] RANDOM_SEEDS = { 0x5eed0001L, 0x5eed0002L, 0x5eed0003L };

	/**
	 * Run one random operation sequence per seed on both implementations and compare the
	 * read-back trace, the reported buffer counts and the stored buffer file.
	 * <p>
	 * The sequence is a pure function of the seed, so both runs issue exactly the same
	 * operations in the same order. It mixes the four structural operations (set size,
	 * split, append, fill), obfuscated and plain chains, read-only chains, and deletions
	 * that cross a checkpoint.
	 * @throws Exception if a run or a comparison fails
	 */
	@Test
	public void testRandomOperationSequencesMatchTheJavaEngine() throws Exception {
		for (long seed : RANDOM_SEEDS) {
			File javaFile = File.createTempFile("chained-random-java", ".gbf");
			File nativeFile = File.createTempFile("chained-random-native", ".gbf");
			assertTrue(javaFile.delete());
			assertTrue(nativeFile.delete());
			javaFile.deleteOnExit();
			nativeFile.deleteOnExit();
			try {
				Run javaRun = runRandom(seed, false, javaFile);
				Run nativeRun = runRandom(seed, true, nativeFile);

				assertEquals("buffer size of the two runs, seed " + seed, javaRun.bufferSize,
					nativeRun.bufferSize);
				assertBytes("read-back trace, seed " + seed, javaRun, nativeRun);
				assertBytes("saved buffer file, seed " + seed, javaRun.file, nativeRun.file,
					FILE_ID_OFFSET, FILE_ID_OFFSET + FILE_ID_LENGTH);
			}
			finally {
				javaFile.delete();
				nativeFile.delete();
			}
		}
	}

	/**
	 * One random run against a fresh manager of the requested implementation.
	 * @param seed seed of the operation sequence
	 * @param nativeImpl true to select the kernel buffer manager
	 * @param outFile file which receives the saved buffer file
	 * @return the read-back trace and the saved file content
	 * @throws Exception if a run fails
	 */
	private Run runRandom(long seed, boolean nativeImpl, File outFile) throws Exception {
		if (nativeImpl) {
			System.setProperty(NATIVE_SWITCH, "true");
		}
		else {
			System.clearProperty(NATIVE_SWITCH);
		}

		BufferMgr bufferMgr =
			new BufferMgr(BUFFER_SIZE, CACHE_SIZE, BufferMgr.DEFAULT_CHECKPOINT_COUNT);
		try {
			assertEquals("buffer manager implementation", nativeImpl,
				bufferMgr.getNativeHandle() != 0);

			ByteArrayOutputStream trace = new ByteArrayOutputStream();
			List<Snapshot> snapshots = new ArrayList<>();
			applyRandomScript(bufferMgr, trace, snapshots, new Random(seed));

			int bufferSize = bufferMgr.getBufferSize();
			bufferMgr.saveAs(new LocalBufferFile(outFile, bufferSize), false,
				TaskMonitor.DUMMY);
			byte[] file = Files.readAllBytes(outFile.toPath());
			return new Run(trace.toByteArray(), file, bufferSize, snapshots);
		}
		finally {
			bufferMgr.dispose();
		}
	}

	/**
	 * The random operation sequence of one seed.
	 * @param mgr manager under test
	 * @param trace receives the content of the chains and the outcome of every operation
	 * @param snapshots receives the position of every snapshot in the trace
	 * @param rnd source of the operation sequence
	 * @throws IOException if an operation fails
	 */
	private void applyRandomScript(BufferMgr mgr, ByteArrayOutputStream trace,
			List<Snapshot> snapshots, Random rnd) throws IOException {
		List<Holder> holders = new ArrayList<>();

		for (int step = 0; step < RANDOM_STEPS; step++) {
			int op = rnd.nextInt(12);
			Holder holder = holders.isEmpty() ? null : holders.get(rnd.nextInt(holders.size()));

			switch (op) {
				case 0: {
					int size = 1 + rnd.nextInt(3 * BUFFER_SIZE);
					Holder created = new Holder("c" + holders.size(), new ChainedBuffer(size,
						rnd.nextBoolean(), null, 0, mgr));
					if (rnd.nextInt(6) == 0) {
						created.readOnly = true;
						created.cb.setReadOnly();
					}
					holders.add(created);
					snapshot("create " + created.name, created.cb, trace, snapshots);
					break;
				}
				case 1: {
					if (holder == null) {
						break;
					}
					int offset = rnd.nextInt(holder.cb.length());
					int len = 1 + rnd.nextInt(Math.min(200, holder.cb.length() - offset));
					byte[] data = pattern(len, rnd.nextLong());
					writeOutcome(trace,
						() -> holder.cb.put(offset, data, 0, data.length));
					snapshot("write " + holder.name, holder.cb, trace, snapshots);
					break;
				}
				case 2: {
					if (holder == null) {
						break;
					}
					int offset = rnd.nextInt(holder.cb.length());
					int len = 1 + rnd.nextInt(holder.cb.length() - offset);
					int at = offset;
					byte[] read = outcomeOf(trace, () -> holder.cb.get(at, len));
					if (read != null) {
						writeBytes(trace, read);
					}
					break;
				}
				case 3: {
					if (holder == null) {
						break;
					}
					int from = rnd.nextInt(holder.cb.length());
					int to = from + rnd.nextInt(holder.cb.length() - from);
					byte fill = (byte) rnd.nextInt(256);
					writeOutcome(trace, () -> holder.cb.fill(from, to, fill));
					snapshot("fill range " + holder.name, holder.cb, trace, snapshots);
					break;
				}
				case 4: {
					if (holder == null) {
						break;
					}
					int len = 1 + rnd.nextInt(holder.cb.length());
					byte[] data = pattern(len, rnd.nextLong());
					writeOutcome(trace,
						() -> holder.cb.fill(new ByteArrayInputStream(data)));
					snapshot("fill stream " + holder.name, holder.cb, trace, snapshots);
					break;
				}
				case 5: {
					if (holder == null) {
						break;
					}
					int newSize = randomSize(rnd);
					boolean preserve = rnd.nextBoolean();
					writeOutcome(trace, () -> holder.cb.setSize(newSize, preserve));
					snapshot("setSize " + holder.name + " to " + newSize, holder.cb, trace,
						snapshots);
					break;
				}
				case 6: {
					if (holder == null || holder.cb.length() < 2) {
						break;
					}
					int offset = randomOffset(rnd, holder.cb.length());
					Holder source = holder;
					Holder tail = new Holder(source.name + "tail", null);
					ChainedBuffer split = outcomeOf(trace, () -> source.cb.split(offset));
					if (split != null) {
						tail.cb = split;
						holders.add(tail);
						snapshot("split " + source.name + " at " + offset, source.cb, trace,
							snapshots);
						snapshot("tail of " + source.name, tail.cb, trace, snapshots);
					}
					break;
				}
				case 7: {
					if (holder == null) {
						break;
					}
					Holder other = pickOther(rnd, holders, holder);
					if (other == null || other.readOnly || holder.readOnly) {
						break;
					}
					writeOutcome(trace, () -> holder.cb.append(other.cb));
					holders.remove(other);
					snapshot("append " + other.name + " onto " + holder.name, holder.cb, trace,
						snapshots);
					break;
				}
				case 8: {
					if (holder == null) {
						break;
					}
					writeOutcome(trace, () -> holder.cb.delete());
					holders.remove(holder);
					break;
				}
				case 9: {
					// A checkpoint between two runs of the script: a chain allocated under
					// one checkpoint must be deletable while another one is open.
					boolean created = mgr.checkpoint();
					writeInt(trace, created ? 1 : 0);
					if (holder == null) {
						break;
					}
					writeOutcome(trace, () -> holder.cb.delete());
					holders.remove(holder);
					break;
				}
				case 10: {
					if (holder == null) {
						break;
					}
					snapshot("inspect " + holder.name, holder.cb, trace, snapshots);
					break;
				}
				default: {
					// Reopen the chain from its id: the tables read back from the pages must
					// describe the same chain as the mirror of the live object.
					if (holder == null) {
						break;
					}
					int id = holder.cb.getId();
					ChainedBuffer reopened = outcomeOf(trace, () -> new ChainedBuffer(mgr, id));
					if (reopened != null) {
						snapshot("reopened " + holder.name, reopened, trace, snapshots);
						// Deleting through the reopened object frees the pages of the chain, so
						// the original object must not be used again: from here on it is the
						// same situation as an external delete, which both engines report as
						// "Invalid buffer" or as an expired handle.
						writeOutcome(trace, () -> reopened.delete());
						holders.remove(holder);
					}
					break;
				}
			}
		}

		for (Holder holder : holders) {
			snapshot("final " + holder.name, holder.cb, trace, snapshots);
		}
	}

	/**
	 * A size which stresses the single node and the index chain boundaries.
	 * @param rnd source of the size
	 * @return a positive size
	 */
	private static int randomSize(Random rnd) {
		switch (rnd.nextInt(6)) {
			case 0:
				return 1 + rnd.nextInt(16);
			case 1:
				return (BUFFER_SIZE - 5) + rnd.nextInt(4); // single node capacity +-2
			case 2:
				return (BUFFER_SIZE - 1) + rnd.nextInt(4); // first data node capacity +-2
			case 3:
				return ((BUFFER_SIZE - 1) * (1 + rnd.nextInt(5))) + rnd.nextInt(3);
			default:
				return 1 + rnd.nextInt(3 * BUFFER_SIZE);
		}
	}

	/**
	 * An offset which stresses the node boundaries of a chain.
	 * @param rnd source of the offset
	 * @param length length of the chain
	 * @return an offset inside the chain
	 */
	private static int randomOffset(Random rnd, int length) {
		int dataSpace = BUFFER_SIZE - 1;
		switch (rnd.nextInt(3)) {
			case 0: {
				int boundary = dataSpace * (1 + rnd.nextInt(Math.max(1, length / dataSpace)));
				return Math.min(length - 1, Math.max(0, boundary + rnd.nextInt(3) - 1));
			}
			default:
				return rnd.nextInt(length);
		}
	}

	/**
	 * Pick a holder other than the given one.
	 * @param rnd source of the choice
	 * @param holders candidates
	 * @param excluded holder to skip
	 * @return the other holder, or null when there is none
	 */
	private static Holder pickOther(Random rnd, List<Holder> holders, Holder excluded) {
		List<Holder> others = new ArrayList<>(holders);
		others.remove(excluded);
		return others.isEmpty() ? null : others.get(rnd.nextInt(others.size()));
	}

	/**
	 * Append the whole content of a chain to the trace, with its length and buffer count
	 * first.
	 * @param label name of the snapshot, used when a difference is reported
	 * @param cb chain to read
	 * @param trace destination
	 * @param snapshots receives the position of this snapshot in the trace
	 * @throws IOException if the read fails
	 */
	private static void snapshot(String label, ChainedBuffer cb, ByteArrayOutputStream trace,
			List<Snapshot> snapshots) throws IOException {
		byte[] content = cb.get(0, cb.length());
		snapshots.add(new Snapshot(label, trace.size() + 8, content.length));
		writeInt(trace, content.length);
		writeInt(trace, cb.getBufferCount());
		trace.write(content, 0, content.length);
	}

	/**
	 * Append a byte array to the trace, with its length first.
	 * @param trace destination
	 * @param bytes content
	 */
	private static void writeBytes(ByteArrayOutputStream trace, byte[] bytes) {
		writeInt(trace, bytes.length);
		trace.write(bytes, 0, bytes.length);
	}

	/**
	 * An operation of the random script, which may fail the way the implementation fails.
	 */
	private interface Operation {
		void run() throws Exception;
	}

	/**
	 * Run an operation and append its outcome to the trace, so both runs must agree on
	 * whether it succeeded and, when it failed, on the exception type.
	 * @param trace destination
	 * @param operation operation to run
	 */
	private static void writeOutcome(ByteArrayOutputStream trace, Operation operation) {
		String outcome;
		try {
			operation.run();
			outcome = "ok";
		}
		catch (Exception e) {
			outcome = e.getClass().getName();
		}
		byte[] text = outcome.getBytes(java.nio.charset.StandardCharsets.UTF_8);
		trace.write(text, 0, text.length);
		trace.write(0);
	}

	/**
	 * Run an operation which produces a value, recording its outcome in the trace.
	 * @param <T> type of the value
	 * @param trace destination
	 * @param operation operation to run
	 * @return the value, or null when the operation failed
	 */
	private static <T> T outcomeOf(ByteArrayOutputStream trace, java.util.concurrent.Callable<T> operation) {
		try {
			T value = operation.call();
			trace.write('o');
			trace.write('k');
			trace.write(0);
			return value;
		}
		catch (Exception e) {
			String name = e.getClass().getName();
			byte[] text = name.getBytes(java.nio.charset.StandardCharsets.UTF_8);
			trace.write(text, 0, text.length);
			trace.write(0);
			return null;
		}
	}

	/** One chain of a random run, with the name used in the trace. */
	private static final class Holder {
		private final String name;
		private ChainedBuffer cb;
		private boolean readOnly;

		Holder(String name, ChainedBuffer cb) {
			this.name = name;
			this.cb = cb;
		}
	}

	private static void writeInt(ByteArrayOutputStream out, int value) {
		out.write((value >>> 24) & 0xff);
		out.write((value >>> 16) & 0xff);
		out.write((value >>> 8) & 0xff);
		out.write(value & 0xff);
	}

	/**
	 * Deterministic pseudo random content with a fixed seed.
	 * @param len byte count
	 * @param seed seed of this pattern
	 * @return the content
	 */
	private static byte[] pattern(int len, long seed) {
		byte[] data = new byte[len];
		new Random(seed).nextBytes(data);
		return data;
	}

	/**
	 * Compare two byte arrays, reporting the first difference with its offset and, when
	 * the data is a buffer file, the block which holds the offset.
	 * @param what what is being compared
	 * @param expected Java engine result
	 * @param actual kernel result
	 * @param ignoreFrom first offset to skip, or -1
	 * @param ignoreTo first offset after the skipped range (exclusive), or -1
	 */
	private static void assertBytes(String what, byte[] expected, byte[] actual, int ignoreFrom,
			int ignoreTo) {
		int limit = Math.min(expected.length, actual.length);
		for (int i = 0; i < limit; i++) {
			if (ignoreFrom >= 0 && i >= ignoreFrom && i < ignoreTo) {
				continue;
			}
			if (expected[i] != actual[i]) {
				fail(String.format("%s differs at offset %d%s: java 0x%02x, native 0x%02x", what,
					i, blockHint(i), expected[i] & 0xff, actual[i] & 0xff));
			}
		}
		if (expected.length != actual.length) {
			fail(String.format("%s length differs: java %d bytes, native %d bytes (%s)", what,
				expected.length, actual.length, blockHint(limit)));
		}
	}

	private static String blockHint(int offset) {
		if (offset < 0 || offset < BUFFER_SIZE) {
			return "";
		}
		return String.format(" (block %d, offset %d within the block)", offset / BUFFER_SIZE,
			offset % BUFFER_SIZE);
	}

	/**
	 * Compare the read-back traces of the two runs, naming the snapshot which holds the
	 * first difference.
	 * @param what what is being compared
	 * @param expected Java engine run
	 * @param actual kernel run
	 */
	private static void assertBytes(String what, Run expected, Run actual) {
		int limit = Math.min(expected.trace.length, actual.trace.length);
		for (int i = 0; i < limit; i++) {
			if (expected.trace[i] != actual.trace[i]) {
				fail(String.format("%s differs at offset %d%s%s: java 0x%02x, native 0x%02x", what,
					i, describe(expected.snapshots, i), describe(actual.snapshots, i),
					expected.trace[i] & 0xff, actual.trace[i] & 0xff));
			}
		}
		if (expected.trace.length != actual.trace.length) {
			fail(String.format("%s length differs: java %d bytes, native %d bytes", what,
				expected.trace.length, actual.trace.length));
		}
	}

	/**
	 * Name the snapshot which holds a trace offset.
	 * @param snapshots recorded snapshots
	 * @param offset offset in the trace
	 * @return description, or the empty string when no snapshot holds the offset
	 */
	private static String describe(List<Snapshot> snapshots, int offset) {
		for (Snapshot snapshot : snapshots) {
			if (offset >= snapshot.start && offset < snapshot.start + snapshot.length) {
				return String.format(" [%s, chain offset %d]", snapshot.label,
					offset - snapshot.start);
			}
		}
		return "";
	}

	/** Result of one script run. */
	private static final class Run {
		private final byte[] trace;
		private final byte[] file;
		private final int bufferSize;
		private final List<Snapshot> snapshots;

		Run(byte[] trace, byte[] file, int bufferSize, List<Snapshot> snapshots) {
			this.trace = trace;
			this.file = file;
			this.bufferSize = bufferSize;
			this.snapshots = snapshots;
		}
	}

	/** Position and name of one snapshot inside the read-back trace. */
	private static final class Snapshot {
		private final String label;
		private final int start;
		private final int length;

		Snapshot(String label, int start, int length) {
			this.label = label;
			this.start = start;
			this.length = length;
		}
	}
}
