// L0 step 4 concurrency regression driver (DA36).
//
// Reproduces the two defects the user reported on 2026-11-27:
//   F1  BufferMgr.releaseBuffer()'s native branch took no locks while writing the shared
//       instance plane (BufferMgr.java:381-398 plane()/planeOf() return ONE byte[]), so two
//       concurrent releases silently swapped 4 KiB payloads into each other's cache slot.
//   F3  ffi_bmgr.rs took the manager out of the handle table for the duration of a call
//       (take_bm/put_bm), so a second concurrent call on the same handle failed with
//       "handle is in use" / GN_E_ILLEGAL_STATE, which the facade turned into a permanently
//       corrupted manager.
//
// Both defects are invisible to every earlier gate because those drivers are single threaded.
// This driver hammers one manager from several threads and checks CONTENT, not return codes:
// a clobbered plane shows up as a buffer whose bytes belong to another buffer.
//
// Run (java mode):
//   java -cp <ghidra jars>;<classes> BufferMgrConcurrencyTest
// Run (native mode):
//   java --enable-native-access=ALL-UNNAMED -Dghidra.db.nativeBufferMgr.enabled=true \
//        -Dghidra.db.nativeBufferMgr.dll=<path to build\rust-target\release\ghidra_native.dll> \
//        -cp <ghidra jars>;<classes> BufferMgrConcurrencyTest
//
// Exit 0 = all checks passed, 1 = at least one failed.
// The driver is deliberately package-less (it reaches BufferMgr through reflection, exactly like
// BufferMgrDualModeTest.java) so it compiles against the shipped jars.

import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import db.buffers.BufferMgr;
import db.buffers.DataBuffer;

public class BufferMgrConcurrencyTest {

	private static final String ENABLED_PROPERTY = "ghidra.db.nativeBufferMgr.enabled";

	// Same fixture the unit tests use, except the cache is large enough to hold every buffer so
	// a mismatch can only be a data-plane race, never an eviction.
	private static final int REQUESTED_BUFFER_SIZE = 256;
	private static final long APPROX_CACHE_SIZE = 4L << 20;
	private static final int MAX_UNDOS = 8;

	private static final int NBUF = 24;
	private static final int THREADS = 4;
	private static final int ROUNDS = 120;

	private static String mode = "java";
	private static BufferMgr mgr;
	private static int bufferSize;
	private static int passes;
	private static int failures;

	public static void main(String[] args) {
		mode = detectMode();
		info("run threads=" + THREADS + " rounds=" + ROUNDS + " buffers=" + NBUF + " requestedBufferSize="
			+ REQUESTED_BUFFER_SIZE + " approxCacheSize=" + APPROX_CACHE_SIZE + " maxUndos=" + MAX_UNDOS);

		run("1.ctor", BufferMgrConcurrencyTest::step1Ctor);
		run("2.seed", BufferMgrConcurrencyTest::step2Seed);
		run("3.clean", BufferMgrConcurrencyTest::step3ConcurrentClean);
		run("4.dirty", BufferMgrConcurrencyTest::step4ConcurrentDirty);
		run("5.create", BufferMgrConcurrencyTest::step5ConcurrentCreate);
		run("6.health", BufferMgrConcurrencyTest::step6Health);

		info("summary passes=" + passes + " fails=" + failures);
		info("downcalls=" + downcalls());
		System.out.println("CONC RESULT: " + (failures == 0 ? "PASS" : "FAIL") + " " + failures);
		System.exit(failures == 0 ? 0 : 1);
	}

	// ---------------------------------------------------------------- steps

	private static void step1Ctor() throws Exception {
		mgr = newManager();
		bufferSize = mgr.getBufferSize();
		step("1.ctor", bufferSize >= REQUESTED_BUFFER_SIZE && mgr.getLockCount() == 0,
			"bufferSize=" + bufferSize + " lockCount=" + mgr.getLockCount() + " corrupted=" + mgr.isCorrupted());
	}

	/** Fill NBUF distinct buffers so a plane swap is detectable by content alone. */
	private static void step2Seed() throws Exception {
		for (int id = 0; id < NBUF; id++) {
			DataBuffer b = mgr.createBuffer();
			byte[] expect = payload(id, 0);
			b.put(0, expect);
			int streamId = b.getId();
			mgr.releaseBuffer(b);
			synchronized (LIVE) {
				LIVE.add(new Slot(streamId, expect));
			}
		}
		int bad = 0;
		for (Slot s : LIVE) {
			if (!Arrays.equals(s.expect, readBuffer(s.id))) {
				++bad;
			}
		}
		step("2.seed", bad == 0 && LIVE.size() == NBUF,
			"buffers=" + LIVE.size() + " contentMismatch=" + bad + " bufferSize=" + bufferSize);
	}

	/**
	 * Clean path: get -> verify -> release, several threads over disjoint buffers. With the
	 * unlocked release the shared plane is refilled by a neighbour between planeOf() and the
	 * downcall, so the released payload lands in the wrong slot (or another buffer's payload
	 * lands here) and the next verification sees foreign bytes: silent corruption, no exception.
	 */
	private static void step3ConcurrentClean() throws Exception {
		AtomicInteger mismatch = new AtomicInteger();
		AtomicInteger errors = new AtomicInteger();
		AtomicReference<Throwable> firstError = new AtomicReference<>();
		AtomicBoolean stop = new AtomicBoolean();
		CountDownLatch ready = new CountDownLatch(THREADS);
		CountDownLatch go = new CountDownLatch(1);
		List<Thread> threads = new ArrayList<>();
		for (int t = 0; t < THREADS; t++) {
			final int tid = t;
			Thread th = new Thread(() -> {
				ready.countDown();
				await(go);
				try {
					for (int round = 0; round < ROUNDS && !stop.get(); round++) {
						for (int k = tid; k < LIVE.size(); k += THREADS) {
							Slot s;
							synchronized (LIVE) {
								s = LIVE.get(k);
							}
							DataBuffer b = mgr.getBuffer(s.id);
							byte[] got = new byte[b.length()];
							b.get(0, got);
							if (!Arrays.equals(got, s.expect)) {
								mismatch.incrementAndGet();
								stop.set(true);
							}
							mgr.releaseBuffer(b);
						}
					}
				}
				catch (Throwable e) {
					errors.incrementAndGet();
					firstError.compareAndSet(null, e);
				}
			}, "clean-" + t);
			th.setDaemon(true);
			threads.add(th);
			th.start();
		}
		ready.await();
		go.countDown();
		for (Thread th : threads) {
			th.join(120_000);
		}
		step("3.clean", mismatch.get() == 0 && errors.get() == 0,
			"threads=" + THREADS + " contentMismatch=" + mismatch.get() + " threadErrors=" + errors.get()
				+ " firstError=" + describe(firstError.get()));
	}

	/**
	 * Dirty path: get -> put(fresh payload) -> release, which the original Java takes under
	 * snapshotLock and then this. The payload written here is what the release must store.
	 */
	private static void step4ConcurrentDirty() throws Exception {
		AtomicInteger mismatch = new AtomicInteger();
		AtomicInteger errors = new AtomicInteger();
		AtomicReference<Throwable> firstError = new AtomicReference<>();
		AtomicBoolean stop = new AtomicBoolean();
		CountDownLatch ready = new CountDownLatch(THREADS);
		CountDownLatch go = new CountDownLatch(1);
		List<Thread> threads = new ArrayList<>();
		for (int t = 0; t < THREADS; t++) {
			final int tid = t;
			Thread th = new Thread(() -> {
				ready.countDown();
				await(go);
				try {
					for (int round = 0; round < ROUNDS && !stop.get(); round++) {
						for (int k = tid; k < LIVE.size(); k += THREADS) {
							Slot s;
							synchronized (LIVE) {
								s = LIVE.get(k);
							}
							byte[] fresh = payload(s.id, round + 1);
							DataBuffer b = mgr.getBuffer(s.id);
							b.put(0, fresh);
							mgr.releaseBuffer(b);
							synchronized (LIVE) {
								s.expect = fresh;
							}
							byte[] back = readBuffer(s.id);
							if (!Arrays.equals(back, fresh)) {
								mismatch.incrementAndGet();
								stop.set(true);
							}
						}
					}
				}
				catch (Throwable e) {
					errors.incrementAndGet();
					firstError.compareAndSet(null, e);
				}
			}, "dirty-" + t);
			th.setDaemon(true);
			threads.add(th);
			th.start();
		}
		ready.await();
		go.countDown();
		for (Thread th : threads) {
			th.join(180_000);
		}
		step("4.dirty", mismatch.get() == 0 && errors.get() == 0,
			"threads=" + THREADS + " contentMismatch=" + mismatch.get() + " threadErrors=" + errors.get()
				+ " firstError=" + describe(firstError.get()));
	}

	/** createBuffer() shares the same plane and lock nesting; run it against the release traffic. */
	private static void step5ConcurrentCreate() throws Exception {
		AtomicInteger created = new AtomicInteger();
		AtomicInteger mismatch = new AtomicInteger();
		AtomicInteger errors = new AtomicInteger();
		AtomicReference<Throwable> firstError = new AtomicReference<>();
		CountDownLatch go = new CountDownLatch(1);
		List<Thread> threads = new ArrayList<>();
		// one creator
		Thread creator = new Thread(() -> {
			await(go);
			try {
				for (int i = 0; i < ROUNDS; i++) {
					DataBuffer nb = mgr.createBuffer();
					byte[] p = payload(nb.getId(), 0);
					nb.put(0, p);
					int id = nb.getId();
					mgr.releaseBuffer(nb);
					synchronized (LIVE) {
						LIVE.add(new Slot(id, p));
					}
					created.incrementAndGet();
				}
			}
			catch (Throwable e) {
				errors.incrementAndGet();
				firstError.compareAndSet(null, e);
			}
		}, "creator");
		creator.setDaemon(true);
		threads.add(creator);
		// readers/releasers
		for (int t = 0; t < THREADS; t++) {
			final int tid = t;
			Thread th = new Thread(() -> {
				await(go);
				try {
					for (int round = 0; round < ROUNDS; round++) {
						List<Slot> snapshot;
						synchronized (LIVE) {
							snapshot = new ArrayList<>(LIVE);
						}
						for (int k = tid; k < snapshot.size(); k += THREADS) {
							Slot s = snapshot.get(k);
							DataBuffer b = mgr.getBuffer(s.id);
							byte[] got = new byte[b.length()];
							b.get(0, got);
							if (!Arrays.equals(got, s.expect)) {
								mismatch.incrementAndGet();
							}
							mgr.releaseBuffer(b);
						}
					}
				}
				catch (Throwable e) {
					errors.incrementAndGet();
					firstError.compareAndSet(null, e);
				}
			}, "mix-" + t);
			th.setDaemon(true);
			threads.add(th);
			th.start();
		}
		creator.start();
		go.countDown();
		for (Thread th : threads) {
			th.join(180_000);
		}
		step("5.create", mismatch.get() == 0 && errors.get() == 0 && created.get() == ROUNDS,
			"created=" + created.get() + " contentMismatch=" + mismatch.get() + " threadErrors=" + errors.get()
				+ " firstError=" + describe(firstError.get()));
	}

	/** The reported failure mode was a transient race permanently poisoning the manager. */
	private static void step6Health() throws Exception {
		int bad = 0;
		for (Slot s : LIVE) {
			if (!Arrays.equals(s.expect, readBuffer(s.id))) {
				++bad;
			}
		}
		step("6.health", !mgr.isCorrupted() && mgr.getLockCount() == 0 && bad == 0,
			"corrupted=" + mgr.isCorrupted() + " lockCount=" + mgr.getLockCount() + " buffers=" + LIVE.size()
				+ " finalMismatch=" + bad);
	}

	// ---------------------------------------------------------------- fixture

	private static final List<Slot> LIVE = new ArrayList<>();

	private static final class Slot {
		final int id;
		volatile byte[] expect;

		Slot(int id, byte[] expect) {
			this.id = id;
			this.expect = expect;
		}
	}

	/** Deterministic payload: distinct per buffer id and per round. */
	private static byte[] payload(int id, int round) {
		byte[] p = new byte[bufferSize];
		int s = (id * 131) + (round * 17) + 1;
		for (int i = 0; i < p.length; i++) {
			s = (s * 1103515245) + 12345;
			p[i] = (byte) (s >>> 16);
		}
		return p;
	}

	private static byte[] readBuffer(int id) throws Exception {
		DataBuffer b = mgr.getBuffer(id);
		try {
			byte[] got = new byte[b.length()];
			b.get(0, got);
			return got;
		}
		finally {
			mgr.releaseBuffer(b);
		}
	}

	private static BufferMgr newManager() throws Exception {
		Object[][] variants = {
			{ new Class<?>[] { int.class, long.class, int.class },
				new Object[] { REQUESTED_BUFFER_SIZE, APPROX_CACHE_SIZE, MAX_UNDOS }, "BufferMgr(int,long,int)" },
			{ new Class<?>[] { int.class }, new Object[] { REQUESTED_BUFFER_SIZE }, "BufferMgr(int)" },
			{ new Class<?>[] {}, new Object[] {}, "BufferMgr()" } };
		Throwable last = null;
		for (Object[] variant : variants) {
			Class<?>[] types = (Class<?>[]) variant[0];
			Object[] args = (Object[]) variant[1];
			Constructor<?> ctor;
			try {
				ctor = BufferMgr.class.getConstructor(types);
			}
			catch (NoSuchMethodException e) {
				last = e;
				continue;
			}
			try {
				ctor.trySetAccessible();
				BufferMgr m = (BufferMgr) ctor.newInstance(args);
				info("ctor=" + variant[2]);
				return m;
			}
			catch (InvocationTargetException e) {
				Throwable cause = e.getCause();
				throw cause instanceof Exception ? (Exception) cause : new RuntimeException(cause);
			}
		}
		throw new IllegalStateException("no usable BufferMgr constructor", last);
	}

	// ---------------------------------------------------------------- plumbing

	private static void await(CountDownLatch latch) {
		try {
			latch.await();
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
	}

	private interface Body {
		void run() throws Exception;
	}

	private static void run(String name, Body body) {
		try {
			body.run();
		}
		catch (Throwable t) {
			step(name, false, "exception=" + describe(t));
		}
	}

	private static void step(String name, boolean pass, String detail) {
		if (pass) {
			++passes;
		}
		else {
			++failures;
		}
		System.out.println("MODE=" + mode + "  " + name + "  " + (pass ? "PASS" : "FAIL") + "  " + detail);
	}

	private static void info(String text) {
		System.out.println("MODE=" + mode + "  INFO " + text);
	}

	private static String describe(Throwable t) {
		if (t == null) {
			return "none";
		}
		String msg = t.getMessage();
		return t.getClass().getSimpleName() + (msg == null ? "" : ":" + msg);
	}

	private static String detectMode() {
		String raw = System.getProperty(ENABLED_PROPERTY, "false").trim();
		boolean enabled = "true".equalsIgnoreCase(raw) || "1".equals(raw);
		return enabled ? "native" : "java";
	}

	private static String downcalls() {
		try {
			Class<?> c = Class.forName("db.buffers.NativeBufferMgrBackend");
			return String.valueOf(c.getMethod("downcallCount").invoke(null));
		}
		catch (Throwable t) {
			return "n/a(" + describe(t) + ")";
		}
	}
}