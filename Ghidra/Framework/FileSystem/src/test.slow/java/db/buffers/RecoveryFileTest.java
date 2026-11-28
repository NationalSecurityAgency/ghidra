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
package db.buffers;

import static org.junit.Assert.*;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Field;
import java.util.concurrent.atomic.AtomicBoolean;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.Logger;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;
import org.apache.logging.log4j.core.layout.PatternLayout;
import org.junit.*;

import db.DBChangeSet;
import db.DBFileListener;
import db.Database;
import generic.test.AbstractGenericTest;
import ghidra.framework.store.db.PrivateDatabase;
import ghidra.util.datastruct.IntSet;
import ghidra.util.task.TaskMonitor;
import utilities.util.FileUtilities;

public class RecoveryFileTest extends AbstractGenericTest {

	private static int BUFFER_SIZE = LocalBufferFile.getRecommendedBufferSize(500);

	private static final File testDir = new File(AbstractGenericTest.getTestDirectoryPath(), "test");

	/**
	 * Constructor for RecoveryFileTest.
	 * @param arg0
	 */
	public RecoveryFileTest() {
		super();
	}

	@Before
	public void setUp() throws Exception {

		FileUtilities.deleteDir(testDir);
		testDir.mkdir();
	}

	@After
	public void tearDown() throws Exception {
		FileUtilities.deleteDir(testDir);

	}

	/**
	 *
	 * File created:
	 *   bufferCnt buffers are filled with data, -bufferID stored at offset 0
	 *
	 * Recovery snapshot taken after each transaction.
	 * Transaction 1:
	 *   growCnt buffers are added with data, -bufferID stored at offset 0
	 * Transaction 2:
	 *   all odd numbered buffers between 1 and bufferCnt-1 are deleted/freed
	 *   +bufferID stored at offset 0 for buffers 0, 40, 80 ... <bufferCnt-1>
	 * Transaction 3:
	 *   +bufferID stored at offset 0 for buffers 20, 60, 100 ... <bufferCnt-1>
	 * Transaction 4:
	 *   +bufferID stored at offset 0 for buffers 10, 30, 50 ... <bufferCnt-1>
	 *
	 * @param bufferCnt
	 * @param growCnt
	 * @return
	 * @throws Exception
	 */
	private BufferMgr init(int bufferCnt, int growCnt) throws Exception {

		BufferMgr bufferMgr = null;
		boolean success = false;
		try {

			LocalBufferFile bf = PrivateDatabase.createDatabase(testDir, new DBFileListener() {
				@Override
				public void versionCreated(Database db, int version) {

				}
			}, BUFFER_SIZE);

			bufferMgr = new BufferMgr(BUFFER_SIZE, 16 * 1024, 4);

			// Add data buffers to original file
			for (int i = 0; i < bufferCnt; i++) {
				DataBuffer buf = bufferMgr.createBuffer();
				buf.putInt(0, -i); // store negative index value
				bufferMgr.releaseBuffer(buf);
			}

			bufferMgr.saveAs(bf, true, TaskMonitor.DUMMY);

			// Grow file if requested
			int modCnt = 0;
			int newBufferCnt = bufferCnt + growCnt;
			for (int i = bufferCnt; i < newBufferCnt; i++) {
				DataBuffer buf = bufferMgr.createBuffer();
				buf.putInt(0, -i); // store negative index value
				bufferMgr.releaseBuffer(buf);
				++modCnt;
			}
			bufferCnt = newBufferCnt;
			System.out.println("Added " + modCnt + " buffers");
			bufferMgr.checkpoint();

			bufferMgr.takeRecoverySnapshot(null, TaskMonitor.DUMMY);

			assertTrue(RecoveryMgr.canRecover(bf));

			// Remove every other buffer (build-up free list)
			modCnt = 0;
			for (int i = 1; i < bufferCnt; i += 2) {
				bufferMgr.deleteBuffer(i);
				++modCnt;
			}
			System.out.println("Deleted " + modCnt + " buffers");

			modCnt = 0;
			for (int i = 0; i < bufferCnt; i += 40) {
				DataBuffer buf = bufferMgr.getBuffer(i);
				buf.putInt(0, i); // store positive index value
				bufferMgr.releaseBuffer(buf);
				++modCnt;
			}
			System.out.println("Modified " + modCnt + " buffers");
			bufferMgr.checkpoint();

			bufferMgr.takeRecoverySnapshot(null, TaskMonitor.DUMMY);

			assertTrue(RecoveryMgr.canRecover(bf));

			modCnt = 0;
			for (int i = 20; i < bufferCnt; i += 40) {
				DataBuffer buf = bufferMgr.getBuffer(i);
				buf.putInt(0, i); // store positive index value
				bufferMgr.releaseBuffer(buf);
				++modCnt;
			}
			System.out.println("Modified " + modCnt + " buffers");
			bufferMgr.checkpoint();

			assertTrue(bufferMgr.takeRecoverySnapshot(null, TaskMonitor.DUMMY));

			assertTrue(RecoveryMgr.canRecover(bf));

			modCnt = 0;
			for (int i = 10; i < bufferCnt; i += 20) {
				DataBuffer buf = bufferMgr.getBuffer(i);
				buf.putInt(0, i); // store positive index value
				bufferMgr.releaseBuffer(buf);
				++modCnt;
			}
			System.out.println("Modified " + modCnt + " buffers");
			bufferMgr.checkpoint();

			assertTrue(bufferMgr.takeRecoverySnapshot(null, TaskMonitor.DUMMY));

			assertTrue(RecoveryMgr.canRecover(bf));

			success = true;
		}
		finally {
			if (!success && bufferMgr != null) {
				bufferMgr.dispose();
			}
		}

		return bufferMgr;
	}

	@Test
	public void testRecovery() throws Exception {

		BufferMgr bufferMgr = null;
		BufferMgr bufferMgr2 = null;
		try {

			// Make sure we stress the RecoveryFile storage
			int bufferCnt = BUFFER_SIZE * 10;

			bufferMgr = init(bufferCnt, BUFFER_SIZE);
			bufferCnt += BUFFER_SIZE;

			PrivateDatabase pdb = new PrivateDatabase(testDir);
			pdb.refresh();
			assertTrue(pdb.canRecover());

			// Leave first file open so that recovery files are not removed
			// Open a new instance to verify recovery

			LocalBufferFile bf2 = pdb.openBufferFileForUpdate();

			assertTrue(RecoveryMgr.canRecover(bf2));

			bufferMgr2 = new BufferMgr(bf2);

			assertTrue(bufferMgr2.recover(TaskMonitor.DUMMY));

			assertTrue(bufferMgr2.canSave());

			assertEquals(bufferCnt,
				bufferMgr2.getAllocatedBufferCount() + bufferMgr2.getFreeBufferCount());

			for (int i = 1; i < bufferCnt; i += 2) {
				try {
					bufferMgr2.getBuffer(i);
					Assert.fail("Expected deleted buffer: " + i);
				}
				catch (IOException e) {
					// Ignore
				}
			}

			for (int i = 0; i < bufferCnt; i += 10) {
				DataBuffer buf = bufferMgr2.getBuffer(i);
				assertEquals(buf.getInt(0), i);
				bufferMgr2.releaseBuffer(buf);
			}

		}
		finally {
			if (bufferMgr != null) {
				bufferMgr.dispose();
			}
			if (bufferMgr2 != null) {
				bufferMgr2.dispose();
			}
		}

	}

	@Test
	public void testRecoveryWithSave() throws Exception {

		BufferMgr bufferMgr = null;
		BufferMgr bufferMgr2 = null;
		BufferMgr bufferMgr3 = null;
		try {

			// Make sure we stress the RecoveryFile storage
			int bufferCnt = BUFFER_SIZE * 10;

			bufferMgr = init(bufferCnt, BUFFER_SIZE);
			bufferCnt += BUFFER_SIZE;

			PrivateDatabase pdb = new PrivateDatabase(testDir);
			pdb.refresh();
			assertTrue(pdb.canRecover());

			// Leave first file open so that recovery files are not removed
			// Open a new instance to verify recovery

			LocalBufferFile bf2 = pdb.openBufferFileForUpdate();

			assertTrue(RecoveryMgr.canRecover(bf2));

			bufferMgr2 = new BufferMgr(bf2);

			assertTrue(bufferMgr2.recover(TaskMonitor.DUMMY));

			assertTrue(bufferMgr2.canSave());

			bufferMgr2.save(null, null, TaskMonitor.DUMMY);

			// Open saved file and check content

			LocalBufferFile bf3 = pdb.openBufferFile();

			bufferMgr3 = new BufferMgr(bf3);

			assertEquals(bufferCnt,
				bufferMgr3.getAllocatedBufferCount() + bufferMgr3.getFreeBufferCount());

			for (int i = 1; i < bufferCnt; i += 2) {
				try {
					bufferMgr3.getBuffer(i);
					Assert.fail("Expected deleted buffer: " + i);
				}
				catch (IOException e) {
					// Ignore
				}
			}

			for (int i = 0; i < bufferCnt; i += 10) {
				DataBuffer buf = bufferMgr3.getBuffer(i);
				assertEquals(buf.getInt(0), i);
				bufferMgr3.releaseBuffer(buf);
			}

		}
		finally {
			if (bufferMgr != null) {
				bufferMgr.dispose();
			}
			if (bufferMgr2 != null) {
				bufferMgr2.dispose();
			}
			if (bufferMgr3 != null) {
				bufferMgr3.dispose();
			}
		}

	}

	@Test
	public void testRecoveryAfterUndo() throws Exception {

		BufferMgr bufferMgr = null;
		BufferMgr bufferMgr2 = null;
		try {
			// Make sure we stress the RecoveryFile storage
			int bufferCnt = BUFFER_SIZE * 10;

			bufferMgr = init(bufferCnt, BUFFER_SIZE);
			bufferCnt += BUFFER_SIZE;

			bufferMgr.undo(true);

			assertTrue(bufferMgr.takeRecoverySnapshot(null, TaskMonitor.DUMMY));

			PrivateDatabase pdb = new PrivateDatabase(testDir);
			pdb.refresh();
			assertTrue(pdb.canRecover());

			// Leave first file open so that recovery files are not removed
			// Open a new instance to verify recovery

			LocalBufferFile bf2 = pdb.openBufferFileForUpdate();

			assertTrue(RecoveryMgr.canRecover(bf2));

			bufferMgr2 = new BufferMgr(bf2);

			assertTrue(bufferMgr2.recover(TaskMonitor.DUMMY));

			assertTrue(bufferMgr2.canSave());

			assertEquals(bufferCnt,
				bufferMgr2.getAllocatedBufferCount() + bufferMgr2.getFreeBufferCount());

			for (int i = 1; i < bufferCnt; i += 2) {
				try {
					bufferMgr2.getBuffer(i);
					Assert.fail("Expected deleted buffer: " + i);
				}
				catch (IOException e) {
					// Ignore
				}
			}

			for (int i = 0; i < bufferCnt; i += 20) {
				DataBuffer buf = bufferMgr2.getBuffer(i);
				assertEquals(buf.getInt(0), i);
				bufferMgr2.releaseBuffer(buf);
			}

			for (int i = 10; i < bufferCnt; i += 20) {
				DataBuffer buf = bufferMgr2.getBuffer(i);
				assertEquals(buf.getInt(0), -i);
				bufferMgr2.releaseBuffer(buf);
			}

		}
		finally {
			if (bufferMgr != null) {
				bufferMgr.dispose();
			}
			if (bufferMgr2 != null) {
				bufferMgr2.dispose();
			}
		}
	}

	@Test
	public void testRecoveryAfterMultiUndo() throws Exception {

		BufferMgr bufferMgr = null;
		BufferMgr bufferMgr2 = null;
		try {
			// Make sure we stress the RecoveryFile storage
			int bufferCnt = BUFFER_SIZE * 10;

			bufferMgr = init(bufferCnt, BUFFER_SIZE);

			bufferMgr.undo(true);
			bufferMgr.undo(true);
			bufferMgr.undo(true);
			bufferMgr.undo(true);

			assertTrue(bufferMgr.takeRecoverySnapshot(null, TaskMonitor.DUMMY));

			PrivateDatabase pdb = new PrivateDatabase(testDir);
			pdb.refresh();
			assertTrue(pdb.canRecover());

			// Leave first file open so that recovery files are not removed
			// Open a new instance to verify recovery

			LocalBufferFile bf2 = pdb.openBufferFileForUpdate();

			assertTrue(RecoveryMgr.canRecover(bf2));

			bufferMgr2 = new BufferMgr(bf2);

			assertTrue(bufferMgr2.recover(TaskMonitor.DUMMY));

			assertTrue(bufferMgr2.canSave());

			assertEquals(bufferCnt,
				bufferMgr2.getAllocatedBufferCount() + bufferMgr2.getFreeBufferCount());

			for (int i = 0; i < bufferCnt; i++) {
				DataBuffer buf = bufferMgr2.getBuffer(i);
				assertEquals(buf.getInt(0), -i);
				bufferMgr2.releaseBuffer(buf);
			}

		}
		finally {
			if (bufferMgr != null) {
				bufferMgr.dispose();
			}
			if (bufferMgr2 != null) {
				bufferMgr2.dispose();
			}
		}
	}

	@Test
	public void testStartSnapshotFailureRollsBackSlot() throws Exception {
		LocalBufferFile bf = createSource();
		BufferMgr mgr = new BufferMgr(bf);
		try {
			RecoveryMgr recovery = new RecoveryMgr(mgr);
			setField(recovery, "snapshotIndex", 1);
			File[] snapshots = (File[]) getField(recovery, "snapshotFiles");
			snapshots[0] = new File(testDir, "missing/snapshotA.grf");
			try {
				recovery.startSnapshot(0, new int[0], null, TaskMonitor.DUMMY);
				fail("Expected snapshot start failure");
			}
			catch (IOException expected) { }
			assertEquals(1, getField(recovery, "snapshotIndex"));
			assertNull(getField(recovery, "activeFile"));
		}
		finally {
			mgr.dispose();
		}
	}

	@Test
	public void testEndSnapshotPropagatesCloseFailure() throws Exception {
		LocalBufferFile bf = createSource();
		BufferMgr mgr = new BufferMgr(bf);
		try {
			RecoveryMgr recovery = new RecoveryMgr(mgr);
			File snapshot = new File(testDir, "snapshotA.grf");
			boolean[] failClose = { true };
			RecoveryFile failing = new RecoveryFile(bf, snapshot, true) {
				@Override
				void close() throws IOException {
					if (failClose[0]) {
						throw new IOException("close failed");
					}
					super.close();
				}
			};
			failing.setIndexCount(0);
			failing.setFreeIndexList(new int[0]);
			setField(recovery, "activeFile", failing);
			setField(recovery, "oldIndexSet", new IntSet(0));
			setField(recovery, "snapshotIndex", 0);
			try {
				recovery.endSnapshot(true);
				fail("Expected close failure");
			}
			catch (Exception expected) {
				assertEquals("close failed", expected.getMessage());
			}
			finally {
				failClose[0] = false;
				failing.close();
			}
		}
		finally {
			mgr.dispose();
		}
	}

	@Test
	public void testAbortRemovesSnapshotAndChangeSet() throws Exception {
		LocalBufferFile bf = createSource();
		BufferMgr mgr = new BufferMgr(bf);
		try {
			RecoveryMgr recovery = new RecoveryMgr(mgr);
			recovery.startSnapshot(0, new int[0], null, TaskMonitor.DUMMY);
			File[] snapshots = (File[]) getField(recovery, "snapshotFiles");
			File[] changes = (File[]) getField(recovery, "changeFiles");
			assertTrue(changes[0].createNewFile());
			recovery.endSnapshot(false);
			assertFalse(snapshots[0].exists());
			assertFalse(changes[0].exists());
		}
		finally {
			mgr.dispose();
		}
	}

	@Test
	public void testDeleteFailureWarnsAndClearRemainsBestEffort() throws Exception {
		LocalBufferFile bf = createSource();
		BufferMgr mgr = new BufferMgr(bf);
		try {
			RecoveryMgr recovery = new RecoveryMgr(mgr);
			File[] snapshots = (File[]) getField(recovery, "snapshotFiles");
			File[] changes = (File[]) getField(recovery, "changeFiles");
			assertTrue(snapshots[0].mkdir());
			assertTrue(new File(snapshots[0], "locked").createNewFile());
			assertTrue(changes[0].mkdir());
			assertTrue(new File(changes[0], "locked").createNewFile());
			AtomicBoolean warned = new AtomicBoolean();
			Logger logger = (Logger) LogManager.getLogger(RecoveryMgr.class);
			AbstractAppender appender = new AbstractAppender("recovery-warn-test", null,
				PatternLayout.createDefaultLayout(), false, Property.EMPTY_ARRAY) {
				@Override
				public void append(LogEvent event) {
					if (event.getLevel() == Level.WARN) {
						warned.set(true);
					}
				}
			};
			appender.start();
			logger.addAppender(appender);
			try {
				recovery.clear();
			}
			finally {
				logger.removeAppender(appender);
				appender.stop();
			}
			assertTrue("delete failure must WARN", warned.get());
		}
		finally {
			mgr.dispose();
		}
	}

	@Test
	public void testSameTimestampDiscardsBothAndMissingChangeDoesNotRecover() throws Exception {
		LocalBufferFile bf = createSource();
		BufferMgr mgr = new BufferMgr(bf);
		BufferMgr recovered = null;
		try {
			RecoveryMgr recovery = new RecoveryMgr(mgr);
			DBChangeSet changeSet = new DBChangeSet() {
				@Override
				public void read(db.DBHandle dbh) { }
				@Override
				public void write(db.DBHandle dbh, boolean recoverySave) { }
			};
			recovery.startSnapshot(0, new int[0], changeSet, TaskMonitor.DUMMY);
			recovery.endSnapshot(true);
			recovery.startSnapshot(0, new int[0], changeSet, TaskMonitor.DUMMY);
			recovery.endSnapshot(true);
			File[] snapshots = (File[]) getField(recovery, "snapshotFiles");
			File[] changes = (File[]) getField(recovery, "changeFiles");
			for (File snapshot : snapshots) {
				LocalBufferFile file = new LocalBufferFile(snapshot, false);
				try {
					file.setParameter(JavaRecoveryFile.TIMESTAMP_HI_PARM, 0);
					file.setParameter(JavaRecoveryFile.TIMESTAMP_LOW_PARM, 1234);
				}
				finally {
					file.close();
				}
			}
			assertFalse(RecoveryMgr.canRecover(bf));

			assertTrue(changes[0].delete());
			LocalBufferFile first = new LocalBufferFile(snapshots[0], false);
			try {
				first.setParameter(JavaRecoveryFile.TIMESTAMP_HI_PARM, 0);
				first.setParameter(JavaRecoveryFile.TIMESTAMP_LOW_PARM, 1235);
			}
			finally {
				first.close();
			}
			assertFalse(RecoveryMgr.canRecover(bf));
			recovered = new BufferMgr(bf);
			assertFalse(recovered.recover(TaskMonitor.DUMMY));
			assertFalse(recovered.isCorrupted());
		}
		finally {
			mgr.dispose();
			if (recovered != null) {
				recovered.dispose();
			}
		}
	}

	@Test
	public void testRecoveryIoFailureQuarantinesManager() throws Exception {
		LocalBufferFile bf = createSource();
		BufferMgr mgr = new BufferMgr(bf);
		if (!mgr.isNative()) {
			mgr.dispose();
			return;
		}
		try {
			RecoveryFile failing = new RecoveryFile(bf, new File(testDir, "bad.grf"), true) {
				@Override
				void apply(long bmHandle, TaskMonitor monitor) throws IOException {
					throw new IOException("injected apply IO failure");
				}
			};
			failing.setIndexCount(0);
			failing.setFreeIndexList(new int[0]);
			failing.close();
			try {
				try {
					mgr.recover(failing, 0, TaskMonitor.DUMMY);
					fail("Expected recovery failure");
				}
				catch (IOException expected) {
					assertEquals("injected apply IO failure", expected.getMessage());
				}
				assertTrue(mgr.isCorrupted());
				assertRejected(mgr::createBuffer);
				assertRejected(() -> mgr.getBuffer(0));
				assertRejected(mgr::checkpoint);
				assertRejected(mgr::getModCount);
			}
			finally {
				failing.close();
			}
		}
		finally {
			mgr.dispose();
		}
	}

	@Test
	public void testInvalidateSnapshotMakesOldSnapshotUnrecoverable() throws Exception {
		LocalBufferFile bf = createSource();
		BufferMgr mgr = new BufferMgr(bf);
		try {
			assertTrue(mgr.takeRecoverySnapshot(null, TaskMonitor.DUMMY));
			File snapshot = new File(testDir, "snapshotA.grf");
			assertTrue(RecoveryMgr.canRecover(bf));
			RecoveryFile.invalidateSnapshot(mgr, bf, snapshot);
			assertFalse(RecoveryMgr.canRecover(bf));
			RecoveryFile invalid = new RecoveryFile(mgr, bf, snapshot);
			try {
				assertFalse(invalid.isValid());
			}
			finally {
				invalid.close();
			}
		}
		finally {
			mgr.dispose();
		}
	}

	@Test
	public void testCheckedSaveAsCleanupFailureAbortsSave() throws Exception {
		LocalBufferFile bf = createSource();
		BufferMgr mgr = new BufferMgr(bf);
		try {
			assertTrue(mgr.takeRecoverySnapshot(null, TaskMonitor.DUMMY));
			File snapshot = new File(testDir, "snapshotA.grf");
			assertTrue(snapshot.renameTo(new File(testDir, "old-snapshot.grf")));
			assertTrue(snapshot.mkdir());
			assertTrue(new File(snapshot, "locked").createNewFile());
			File outPath = new File(testDir, "save-as.gbf");
			LocalBufferFile out = new LocalBufferFile(outPath, BUFFER_SIZE);
			try {
				mgr.saveAs(out, true, TaskMonitor.DUMMY);
				fail("Expected checked recovery cleanup to abort saveAs");
			}
			catch (IOException expected) { }
			assertFalse(outPath.exists());
		}
		finally {
			mgr.dispose();
		}
	}

	private LocalBufferFile createSource() throws Exception {
		LocalBufferFile bf = PrivateDatabase.createDatabase(testDir, new DBFileListener() {
			@Override
			public void versionCreated(Database db, int version) { }
		}, BUFFER_SIZE);
		BufferMgr mgr = new BufferMgr(BUFFER_SIZE, 16 * 1024, 4);
		mgr.saveAs(bf, true, TaskMonitor.DUMMY);
		return bf;
	}

	private static Object getField(Object target, String name) throws Exception {
		Field field = target.getClass().getDeclaredField(name);
		field.setAccessible(true);
		return field.get(target);
	}

	private static void setField(Object target, String name, Object value) throws Exception {
		Field field = target.getClass().getDeclaredField(name);
		field.setAccessible(true);
		field.set(target, value);
	}

	private static void assertRejected(ThrowingRunnable action) throws Exception {
		try {
			action.run();
			fail("Expected corrupted manager to reject operation");
		}
		catch (IOException | RuntimeException expected) { }
	}

	@FunctionalInterface
	private interface ThrowingRunnable {
		void run() throws Exception;
	}
}
