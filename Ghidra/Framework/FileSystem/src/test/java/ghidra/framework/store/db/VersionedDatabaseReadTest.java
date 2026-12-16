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
package ghidra.framework.store.db;

import static org.junit.Assert.*;

import java.io.File;

import org.junit.*;

import db.*;
import db.buffers.*;
import generic.test.AbstractGenericTest;
import ghidra.framework.store.*;
import ghidra.framework.store.local.LocalFileSystem;
import ghidra.util.task.TaskMonitor;
import utilities.util.FileUtilities;

public class VersionedDatabaseReadTest extends AbstractGenericTest {

	private static final String USER = "test-user";
	private static final Schema SCHEMA =
		new Schema(0, "key", new Field[] { LongField.INSTANCE }, new String[] { "value" });

	private File testDir;
	private LocalFileSystem versionedFileSystem;
	private LocalFileSystem privateFileSystem;
	private DatabaseItem item;
	private BufferFile source;

	@Before
	public void setUp() throws Exception {
		testDir = createTempDirectory("VersionedDatabaseReadTest");
		File versionedDir = new File(testDir, "versioned");
		File privateDir = new File(testDir, "private");
		assertTrue(versionedDir.mkdir());
		assertTrue(privateDir.mkdir());
		versionedFileSystem = LocalFileSystem.getLocalFileSystem(versionedDir.getPath(), true,
			true, false, false);
		privateFileSystem = LocalFileSystem.getLocalFileSystem(privateDir.getPath(), true,
			false, false, false);

		long checkoutId;
		DBHandle handle = new DBHandle();
		try {
			long tx = handle.startTransaction();
			handle.createTable("T", SCHEMA);
			putRecord(handle, 1);
			handle.endTransaction(tx, true);
			ManagedBufferFile file = versionedFileSystem.createDatabase("/", "item",
				FileIDFactory.createFileID(), "Test", handle.getBufferSize(), USER, null);
			checkoutId = file.getCheckinID();
			handle.saveAs(file, true, TaskMonitor.DUMMY);
		}
		finally {
			handle.close();
		}
		item = (DatabaseItem) versionedFileSystem.getItem("/", "item");
		item.terminateCheckout(checkoutId, false);
	}

	@After
	public void tearDown() throws Exception {
		if (source != null) {
			source.dispose();
		}
		if (privateFileSystem != null) {
			privateFileSystem.dispose();
		}
		if (versionedFileSystem != null) {
			versionedFileSystem.dispose();
		}
		FileUtilities.deleteDir(testDir);
	}

	@Test
	public void testCopyLatestVersion() throws Exception {
		source = item.open(1); // source buffer file to be copied
		copyAndCheck();
	}

	@Test
	public void testCopyLatestVersionAfterCheckin() throws Exception {
		source = item.open(1); // source buffer file to be copied (based on complete version-1 buffer file)
		checkin(); // attempts to remove old buffer file version-1 (i.e., source file) and creates version-2
		copyAndCheck();
	}

	@Test
	public void testCopyOlderVersion() throws Exception {
		checkin(); // removes old buffer file version-1 and creates version-2
		source = item.open(1); //  source buffer file to be copied (based on reconstructed version-1 buffer file)
		copyAndCheck();
	}

	private void checkin() throws Exception {
		ItemCheckoutStatus checkout = item.checkout(CheckoutType.NORMAL, USER, null);
		try {
			DBHandle handle = new DBHandle(item.openForUpdate(checkout.getCheckoutId()));
			try {
				long tx = handle.startTransaction();
				putRecord(handle, 2);
				handle.endTransaction(tx, true);
				handle.save("new version", null, TaskMonitor.DUMMY);
			}
			finally {
				handle.close();
			}
		}
		finally {
			item.terminateCheckout(checkout.getCheckoutId(), false);
		}
		assertEquals(2, item.getCurrentVersion());
	}

	private void putRecord(DBHandle handle, long value) throws Exception {
		DBRecord record = SCHEMA.createRecord(0);
		record.setLongValue(0, value);
		handle.getTable("T").putRecord(record);
	}

	private void copyAndCheck() throws Exception {
		privateFileSystem.createDatabase("/", "copy", item.getFileID(), source, null,
			item.getContentType(), false, TaskMonitor.DUMMY, null);
		DatabaseItem copy = (DatabaseItem) privateFileSystem.getItem("/", "copy");
		DBHandle handle = new DBHandle(copy.open());
		try {
			assertEquals(1, handle.getTable("T").getRecord(0).getLongValue(0));
		}
		finally {
			handle.close();
		}
	}
}
