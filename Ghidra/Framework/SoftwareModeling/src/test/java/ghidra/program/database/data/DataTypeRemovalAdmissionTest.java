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
package ghidra.program.database.data;

import static org.junit.Assert.*;

import org.junit.*;

import generic.test.AbstractGenericTest;
import ghidra.program.model.data.*;
import ghidra.program.model.data.TypeDef;
import ghidra.util.task.TaskMonitor;

/**
 * LS-5a M2 admission behaviour (DA159 items 3/4, slice design §8):
 * same-hit order BAD direct-delete &gt; id&lt;=0 rejection &gt; cross-slice
 * preflight (enqueue time) &gt; bitfield retention (drain time), plus the
 * drain-set {@code finally} cleanup and the CategoryDB emptied-gate.
 * <p>
 * Bitfield retention is the reachable second line today: deleting a
 * primitive base type that a defined bitfield still uses registers the
 * primitive id in {@code blockedRemovalsByID} during notifyDeleted, and the
 * drain keeps (retains) it. The single-remove return value must then be
 * false (retained), never a false-success true.
 */
public class DataTypeRemovalAdmissionTest extends AbstractGenericTest {

	private TransientDataTypeManager dataMgr;
	private int txId;

	@Before
	public void setUp() throws Exception {
		dataMgr = new TransientDataTypeManager("dummyAdmission");
		txId = dataMgr.startTransaction("Test");
	}

	@After
	public void tearDown() {
		dataMgr.endTransaction(txId, false);
		dataMgr.close();
	}

	/**
	 * DA159 item 4 admission #1: same-hit order bitfield-retention is the
	 * drain-time second line. Deleting the primitive type that is the
	 * underlying base of a defined bitfield registers that primitive for
	 * retention during notifyDeleted ({@code StructureDB.dataTypeDeleted});
	 * the drain keeps it, and the single remove must report false — never a
	 * false-success true. (Deleting the typedef itself is NOT retained:
	 * the callback registers the primitive base, so the typedef is deleted
	 * and its bitfield reverts to the primitive — see StructureDBTest.)
	 */
	@Test
	public void testBitfieldRetainedSingleRemoveReportsFalse() throws Exception {
		// Holder structure with a defined bitfield directly over the
		// contained primitive int (bitfield base == primitive base).
		Structure holder = new StructureDataType(new CategoryPath("/Admission"), "Holder", 0,
			dataMgr);
		holder.addBitField(IntegerDataType.dataType, 4, "bf", "operative bitfield");
		DataType resolvedHolder = dataMgr.resolve(holder, null);
		assertNotNull(resolvedHolder);

		DataType primitive = dataMgr.resolve(IntegerDataType.dataType, null);
		assertNotNull(primitive);
		long primitiveId = dataMgr.getID(primitive);
		assertTrue("contained int id must be positive", primitiveId > 0);

		// Deleting the primitive: drain notifies the holder, which registers
		// the primitive for retention; it must survive and the call must
		// report false (retained), not true (deleted).
		boolean removed = dataMgr.remove(primitive);
		assertFalse("bitfield-retained removal must report false", removed);
		assertNotNull("retained primitive must still resolve",
			dataMgr.getDataType(primitiveId));
		assertTrue("manager must still contain the retained primitive",
			dataMgr.contains(primitive));

		// Menu-level single remove path rejects the same way (the UI task
		// surfaced the false as status info in DA161).
		boolean removedAgain = dataMgr.remove(primitive);
		assertFalse("re-delete of bitfield-retained type must report false", removedAgain);

		// Retention is not a permanent lock: remove the holder first, then
		// the primitive deletes for real and remove reports true.
		assertTrue(dataMgr.remove(resolvedHolder));
		boolean removedAfter = dataMgr.remove(primitive);
		assertTrue("primitive must be deletable once the bitfield is released",
			removedAfter);
		assertNull("deleted primitive must no longer resolve",
			dataMgr.getDataType(primitiveId));
	}

	/**
	 * DA159 item 3 admission #2: CategoryDB emptied-gate must not misfire
	 * (owner decision 2026-12-13: test the non-blocking face).
	 *
	 * The gate's blocking face (category survives because a member type
	 * was retained during the bulk remove) is unreachable today: the only
	 * retention registers the bitfield's primitive base id, and primitive
	 * bases are root built-ins that cannot be materialized into a victim
	 * category (resolve finds the equivalent root int; moveDataType is a
	 * no-op on the contained built-in instance — verified RED). The
	 * reachable face is tested here instead: a category whose only type
	 * is a typedef used as a bitfield base by a holder in another
	 * category. Bulk-removing the category deletes the typedef (the
	 * callback retains only the primitive, which is not in the delete
	 * set), the holder's bitfield reverts to the primitive int, the
	 * category empties, and removeCategory must succeed (return true) —
	 * the gate does not block a genuinely emptied category.
	 */
	@Test
	public void testCategoryRemovedWhenEmptiedDespiteBitfieldUser() throws Exception {
		// Victim category holding only a typedef over int.
		TypeDef catBase = new TypedefDataType("CatBase", IntegerDataType.dataType);
		catBase.setCategoryPath(new CategoryPath("/CatAdmission"));
		DataType resolvedBase = dataMgr.resolve(catBase, null);
		assertNotNull(resolvedBase);
		long baseId = dataMgr.getID(resolvedBase);
		assertTrue("typedef id must be positive", baseId > 0);
		assertEquals("victim category must hold exactly the typedef", 1,
			dataMgr.getCategory(new CategoryPath("/CatAdmission")).getDataTypes().length);

		// Holder (another category) with a bitfield over the typedef.
		Structure holder = new StructureDataType(new CategoryPath("/Admission"), "CatHolder", 0,
			dataMgr);
		holder.addBitField(resolvedBase, 4, "bf", null);
		DataType resolvedHolder = dataMgr.resolve(holder, null);
		assertNotNull(resolvedHolder);

		Category root = dataMgr.getRootCategory();
		assertNotNull(root);

		// Removing the category bulk-deletes the typedef; the holder's
		// bitfield reverts to the primitive int (retained, but not a
		// category member), so the category truly empties and must go.
		boolean removed = root.removeCategory("CatAdmission", TaskMonitor.DUMMY);
		assertTrue("emptied category must be removed (gate must not misfire)", removed);
		assertNull("category record must be gone",
			dataMgr.getCategory(new CategoryPath("/CatAdmission")));
		assertNull("typedef must be deleted",
			dataMgr.getDataType(baseId));
		assertTrue("holder must survive",
			dataMgr.contains(resolvedHolder));

		// Bitfield component must have reverted to the primitive int base.
		Structure holderAfter = (Structure) dataMgr.getDataType(
			dataMgr.getID(resolvedHolder));
		assertNotNull(holderAfter);
		DataTypeComponent comp = holderAfter.getComponent(0);
		assertNotNull(comp);
		BitFieldDataType bf = (BitFieldDataType) comp.getDataType();
		assertNotSame(resolvedBase, bf.getBaseDataType());
		assertEquals("bitfield base must revert to primitive int", "int",
			bf.getBaseDataType().getName());
	}
}
