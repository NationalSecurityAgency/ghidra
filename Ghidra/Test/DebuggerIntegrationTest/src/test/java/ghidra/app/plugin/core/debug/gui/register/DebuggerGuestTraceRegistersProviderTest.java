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
package ghidra.app.plugin.core.debug.gui.register;

import static org.junit.Assert.*;

import java.awt.Container;
import java.io.IOException;
import java.util.List;

import javax.swing.JTextField;

import org.junit.Before;
import org.junit.Test;
import org.junit.experimental.categories.Category;

import db.Transaction;
import docking.widgets.table.TableSortState;
import generic.test.category.NightlyCategory;
import ghidra.app.plugin.core.debug.gui.register.DebuggerRegistersProvider.RegisterTableColumns;
import ghidra.program.model.data.QWordDataType;
import ghidra.program.model.data.SignedDWordDataType;
import ghidra.trace.model.Lifespan;
import ghidra.trace.model.guest.TracePlatform;
import ghidra.trace.model.listing.TraceCodeSpace;
import ghidra.trace.model.listing.TraceData;
import ghidra.trace.model.memory.TraceMemorySpace;
import ghidra.trace.model.thread.TraceThread;

@Category(NightlyCategory.class)
public class DebuggerGuestTraceRegistersProviderTest extends DebuggerTraceRegistersProviderTest {

	@Override
	protected void createTrace() throws IOException {
		createTrace("DATA:BE:64:default");
	}

	@Before
	@Override
	public void setUpRegistersProviderTest() throws Exception {
		setUpGuestRegistersProviderTest();
	}

	@Override
	protected TracePlatform getPlatform() {
		return toy;
	}

	@Override
	protected void activateThread(TraceThread thread) {
		traceManager.activate(traceManager.resolveThread(thread).platform(toy));
	}

	@Override
	protected void addRegisterValues(TraceThread thread, Transaction tx) {
		TraceMemorySpace regVals =
			tb.trace.getMemoryManager().getMemoryRegisterSpace(thread, true);
		regVals.putBytes(toy, 0, pc, tb.buf(0, 0, 0, 0, 0, 0x40, 0, 0));
		regVals.putBytes(toy, 0, sp, tb.buf(0x1f, 0, 0, 0, 0, 0, 0, 0));
		regVals.putBytes(toy, 0, r0, tb.buf(1, 2, 3, 4, 5, 6, 7, 8));
	}

	@Override
	public void testDefaultSelection() throws Exception {
		traceManager.openTrace(tb.trace);

		TraceThread thread = addThread();
		addRegisterValues(thread);
		traceManager.activate(traceManager.resolveThread(thread).platform(toy));
		waitForSwing();

		assertEquals(DebuggerRegistersProvider.collectCommonRegisters(toy.getCompilerSpec()),
			registersProvider.getSelectionFor(toy));
	}

	@Override
	@Test
	public void testModifyTypeWithFilterAffectsTrace() throws Exception {
		traceManager.openTrace(tb.trace);
		TraceThread thread = addThread();
		try (Transaction tx = tb.startTransaction()) {
			TraceCodeSpace regCode =
				tb.trace.getCodeManager().getCodeRegisterSpace(thread, true);
			regCode.definedData()
					.create(getPlatform(), Lifespan.nowOn(0), pch, SignedDWordDataType.dataType);
		}
		activateThread(thread);
		traceManager.activateSnap(5);
		waitForDomainObject(tb.trace);

		// Put the narrower pch first so filtering it out exercises row mapping during validation.
		runSwing(() -> {
			registersProvider.setSelectedRegistersAndLoad(List.of(pch, r0));
			registersProvider.regsTableModel.setTableSortState(
				TableSortState.createDefaultSortState(RegisterTableColumns.NAME.ordinal()));
		});
		waitForSwing();
		RegisterRow row = findRegisterRow(r0);
		int unfilteredCount = runSwing(() -> registersProvider.regsTable.getRowCount());
		int unfilteredIndex = runSwing(() -> registersProvider.regsFilterPanel.getViewRow(row));
		runSwing(() -> registersProvider.regsFilterPanel.setFilterText("r0"));
		waitForPass(() -> assertTrue(registersProvider.regsTable.getRowCount() < unfilteredCount));
		int viewRow = runSwing(() -> registersProvider.regsFilterPanel.getViewRow(row));
		assertTrue("r0 must remain visible after filtering", viewRow >= 0);
		assertNotEquals("Filtering must move r0", unfilteredIndex, viewRow);
		RegisterRow unfilteredRow =
			runSwing(() -> registersProvider.regsTableModel.getRowObject(viewRow));
		// Looking up the filtered index in the unfiltered model must give the wrong width.
		assertNotEquals(r0.getMinimumByteSize(),
			unfilteredRow.getRegister().getMinimumByteSize());
		int typeColumn = runSwing(() -> registersProvider.regsTable
				.convertColumnIndexToView(RegisterTableColumns.TYPE.ordinal()));
		runSwing(() -> {
			registersProvider.regsTable.setRowSelectionInterval(viewRow, viewRow);
			assertEquals("r0", registersProvider.regsFilterPanel.getSelectedItem().getName());
			assertTrue(registersProvider.regsTable.editCellAt(viewRow, typeColumn));
			assertTrue(registersProvider.regsTable.isEditing());
			assertEquals("r0", registersProvider.regsFilterPanel
					.getRowObject(registersProvider.regsTable.getEditingRow())
					.getName());
			JTextField field =
				findComponent((Container) registersProvider.regsTable.getEditorComponent(),
					JTextField.class);
			assertNotNull(field);
			field.setText("qword");
			assertTrue(registersProvider.regsTable.getCellEditor().stopCellEditing());
			assertFalse(registersProvider.regsTable.isEditing());
		});
		waitForDomainObject(tb.trace);

		runSwing(() -> registersProvider.regsFilterPanel.setFilterText(""));
		waitForPass(() -> assertEquals(unfilteredCount, registersProvider.regsTable.getRowCount()));
		TraceCodeSpace regCode =
			tb.trace.getCodeManager().getCodeRegisterSpace(thread, false);
		TraceData data = regCode.data().getForRegister(getPlatform(), 5, r0);
		assertNotNull(data);
		assertTypeEquals(QWordDataType.dataType, data.getDataType());
		assertTypeEquals(QWordDataType.dataType, row.getDataType());
		assertNull(regCode.data().getForRegister(getPlatform(), 0, r0));
		assertTypeEquals(SignedDWordDataType.dataType,
			regCode.data().getForRegister(getPlatform(), 5, pch).getDataType());
		assertTypeEquals(SignedDWordDataType.dataType, unfilteredRow.getDataType());
	}

}
