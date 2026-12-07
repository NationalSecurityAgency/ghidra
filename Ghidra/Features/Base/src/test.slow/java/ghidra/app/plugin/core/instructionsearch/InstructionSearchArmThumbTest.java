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
package ghidra.app.plugin.core.instructionsearch;

import static org.junit.Assert.*;

import java.awt.Container;
import java.awt.Window;

import javax.swing.table.TableModel;

import org.junit.*;

import docking.ActionContext;
import docking.action.DockingActionIf;
import docking.widgets.table.GTable;
import docking.widgets.table.threaded.ThreadedTableModel;
import ghidra.app.events.ProgramSelectionPluginEvent;
import ghidra.app.plugin.core.codebrowser.CodeBrowserPlugin;
import ghidra.app.plugin.core.instructionsearch.model.InstructionTableDataObject;
import ghidra.app.plugin.core.instructionsearch.ui.InstructionSearchDialog;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.ProgramSelection;
import ghidra.test.AbstractGhidraHeadedIntegrationTest;
import ghidra.test.TestEnv;
import ghidra.util.table.GhidraTable;

/**
 * Test of the instruction pattern search functionality.
 */
public class InstructionSearchArmThumbTest extends AbstractGhidraHeadedIntegrationTest {

	private TestEnv env;
	private PluginTool tool;
	private Program program;
	private InstructionSearchPlugin plugin;

	private DockingActionIf openSearchDialogAction;

	private InstructionSearchDialog dialog;
	private Container component;
	private GhidraTable instructionTable;
	private GTable previewTable;

	/*
	 * Test setup.  Each test will start with a simple program having a selection
	 * encompassing the entire range.
	 */
	@Before
	public void setUp() throws Exception {

		env = new TestEnv();
		program = buildProgram();

		// make sure program's .text block is executable so the pseudo disassembly will work
		MemoryBlock block = program.getMemory().getBlock(".text");
		int transactionID = program.startTransaction("Set block execute");
		block.setExecute(true);
		program.endTransaction(transactionID, true);

		tool = env.launchDefaultTool(program);

		plugin = env.getPlugin(InstructionSearchPlugin.class);
		CodeBrowserPlugin cb = env.getPlugin(CodeBrowserPlugin.class);

		// Open the main dialog.
		openSearchDialogAction = getAction(plugin, "Search Instruction Patterns");
		ActionContext context = runSwing(() -> cb.getProvider().getActionContext(null));
		performAction(openSearchDialogAction, context, true);

		// Grab the dialog and components for the window; all tests need them.
		dialog = waitForDialogComponent(InstructionSearchDialog.class);
		component = dialog.getComponent();

		// Now create a selection that encompasses the entire range.
		loadSelection("0x0000b3dc", "0x0000b3ef");
	}

	@After
	public void tearDown() throws Exception {
		env.dispose();
	}

	/*
	 * These are two small snippets from an ArmThumb program
	 * 
	 * 
	 *    This section is ARM (Tmode=0):
	 *       
	 *	0000b3dc 00 00     ldr       r0,[sp,#0x0]=>Stack[0x0]
	 *       	 9d e5
	 *	0000b3e0 04 10     add       r1,sp,#0x4
	 *       	 8d e2
	 *	0000b3e4 01 40     add       r4,r0,#0x1
	 *       	 80 e2
	 *	0000b3e8 04 21     add       r2,r1,r4, lsl #0x2
	 *       	 81 e0
	 *	0000b3ec 07 d0     bic       sp,sp,#0x7
	 *       	 cd e3
	 *
	 *     This section is Thumb (Tmode=1):
	 *             
	 *	0000b408 40 f6     movw      r0,#0x9d0
	 *       	 d0 10
	 *	0000b40c c0 f2     movt      r0,#0x0
	 *       	 00 00
	 *	0000b410 78 44     add       r0=>s_StoredStringValue_0000bde4,pc                           
	 *	0000b412 40 f6     movw      r1,#0xc02
	 *       	 02 41
	 *	0000b416 c0 f2     movt      r1,#0x0
	 *       	 00 01
	 *	0000b41a 79 44     add       r1,pc
	 *	
	 */
	private Program buildProgram() throws Exception {

		ProgramBuilder builder = new ProgramBuilder("TestARMThumb", ProgramBuilder._ARM);

		builder.createMemory(".text", Long.toHexString(0x0000b3dc), 0x600);

		builder.setBytes("0000b3dc", "00 00 9d e5 04 10 8d e2 01 40 80 e2 04 21 81 e0 07 d0 cd e3");
		builder.setRegisterValue("LowBitCodeMode", "0000b3dc", "0000b3ef", 0); // Arm mode (lbcm 0)
		builder.disassemble("0000b3dc", 20, false);
		builder.createFunction("0000b3dc");

		builder.setBytes("0000b408", "40 f6 d0 10 c0 f2 00 00 78 44 40 f6 02 41 c0 f2 00 01 79 44");
		builder.setRegisterValue("LowBitCodeMode", "0000b408", "0000b41b", 1); //Thumb mode (lbcm 1)
		builder.disassemble("0000b408", 20, false);
		builder.createFunction("0000b408");
		return builder.getProgram();
	}

	/**
	 * Verify that hex data entered into the manual input field is processed properly.
	 * 
	 * Note, all bytes must be input in hex format.
	 */
	@Test
	public void testManualInsert__lbcMode_1() {

		//NOTE: until the checkbox is added and set appropriately in this test, to get this test to 
		// pass you must set the boolean useLowBitCodeMode = true; (ie lbcMode = 1)
		// it is located in InsertBytesWidget.java global variable list 

		// TODO: check the checkbox to tell searcher to use lbcMode 

		loadBytes("40 f6 d0 10"); // movw   r0,#0x9d0 when lbcm value is 1, diff inst(s) otherwise

		instructionTable = dialog.getTablePanel().getTable();
		previewTable = dialog.getPreviewTablePanel().getTable();

		assertEquals(1, dialog.getSearchData().getInstructions().size());
		assertEquals(1, instructionTable.getRowCount());
		assertEquals(3, instructionTable.getColumnCount());

		InstructionTableDataObject obj00 =
			(InstructionTableDataObject) instructionTable.getModel().getValueAt(0, 0);

		InstructionTableDataObject obj01 =
			(InstructionTableDataObject) instructionTable.getModel().getValueAt(0, 1);

		InstructionTableDataObject obj02 =
			(InstructionTableDataObject) instructionTable.getModel().getValueAt(0, 2);

		assertEquals("movw", obj00.getData());
		assertEquals("r0", obj01.getData());
		assertEquals("#0x9d0", obj02.getData());
	}

	/**
	 * Verify that hex data entered into the manual input field is processed properly.
	 * 
	 * Note, all bytes must be input in hex format.
	 */
	@Test
	public void testManualInsert_lbcMode_0() {

		//NOTE: until the checkbox is added and set appropriately in this test, to get this test to 
		// pass you must set the boolean useLowBitCodeMode = false; (ie lbcMode = 0)
		// it is located in InsertBytesWidget.java global variable list 

		// TODO: uncheck the checkbox to tell searcher not to use lbcMode 

		loadBytes("04 10 8d e2");  //  add  r1,sp,#0x4 when lbcm value is 0, diff inst(s) otherwise

		instructionTable = dialog.getTablePanel().getTable();
		previewTable = dialog.getPreviewTablePanel().getTable();

		assertEquals(1, dialog.getSearchData().getInstructions().size());
		assertEquals(1, instructionTable.getRowCount());
		assertEquals(4, instructionTable.getColumnCount());

		InstructionTableDataObject obj00 =
			(InstructionTableDataObject) instructionTable.getModel().getValueAt(0, 0);

		InstructionTableDataObject obj01 =
			(InstructionTableDataObject) instructionTable.getModel().getValueAt(0, 1);

		InstructionTableDataObject obj02 =
			(InstructionTableDataObject) instructionTable.getModel().getValueAt(0, 2);

		InstructionTableDataObject obj03 =
			(InstructionTableDataObject) instructionTable.getModel().getValueAt(0, 3);

		assertEquals("add", obj00.getData());
		assertEquals("r1", obj01.getData());
		assertEquals("sp", obj02.getData());
		assertEquals("#0x4", obj03.getData());

	}

	/*********************************************************************************************
	 * PRIVATE METHODS
	 ********************************************************************************************/

	private void assertInstructionValue(int row, String expectedText) {
		InstructionTableDataObject cell1 =
			(InstructionTableDataObject) instructionTable.getModel().getValueAt(row, 0);
		InstructionTableDataObject cell2 =
			(InstructionTableDataObject) instructionTable.getModel().getValueAt(row, 1);
		InstructionTableDataObject cell3 =
			(InstructionTableDataObject) instructionTable.getModel().getValueAt(row, 2);
		String actualText = cell1.getData() + " " + cell2.getData() + " " + cell3.getData();
		assertEquals("Instruction value in table was not as expected", expectedText,
			actualText.trim());
	}

	private void closeDialog() {
		runSwing(() -> dialog.close());
		waitForSwing();
	}

	private void loadBytes(String byteString) {

		runSwing(() -> {
			dialog.clear();
			dialog.loadBytes(byteString);
		});

		// the call above uses an invokeLater
		waitForSwing();
	}

	private void assertResultsTableRowCount(int rowCount) {

		// Wait for the results window...
		Window window = waitForWindowByTitleContaining("Addresses");
		GhidraTable gTable = findComponent(window, GhidraTable.class, true);

		// (the results dialog is shown using the TableService, which uses a ThreadedTableModel)
		TableModel model = gTable.getModel();
		waitForTableModel((ThreadedTableModel<?, ?>) model);

		// Verify that we got a single result.
		assertEquals(rowCount, gTable.getRowCount());
	}

	private void pressSearchAll() {
		pressButtonByText(component, "Search All");
		waitForSwing();
	}

	/**
	 * Creates a {@link ProgramSelection} with the given address range.
	 * 
	 * @param min lower range address (ie: 0x000000);
	 * @param max higher range address (ie: 0x100000);
	 */
	private void createSelection(String min, String max) {
		Address minAddr = program.getAddressFactory().getAddress(min);
		Address maxAddr = program.getAddressFactory().getAddress(max);
		ProgramSelection programSelection = new ProgramSelection(minAddr, maxAddr);
		tool.firePluginEvent(
			new ProgramSelectionPluginEvent("IPS Test", programSelection, program));
		waitForSwing();
	}

	/*
	 * Loads the instructions in the given range into the instruction table.
	 * 
	 * @param addr1 address in the form "0x01234567"
	 * @param addr2 address in the form "0x01234567" 
	 */
	private void loadSelection(String addr1, String addr2) throws Exception {

		// Now create a selection that encompasses the entire range.
		createSelection(addr1, addr2);

		// And finally, hit the reload button on the GUI to force it to load the selection.
		pressButtonByName(component, "reload");

		// Wait for the load to take effect...
		waitForSwing();
		waitForTasks();

		instructionTable = dialog.getTablePanel().getTable();
		previewTable = dialog.getPreviewTablePanel().getTable();
	}

	private Address getMinInitExecAddress() {
		AddressSetView executeSet = program.getMemory().getExecuteSet();
		AddressSetView initializedAddressSet = program.getMemory().getAllInitializedAddressSet();
		Address minExecInitAddress = executeSet.findFirstAddressInCommon(initializedAddressSet);
		return minExecInitAddress;
	}
}
