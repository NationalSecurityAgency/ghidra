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
package ghidra.app.plugin.exceptionhandlers.gcc.structures.gccexcepttable;

import static org.junit.Assert.*;

import java.util.List;

import org.junit.*;

import generic.test.AbstractGenericTest;
import ghidra.app.plugin.exceptionhandlers.gcc.GccExceptionAnalyzer;
import ghidra.app.plugin.exceptionhandlers.gcc.RegionDescriptor;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

/**
 * Tests the action record chains of synthetic LSDAs.
 * <p>
 * The LSDAs use the uleb128 call site encoding and have this layout:
 * <pre>
 *   header      ff (LPStart omitted), TType encoding, [TType offset], 01, call site table length
 *   call sites  start, length, landing pad, action (1 + byte offset into the action table)
 *   actions     sleb128 type filter, sleb128 displacement (relative to the displacement field)
 * </pre>
 * Record offsets in the comments (rec@2) are relative to the action table.
 */
public class LSDAActionTableTest extends AbstractGenericTest {

	private ProgramBuilder builder;
	private Program program;
	private LSDATable table;

	@Before
	public void setUp() throws Exception {
		useProgram(ProgramBuilder._X64);
		builder.createMemory("lsda", "0x1000", 0x400);
		// a target for the case whose displacement is 2 GiB
		builder.createMemory("far", "0x80001000", 0x100);
	}

	@After
	public void tearDown() {
		builder.dispose();
	}

	@Test
	public void testChainReachesRecordPastLargestCallSiteOffset() throws Exception {
		// rec@0 -> rec@2; the call site names only rec@0
		createTable("ff ff 01 04 00 02 02 01 01 01 02 00");
		assertEquals(List.of(1, 2), filters(0));
	}

	@Test(timeout = 20000)
	public void testSelfLoopEndsChain() throws Exception {
		// rec@0 -> rec@2 -> rec@2
		createTable("ff ff 01 04 00 02 02 01 01 01 02 7f");
		assertEquals(List.of(1, 2), filters(0));
	}

	@Test(timeout = 20000)
	public void testLoopPastFirstRecordEndsChain() throws Exception {
		// rec@0 -> rec@2 -> rec@4 -> rec@2
		createTable("ff ff 01 04 00 02 02 01 01 01 02 01 03 7d");
		assertEquals(List.of(1, 2, 3), filters(0));
	}

	/**
	 * GCC emits this layout for a try block with two handlers.
	 */
	@Test
	public void testChainEndsAtFirstRecord() throws Exception {
		// the call site names rec@2, rec@2 -> rec@0
		createTable("ff ff 01 04 00 02 02 03 02 00 01 7d");
		assertEquals(List.of(1, 2), filters(0));

		LSDAActionRecord last = table.getActionTable().getActionRecords().get(0);
		assertSame(last, table.getActionTable().getActionRecords().get(1).getNextAction());
	}

	@Test
	public void testCallSitesShareChain() throws Exception {
		// the first call site names rec@0 -> rec@2, the second names rec@2
		createTable("ff ff 01 08 00 02 02 01 02 02 02 03 01 01 02 00");
		assertEquals(List.of(1, 2), filters(0));
		assertEquals(List.of(2), filters(1));
	}

	@Test
	public void testCleanupCallSiteHasNoChain() throws Exception {
		createTable("ff ff 01 08 00 02 02 00 04 02 06 01 01 00");
		assertEquals(List.of(), filters(0));
		assertNull(table.getActionChainError(callSite(0)));
		assertEquals(List.of(1), filters(1));
	}

	@Test
	public void testCleanupCallSitesNeedNoActionTable() throws Exception {
		// the type table directly follows the call site table
		createTable("ff 1b 09 01 04 00 02 02 00 00 00 00 f0 02 00 00");
		assertNull(table.getActionTable());
		assertNotNull(table.getTypeTable());
	}

	@Test
	public void testMalformedChains() throws Exception {
		String unreadable = "Error reading LEB128";
		String outOfRange = "before the action table or too far";
		String notAStart = "not the start of an action record";

		assertMalformed("displacement to unmapped memory", unreadable, "01", "01 80 20");
		assertMalformed("call site offset to unmapped memory", unreadable, "81 20", "01 00");
		assertMalformed("displacement longer than 64 bits", unreadable, "01",
			"01 80 80 80 80 80 80 80 80 80 80 00");
		assertMalformed("displacement into a record", notAStart, "01", "01 02 01 00");
		assertMalformed("displacement before the table", outOfRange, "01", "01 7d");
		assertMalformed("displacement of -2^63", outOfRange, "01",
			"01 80 80 80 80 80 80 80 80 80 7f");
		assertMalformed("displacement of 2^31 to mapped memory", outOfRange, "01",
			"01 80 80 80 80 08");
		// LSDACallSiteRecord stores this value as the int -1
		assertMalformed("call site action 0xffffffff", "offset 4294967294 ", "ff ff ff ff 0f",
			"01 00");
	}

	@Test
	public void testChainLeavesAddressSpace() throws Exception {
		builder.dispose();
		useProgram(ProgramBuilder._X86);
		builder.createMemory("top", "0xffffff00", 0x100);
		// rec@0 has a displacement of 0x1000
		createTable(0xffffff00L, "ff ff 01 04 00 02 02 01 01 80 20");
		String error = table.getActionChainError(callSite(0));
		assertTrue(error, error.contains("Address Overflow"));
	}

	/**
	 * The C++ runtime decodes a record at any offset, so a program with a call site offset inside a
	 * record can run. Ghidra shows no types for that call site and keeps those of the others.
	 */
	@Test
	public void testMalformedChainKeepsOtherCallSites() throws Exception {
		// rec@0 is 3 bytes long; the first call site points into it, the second names rec@3
		createTable("ff 1b 15 01 08 00 02 02 02 04 02 06 04 82 01 00 01 00 00 00 f0 02 00 00");
		assertNotNull(table.getActionChainError(callSite(0)));
		assertEquals(List.of(), filters(0));
		assertEquals(List.of(1), filters(1));
		assertNotNull(table.getTypeTable());
	}

	/**
	 * rec@0 is parsed only because the table is decoded from its start. Its displacement of -2^63
	 * must not cost the call site its types.
	 */
	@Test
	public void testUnchainedRecordDisplacementLeavesAddressSpace() throws Exception {
		createTable("ff ff 01 04 00 02 02 0c 01 80 80 80 80 80 80 80 80 80 7f 02 00");
		assertEquals(List.of(2), filters(0));
		String comment = program.getListing().getComment(CommentType.EOL, builder.addr(0x1009));
		assertTrue(comment, comment.contains("leaves the address space"));
	}

	/**
	 * Runs the analyzer on two functions. The LSDA of the first has a cleanup call site and one
	 * whose chain is malformed; the LSDA of the second has a try block with two handlers.
	 */
	@Test(timeout = 60000)
	public void testAnalyzerContinuesAfterMalformedLsda() throws Exception {
		builder.dispose();
		useProgram(ProgramBuilder._X64);
		MemoryBlock text = builder.createMemory(".text", "0x401000", 0x100);
		builder.setExecute(text, true);
		builder.setBytes("0x401000", "90 ".repeat(0x7f) + "c3");
		builder.createMemory(".eh_frame", "0x402000", 0x100);
		builder.createMemory(".gcc_except_table", "0x403000", 0x100);

		// CIE @ 0x402000: "zPLR", personality 0x401080 (absptr), LSDA and FDE pointers absptr
		String cie = "20 00 00 00 00 00 00 00 01 7a 50 4c 52 00 01 78 10 0b " +
			"00 80 10 40 00 00 00 00 00 00 00 0c 07 08 90 01 00 00";
		// FDE @ 0x402024: function 0x401000-0x40101f, LSDA 0x403000
		String fde1 = "20 00 00 00 28 00 00 00 00 10 40 00 00 00 00 00 " +
			"20 00 00 00 00 00 00 00 08 00 30 40 00 00 00 00 00 00 00 00";
		// FDE @ 0x402048: function 0x401040-0x40105f, LSDA 0x403040
		String fde2 = "20 00 00 00 4c 00 00 00 40 10 40 00 00 00 00 00 " +
			"20 00 00 00 00 00 00 00 08 40 30 40 00 00 00 00 00 00 00 00";
		builder.setBytes("0x402000", cie + " " + fde1 + " " + fde2 + " 00 00 00 00");
		// rec@0 points into rec@2, rec@2 -> rec@0; the second call site names rec@2
		builder.setBytes("0x403000", "ff 1b 19 01 08 00 02 08 03 04 02 10 00 " +
			"02 02 81 00 7c 00 00 70 00 00 00 70 00 00 00");
		// the call site names rec@2, rec@2 -> rec@0; both types are at 0x403040 + 0x70
		builder.setBytes("0x403040",
			"ff 1b 15 01 04 00 02 08 03 02 00 01 7d 00 00 00 5c 00 00 00 60 00 00 00");

		program.withTransaction("analyze", () -> new GccExceptionAnalyzer().added(program,
			program.getMemory(), TaskMonitor.DUMMY, new MessageLog()));

		assertEquals(
			"catch(type#1 @ 004030b4, type#2 @ 004030ac) { ... } " +
				"// from try @ 00401040 with catch @ 00401048",
			program.getListing().getComment(CommentType.PRE, builder.addr(0x401048)));
	}

	private void useProgram(String language) throws Exception {
		builder = new ProgramBuilder("lsda", language, "gcc", this);
		program = builder.getProgram();
	}

	private void createTable(String lsda) throws Exception {
		createTable(0x1000, lsda);
	}

	private void createTable(long offset, String lsda) throws Exception {
		Address address = builder.addr(offset);
		builder.setBytes(address.toString(), lsda);
		RegionDescriptor region = new RegionDescriptor(program.getMemory().getBlock(address));
		region.setIPRange(new AddressRangeImpl(address, address.add(0x80)));
		region.setLSDAAddress(address);
		table = new LSDATable(TaskMonitor.DUMMY, program);
		program.withTransaction("lsda", () -> table.create(address, region));
	}

	private void assertMalformed(String name, String reason, String action, String actionTable)
			throws Exception {
		builder.dispose();
		setUp();
		String callSite = "00 02 02 " + action;
		String typeTable = "00 00 00 00 00 00 00 00";
		String body =
			"01 0" + byteCount(callSite) + " " + callSite + " " + actionTable + " " + typeTable;
		createTable("ff 1b " + Integer.toHexString(byteCount(body)) + " " + body);

		String error = table.getActionChainError(callSite(0));
		assertNotNull(name, error);
		assertTrue(name + ": " + error, error.contains(reason));
		assertEquals(name, List.of(), filters(0));
		assertNull(name, table.getActionTable());
		assertNull(name, table.getTypeTable());
	}

	private static int byteCount(String bytes) {
		return bytes.split(" ").length;
	}

	private LSDACallSiteRecord callSite(int index) {
		return table.getCallSiteTable().getCallSiteRecords().get(index);
	}

	private List<Integer> filters(int callSiteIndex) {
		return table.getActionChain(callSite(callSiteIndex))
				.stream()
				.map(LSDAActionRecord::getActionTypeFilter)
				.toList();
	}
}
