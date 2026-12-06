/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.program.database.code;

import static org.junit.Assert.*;

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.*;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.DumbMemBufferImpl;
import ghidra.program.model.mem.MemBuffer;
import ghidra.test.ToyProgramBuilder;

/**
 * LS-2 code-M1 Task 10: the same fixture is read with the projection off and
 * on; every public listing sequence must be identical, and the native run must
 * not touch a Java code table.
 */
public class CodeProjectionEquivalenceTest extends AbstractGenericTest {

	private static final String ENABLED_PROP = "ghidra.db.nativeCode.enabled";

	@Test
	public void listingReadsMatchBetweenJavaAndProjection() throws Exception {
		Snapshot java = snapshot(false);
		Snapshot projected = snapshot(true);

		assertEquals("public listing reads", java.lines, projected.lines);

		assertTrue("projection must be active", projected.active);
		assertEquals("fallback warnings", 0, projected.fallbackWarnings);
		assertEquals("Java point reads in native mode", 0, projected.javaPointReads);
		assertEquals("Java iterator reads in native mode", 0, projected.javaIterationReads);
		assertTrue("native point reads must be used", projected.nativePointReads > 0);
		assertTrue("native iteration rows must be used", projected.nativeIterationRows > 0);
	}

	private Snapshot snapshot(boolean nativeCode) throws Exception {
		String prior = System.getProperty(ENABLED_PROP);
		System.setProperty(ENABLED_PROP, Boolean.toString(nativeCode));
		ToyProgramBuilder builder = null;
		ProgramDB program = null;
		int tx = -1;
		try {
			builder = new ToyProgramBuilder("CodeProjectionEquivalence", true, this);
			builder.createMemory("B1", "1000", 0x1000);
			builder.addBytesReturn(0x1000);
			builder.addBytesReturn(0x1002);
			builder.addBytesBranch(0x1004, 0x1008);
			builder.addBytesReturn(0x1008);
			builder.addBytesReturn(0x1010);
			program = (ProgramDB) builder.getProgram();
			AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
			Listing listing = program.getListing();

			tx = program.startTransaction("CodeProjectionEquivalence");
			parseStatic(program, listing, space, addr(space, 0x1000), addr(space, 0x1011));
			program.getMemory().setBytes(addr(space, 0x1020), new byte[] { 1, 2, 3, 4 });
			listing.createData(addr(space, 0x1020), new WordDataType());
			listing.createData(addr(space, 0x1030), new WordDataType());
			listing.setComment(addr(space, 0x1000), CommentType.EOL, "eol");
			listing.setComment(addr(space, 0x1000), CommentType.PRE, "");
			listing.setComment(addr(space, 0x1000), CommentType.POST, "中文");
			listing.setComment(addr(space, 0x1002), CommentType.REPEATABLE, "rep\n多字节😀");
			listing.setComment(addr(space, 0x1008), CommentType.PLATE, "plate\n第二行");
			listing.setComment(addr(space, 0x1020), CommentType.EOL, "data-comment");
			listing.setComment(addr(space, 0x1010), CommentType.PLATE, "temp");
			listing.setComment(addr(space, 0x1010), CommentType.PLATE, null);

			CodeManager codeMgr = program.getCodeManager();
			boolean active = codeMgr.nativeCodeAdapter() != null;
			assertEquals("adapter presence", nativeCode, active);
			if (nativeCode && !active) {
				fail("native projection requested but not active");
			}

			long javaPoints = codeMgr.getJavaPointReads();
			long javaIterations = codeMgr.getJavaIterationReads();
			long nativePoints = codeMgr.getNativePointReads();
			long nativeRows = codeMgr.getNativeIterationRows();
			List<String> lines = collect(listing, space);
			return new Snapshot(lines, active, codeMgr.getFallbackWarnings(),
				codeMgr.getJavaPointReads() - javaPoints,
				codeMgr.getJavaIterationReads() - javaIterations,
				codeMgr.getNativePointReads() - nativePoints,
				codeMgr.getNativeIterationRows() - nativeRows);
		}
		finally {
			if (program != null && tx >= 0) {
				program.endTransaction(tx, true);
			}
			if (builder != null) {
				builder.dispose();
			}
			if (prior == null) {
				System.clearProperty(ENABLED_PROP);
			}
			else {
				System.setProperty(ENABLED_PROP, prior);
			}
		}
	}

	private static List<String> collect(Listing listing, AddressSpace space) {
		List<String> lines = new ArrayList<>();
		AddressSet window = new AddressSet(addr(space, 0x1000), addr(space, 0x1040));
		appendInstructions(lines, listing.getInstructions(addr(space, 0x1000), true));
		appendInstructions(lines, listing.getInstructions(addr(space, 0x1010), false));
		appendInstructions(lines, listing.getInstructions(window, true));
		appendData(lines, listing.getDefinedData(addr(space, 0x1000), true));
		appendData(lines, listing.getDefinedData(addr(space, 0x1030), false));
		appendData(lines, listing.getDefinedData(window, true));
		appendCodeUnits(lines, listing.getCodeUnits(window, true));
		appendCodeUnits(lines, listing.getCodeUnits(window, false));

		for (long offset = 0x0ff0; offset <= 0x1040; offset += 2) {
			Address probe = addr(space, offset);
			lines.add("instBefore " + off(offset) + " " + line(listing.getInstructionBefore(probe)));
			lines.add("instAfter " + off(offset) + " " + line(listing.getInstructionAfter(probe)));
			lines.add("dataBefore " + off(offset) + " " + line(listing.getDefinedDataBefore(probe)));
			lines.add("dataAfter " + off(offset) + " " + line(listing.getDefinedDataAfter(probe)));
		}
		for (long offset = 0x1000; offset <= 0x1010; offset += 2) {
			Address probe = addr(space, offset);
			for (CommentType type : CommentType.values()) {
				lines.add("comment " + off(offset) + " " + type + " " +
					listing.getComment(type, probe));
			}
			lines.add("comments " + off(offset) + " " + comments(listing.getAllComments(probe)));
		}
		return lines;
	}

	private static String comments(CodeUnitComments all) {
		if (all == null) {
			return "null";
		}
		StringBuilder text = new StringBuilder();
		for (CommentType type : CommentType.values()) {
			text.append(type).append('=').append(String.valueOf(all.getComment(type))).append(';');
		}
		return text.toString();
	}

	private static void appendInstructions(List<String> lines, InstructionIterator it) {
		while (it.hasNext()) {
			lines.add("inst " + line(it.next()));
		}
	}

	private static void appendData(List<String> lines, DataIterator it) {
		while (it.hasNext()) {
			lines.add("data " + line(it.next()));
		}
	}

	private static void appendCodeUnits(List<String> lines, CodeUnitIterator it) {
		while (it.hasNext()) {
			lines.add("cu " + line(it.next()));
		}
	}

	private static String line(CodeUnit cu) {
		if (cu == null) {
			return "null";
		}
		StringBuilder text = new StringBuilder(cu.getMinAddress().toString());
		text.append('/').append(cu.getLength());
		if (cu instanceof Instruction inst) {
			text.append('/').append(inst.getMnemonicString());
			text.append('/').append(inst.getPrototype().getLength());
			text.append('/').append(inst.isInDelaySlot());
		}
		else if (cu instanceof Data data) {
			text.append('/').append(data.getDataType().getName());
			text.append('/').append(data.isDefined());
		}
		for (CommentType type : CommentType.values()) {
			text.append('/').append(String.valueOf(cu.getComment(type)));
		}
		return text.toString();
	}

	private static String off(long offset) {
		return Long.toHexString(offset);
	}

	private static Address addr(AddressSpace space, long offset) {
		return space.getAddress(offset);
	}

	private static void parseStatic(ProgramDB program, Listing listing, AddressSpace space,
			Address start, Address end) throws Exception {
		Address at = start;
		while (at.compareTo(end) <= 0) {
			MemBuffer buf = new DumbMemBufferImpl(program.getMemory(), at);
			ProcessorContext context =
				new ProgramProcessorContext(program.getProgramContext(), at);
			InstructionPrototype proto = program.getLanguage().parse(buf, context, false);
			listing.createInstruction(at, proto, buf, context, 0);
			CodeUnit unit = listing.getCodeUnitAt(at);
			assertNotNull("no code unit parsed at " + at, unit);
			at = at.add(unit.getLength());
		}
	}

	private record Snapshot(List<String> lines, boolean active, int fallbackWarnings,
			long javaPointReads, long javaIterationReads, long nativePointReads,
			long nativeIterationRows) {
	}
}
