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
package ghidra.app.plugin.core.analysis;

import static org.junit.Assert.*;

import org.junit.*;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.test.TestEnv;

public class MipsOcteonTest extends AbstractGhidraHeadlessIntegrationTest {

	private TestEnv env;
	private Program program;
	private ProgramBuilder builder;

	@Before
	public void setUp() throws Exception {
		env = new TestEnv();
	}

	@After
	public void tearDown() throws Exception {
		if (builder != null) {
			builder.dispose();
		}
		env.dispose();
	}

	private Address addr(String address) {
		return program.getAddressFactory().getAddress(address);
	}

	@Test
	public void testOcteonInstructionsBigEndian() throws Exception {
		builder = new ProgramBuilder("OcteonTestBE", "MIPS:BE:64:octeon");
		builder.createMemory("RAM", "0x1000", 0x1000);

		// BADDU v0, a0, a1 (0x70851028)
		builder.setBytes("0x1000", "70 85 10 28");
		// DMUL v0, a0, a1 (0x70851003)
		builder.setBytes("0x1004", "70 85 10 03");
		// POP v0, a0 (0x7080102c)
		builder.setBytes("0x1008", "70 80 10 2c");
		// DPOP v0, a0 (0x7080102d)
		builder.setBytes("0x100c", "70 80 10 2d");
		// SEQ v0, a0, a1 (0x7085102a)
		builder.setBytes("0x1010", "70 85 10 2a");
		// SEQI v0, a0, 0x12 (0x708204ae)
		builder.setBytes("0x1014", "70 82 04 ae");
		// SNE v0, a0, a1 (0x7085102b)
		builder.setBytes("0x1018", "70 85 10 2b");
		// SNEI v0, a0, 0x12 (0x708204af)
		builder.setBytes("0x101c", "70 82 04 af");
		// CINS v0, a0, 5, 10 (0x70825172)
		builder.setBytes("0x1020", "70 82 51 72");
		// CINS32 v0, a0, 5, 10 (0x70825173)
		builder.setBytes("0x1024", "70 82 51 73");
		// EXTS v0, a0, 5, 10 (0x7082517a)
		builder.setBytes("0x1028", "70 82 51 7a");
		// EXTS32 v0, a0, 5, 10 (0x7082517b)
		builder.setBytes("0x102c", "70 82 51 7b");
		// MTM0 a0 (0x70800008)
		builder.setBytes("0x1030", "70 80 00 08");
		// MTM1 a0 (0x7080000c)
		builder.setBytes("0x1034", "70 80 00 0c");
		// MTM2 a0 (0x7080000d)
		builder.setBytes("0x1038", "70 80 00 0d");
		// MTP0 a0 (0x70800009)
		builder.setBytes("0x103c", "70 80 00 09");
		// MTP1 a0 (0x7080000a)
		builder.setBytes("0x1040", "70 80 00 0a");
		// MTP2 a0 (0x7080000b)
		builder.setBytes("0x1044", "70 80 00 0b");
		// SAA a0, (a1) (0x70a40018)
		builder.setBytes("0x1048", "70 a4 00 18");
		// SAAD a0, (a1) (0x70a40019)
		builder.setBytes("0x104c", "70 a4 00 19");
		// VMULU v0, a0, a1 (0x7085100f)
		builder.setBytes("0x1050", "70 85 10 0f");
		// VMM0 v0, a0, a1 (0x70851010)
		builder.setBytes("0x1054", "70 85 10 10");
		// V3MULU v0, a0, a1 (0x70851011)
		builder.setBytes("0x1058", "70 85 10 11");
		// SYNCIOBDMA (0x0000008f)
		builder.setBytes("0x105c", "00 00 00 8f");
		// SYNCS (0x0000018f)
		builder.setBytes("0x1060", "00 00 01 8f");
		// SYNCW (0x0000010f)
		builder.setBytes("0x1064", "00 00 01 0f");
		// SYNCWS (0x0000014f)
		builder.setBytes("0x1068", "00 00 01 4f");
		// BBIT0 a0, 5, 0x1080 (0xc8850004)
		builder.setBytes("0x106c", "c8 85 00 04");
		builder.setBytes("0x1070", "00 00 00 00"); // nop
		// BBIT032 a0, 5, 0x1088 (0xd8850004)
		builder.setBytes("0x1074", "d8 85 00 04");
		builder.setBytes("0x1078", "00 00 00 00"); // nop
		// BBIT1 a0, 5, 0x1090 (0xe8850004)
		builder.setBytes("0x107c", "e8 85 00 04");
		builder.setBytes("0x1080", "00 00 00 00"); // nop
		// BBIT132 a0, 5, 0x1098 (0xf8850004)
		builder.setBytes("0x1084", "f8 85 00 04");
		builder.setBytes("0x1088", "00 00 00 00"); // nop
		// RDHWR v0, HW_ChOrd (0x7C02F03B)
		builder.setBytes("0x108c", "7c 02 f0 3b");
		// RDHWR v0, HW_CvmCount (0x7C02F83B)
		builder.setBytes("0x1090", "7c 02 f8 3b");

		program = builder.getProgram();
		builder.disassemble("0x1000", 0x98);

		Instruction ins = program.getListing().getInstructionAt(addr("0x1000"));
		assertNotNull(ins);
		assertEquals("baddu", ins.getMnemonicString());
		assertEquals("baddu v0,a0,a1", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1004"));
		assertNotNull(ins);
		assertEquals("dmul", ins.getMnemonicString());
		assertEquals("dmul v0,a0,a1", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1008"));
		assertNotNull(ins);
		assertEquals("pop", ins.getMnemonicString());
		assertEquals("pop v0,a0", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x100c"));
		assertNotNull(ins);
		assertEquals("dpop", ins.getMnemonicString());
		assertEquals("dpop v0,a0", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1010"));
		assertNotNull(ins);
		assertEquals("seq", ins.getMnemonicString());
		assertEquals("seq v0,a0,a1", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1014"));
		assertNotNull(ins);
		assertEquals("seqi", ins.getMnemonicString());
		assertEquals("seqi v0,a0,0x12", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1018"));
		assertNotNull(ins);
		assertEquals("sne", ins.getMnemonicString());
		assertEquals("sne v0,a0,a1", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x101c"));
		assertNotNull(ins);
		assertEquals("snei", ins.getMnemonicString());
		assertEquals("snei v0,a0,0x12", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1020"));
		assertNotNull(ins);
		assertEquals("cins", ins.getMnemonicString());
		assertEquals("cins v0,a0,0x5,0xa", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1024"));
		assertNotNull(ins);
		assertEquals("cins32", ins.getMnemonicString());
		assertEquals("cins32 v0,a0,0x5,0xa", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1028"));
		assertNotNull(ins);
		assertEquals("exts", ins.getMnemonicString());
		assertEquals("exts v0,a0,0x5,0xa", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x102c"));
		assertNotNull(ins);
		assertEquals("exts32", ins.getMnemonicString());
		assertEquals("exts32 v0,a0,0x5,0xa", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1030"));
		assertNotNull(ins);
		assertEquals("mtm0", ins.getMnemonicString());
		assertEquals("mtm0 a0", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1034"));
		assertNotNull(ins);
		assertEquals("mtm1", ins.getMnemonicString());
		assertEquals("mtm1 a0", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1038"));
		assertNotNull(ins);
		assertEquals("mtm2", ins.getMnemonicString());
		assertEquals("mtm2 a0", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x103c"));
		assertNotNull(ins);
		assertEquals("mtp0", ins.getMnemonicString());
		assertEquals("mtp0 a0", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1040"));
		assertNotNull(ins);
		assertEquals("mtp1", ins.getMnemonicString());
		assertEquals("mtp1 a0", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1044"));
		assertNotNull(ins);
		assertEquals("mtp2", ins.getMnemonicString());
		assertEquals("mtp2 a0", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1048"));
		assertNotNull(ins);
		assertEquals("saa", ins.getMnemonicString());
		assertEquals("saa a0,(a1)", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x104c"));
		assertNotNull(ins);
		assertEquals("saad", ins.getMnemonicString());
		assertEquals("saad a0,(a1)", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1050"));
		assertNotNull(ins);
		assertEquals("vmulu", ins.getMnemonicString());
		assertEquals("vmulu v0,a0,a1", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1054"));
		assertNotNull(ins);
		assertEquals("vmm0", ins.getMnemonicString());
		assertEquals("vmm0 v0,a0,a1", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1058"));
		assertNotNull(ins);
		assertEquals("v3mulu", ins.getMnemonicString());
		assertEquals("v3mulu v0,a0,a1", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x105c"));
		assertNotNull(ins);
		assertEquals("synciobdma", ins.getMnemonicString());
		assertEquals("synciobdma", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1060"));
		assertNotNull(ins);
		assertEquals("syncs", ins.getMnemonicString());
		assertEquals("syncs", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1064"));
		assertNotNull(ins);
		assertEquals("syncw", ins.getMnemonicString());
		assertEquals("syncw", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1068"));
		assertNotNull(ins);
		assertEquals("syncws", ins.getMnemonicString());
		assertEquals("syncws", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x106c"));
		assertNotNull(ins);
		assertEquals("bbit0", ins.getMnemonicString());
		assertEquals("bbit0 a0,0x5,0x00001080", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1074"));
		assertNotNull(ins);
		assertEquals("bbit032", ins.getMnemonicString());
		assertEquals("bbit032 a0,0x5,0x00001088", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x107c"));
		assertNotNull(ins);
		assertEquals("bbit1", ins.getMnemonicString());
		assertEquals("bbit1 a0,0x5,0x00001090", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1084"));
		assertNotNull(ins);
		assertEquals("bbit132", ins.getMnemonicString());
		assertEquals("bbit132 a0,0x5,0x00001098", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x108c"));
		assertNotNull(ins);
		assertEquals("rdhwr", ins.getMnemonicString());
		assertEquals("rdhwr v0,HW_ChOrd", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1090"));
		assertNotNull(ins);
		assertEquals("rdhwr", ins.getMnemonicString());
		assertEquals("rdhwr v0,HW_CvmCount", ins.toString());
	}

	@Test
	public void testOcteonInstructionsLittleEndian() throws Exception {
		builder = new ProgramBuilder("OcteonTestLE", "MIPS:LE:64:octeon");
		builder.createMemory("RAM", "0x1000", 0x1000);

		// BADDU v0, a0, a1 (0x70851028 in LE: 28 10 85 70)
		builder.setBytes("0x1000", "28 10 85 70");
		// BBIT0 a0, 5, 0x100c (0xc8850001 in LE: 01 00 85 c8)
		builder.setBytes("0x1004", "01 00 85 c8");
		builder.setBytes("0x1008", "00 00 00 00");

		program = builder.getProgram();
		builder.disassemble("0x1000", 0xc);

		Instruction ins = program.getListing().getInstructionAt(addr("0x1000"));
		assertNotNull(ins);
		assertEquals("baddu", ins.getMnemonicString());
		assertEquals("baddu v0,a0,a1", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1004"));
		assertNotNull(ins);
		assertEquals("bbit0", ins.getMnemonicString());
		assertEquals("bbit0 a0,0x5,0x0000100c", ins.toString());
	}

	@Test
	public void testOcteonInstructions32Addr() throws Exception {
		builder = new ProgramBuilder("OcteonTest32Addr", "MIPS:BE:64:octeon-32addr");
		builder.createMemory("RAM", "0x1000", 0x1000);

		// BADDU v0, a0, a1
		builder.setBytes("0x1000", "70 85 10 28");
		// BBIT0 a0, 5, 0x1014
		builder.setBytes("0x1004", "c8 85 00 03");
		builder.setBytes("0x1008", "00 00 00 00");

		program = builder.getProgram();
		builder.disassemble("0x1000", 0xc);

		Instruction ins = program.getListing().getInstructionAt(addr("0x1000"));
		assertNotNull(ins);
		assertEquals("baddu", ins.getMnemonicString());
		assertEquals("baddu v0,a0,a1", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1004"));
		assertNotNull(ins);
		assertEquals("bbit0", ins.getMnemonicString());
		assertEquals("bbit0 a0,0x5,0x00001014", ins.toString());
	}

	@Test
	public void testDefaultMips64SupportsNonConflictingOcteon() throws Exception {
		builder = new ProgramBuilder("Mips64Test", "MIPS:BE:64:default");
		builder.createMemory("RAM", "0x1000", 0x1000);

		// BADDU v0, a0, a1
		builder.setBytes("0x1000", "70 85 10 28");
		// DMUL v0, a0, a1
		builder.setBytes("0x1004", "70 85 10 03");
		// POP v0, a0
		builder.setBytes("0x1008", "70 80 10 2c");
		// CINS v0, a0, 5, 10
		builder.setBytes("0x100c", "70 82 51 72");

		program = builder.getProgram();
		builder.disassemble("0x1000", 0x10);

		Instruction ins = program.getListing().getInstructionAt(addr("0x1000"));
		assertNotNull(ins);
		assertEquals("baddu", ins.getMnemonicString());
		assertEquals("baddu v0,a0,a1", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1004"));
		assertNotNull(ins);
		assertEquals("dmul", ins.getMnemonicString());
		assertEquals("dmul v0,a0,a1", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x1008"));
		assertNotNull(ins);
		assertEquals("pop", ins.getMnemonicString());
		assertEquals("pop v0,a0", ins.toString());

		ins = program.getListing().getInstructionAt(addr("0x100c"));
		assertNotNull(ins);
		assertEquals("cins", ins.getMnemonicString());
		assertEquals("cins v0,a0,0x5,0xa", ins.toString());
	}
}
