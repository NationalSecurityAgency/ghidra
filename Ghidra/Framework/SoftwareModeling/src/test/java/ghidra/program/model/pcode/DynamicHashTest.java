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
package ghidra.program.model.pcode;

import static org.junit.Assert.*;

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.program.model.address.*;

public class DynamicHashTest extends AbstractGenericTest {

	private static AddressFactory createAddressFactory() {
		AddressSpace ram = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0);
		AddressSpace reg = new GenericAddressSpace("register", 32, AddressSpace.TYPE_REGISTER, 1);
		AddressSpace uniq = new GenericAddressSpace("unique", 32, AddressSpace.TYPE_UNIQUE, 2);
		return new DefaultAddressFactory(new AddressSpace[] { ram, reg, uniq }, ram);
	}

	@Test
	public void testUniqueHashOpRoundTripWhenMethod5BeatsMethod6() {
		AddressFactory af = createAddressFactory();
		AddressSpace ram = af.getAddressSpace("ram");
		AddressSpace reg = af.getAddressSpace("register");
		AddressSpace uniq = af.getAddressSpace("unique");
		PcodeSyntaxTree tree = new PcodeSyntaxTree(af, null);

		Address defPc = ram.getAddress(0x100000);
		Address addPc = ram.getAddress(0x100005);
		Varnode rawA = tree.setInput(tree.newVarnode(8, reg.getAddress(0x10)), true);
		Varnode rawB = tree.setInput(tree.newVarnode(8, reg.getAddress(0x18)), true);
		Varnode in1 = tree.setInput(tree.newVarnode(8, reg.getAddress(0x20)), true);

		PcodeOp[] addOps = new PcodeOp[9];
		for (int i = 0; i < 9; ++i) {
			Varnode defOut = tree.newVarnode(8, uniq.getAddress(0x100 + i * 8));
			int defOpc = (i < 2) ? PcodeOp.INT_XOR : PcodeOp.INT_OR;
			tree.newOp(new SequenceNumber(defPc, i + 1), defOpc,
				new ArrayList<>(List.of(rawA, rawB)), defOut);

			Varnode addOut = tree.newVarnode(8, uniq.getAddress(0x200 + i * 8));
			addOps[i] = tree.newOp(new SequenceNumber(addPc, i + 1), PcodeOp.INT_ADD,
				new ArrayList<>(List.of(defOut, in1)), addOut);
		}

		DynamicHash dh0 = new DynamicHash(addOps[0], 0, tree);
		DynamicHash dh1 = new DynamicHash(addOps[1], 0, tree);
		assertEquals(0x0010526035159a7bL, dh0.getHash());
		assertEquals(0x0012526035159a7bL, dh1.getHash());
		assertSame(addOps[0], DynamicHash.findOp(tree, dh0.getAddress(), dh0.getHash()));
		assertSame(addOps[1], DynamicHash.findOp(tree, dh1.getAddress(), dh1.getHash()));
	}

	@Test
	public void testUniqueHashVarnodeRoundTripWhenMethod1BeatsMethod3() {
		AddressFactory af = createAddressFactory();
		AddressSpace ram = af.getAddressSpace("ram");
		AddressSpace reg = af.getAddressSpace("register");
		AddressSpace uniq = af.getAddressSpace("unique");
		PcodeSyntaxTree tree = new PcodeSyntaxTree(af, null);

		Address defPc = ram.getAddress(0x100001);
		Address addPc = ram.getAddress(0x100006);
		Varnode rawA = tree.setInput(tree.newVarnode(8, reg.getAddress(0x40)), true);
		Varnode rawB = tree.setInput(tree.newVarnode(8, reg.getAddress(0x48)), true);
		Varnode in1 = tree.setInput(tree.newVarnode(8, reg.getAddress(0x50)), true);

		Varnode[] addOuts = new Varnode[9];
		for (int i = 0; i < 9; ++i) {
			Varnode defOut = tree.newVarnode(8, uniq.getAddress(0x300 + i * 8));
			int defOpc = (i < 2) ? PcodeOp.INT_XOR : PcodeOp.INT_OR;
			tree.newOp(new SequenceNumber(defPc, i + 1), defOpc,
				new ArrayList<>(List.of(rawA, rawB)), defOut);

			addOuts[i] = tree.newVarnode(8, reg.getAddress(0x60));
			tree.newOp(new SequenceNumber(addPc, i + 1), PcodeOp.INT_ADD,
				new ArrayList<>(List.of(defOut, in1)), addOuts[i]);
		}

		DynamicHash dh0 = new DynamicHash(addOuts[0], tree);
		DynamicHash dh1 = new DynamicHash(addOuts[1], tree);
		assertEquals(0x0010127fcb952cb2L, dh0.getHash());
		assertEquals(0x0012127fcb952cb2L, dh1.getHash());
		assertSame(addOuts[0], DynamicHash.findVarnode(tree, dh0.getAddress(), dh0.getHash()));
		assertSame(addOuts[1], DynamicHash.findVarnode(tree, dh1.getAddress(), dh1.getHash()));
	}
}
