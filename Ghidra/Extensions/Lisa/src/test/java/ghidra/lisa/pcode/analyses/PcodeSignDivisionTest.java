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
package ghidra.lisa.pcode.analyses;

import static org.junit.Assert.*;

import org.junit.Test;

import ghidra.lisa.pcode.locations.PcodeLocation;
import ghidra.lisa.pcode.statements.PcodeBinaryOperator;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.pcode.*;
import it.unive.lisa.analysis.SemanticException;
import it.unive.lisa.analysis.nonrelational.value.ValueEnvironment;
import it.unive.lisa.program.SyntheticLocation;
import it.unive.lisa.program.cfg.*;
import it.unive.lisa.program.type.Int32Type;
import it.unive.lisa.symbolic.value.*;

/** Tests integer division signs without a program database or native libraries. */
public class PcodeSignDivisionTest {

	private static final PcodeSign[] NON_BOTTOM = {
		PcodeSign.ZERO, PcodeSign.POS, PcodeSign.NEG, PcodeSign.TOP
	};
	private final AddressSpace ram =
		new GenericAddressSpace("ram", 32, AddressSpace.TYPE_RAM, 0);
	private final AddressSpace registers =
		new GenericAddressSpace("register", 32, AddressSpace.TYPE_REGISTER, 1);
	private int sequence;

	private PcodeOp op(int opcode) {
		Varnode[] inputs = {
			new Varnode(registers.getAddress(4), 4),
			new Varnode(registers.getAddress(8), 4)
		};
		return new PcodeOp(new SequenceNumber(ram.getAddress(0x1000), sequence++), opcode,
			inputs, new Varnode(registers.getAddress(0), 4));
	}

	private ProgramPoint pp(PcodeOp operation) {
		return new ProgramPoint() {
			@Override
			public CFG getCFG() {
				return null;
			}

			@Override
			public CodeLocation getLocation() {
				return new PcodeLocation(operation);
			}
		};
	}

	private Constant bits(int value) {
		return new Constant(Int32Type.INSTANCE, value, SyntheticLocation.INSTANCE);
	}

	private PcodeSign sign(int value) {
		return PcodeSign.TOP.evalNonNullConstant(bits(value), null, null);
	}

	private PcodeSign binary(int opcode, PcodeSign left, PcodeSign right) {
		PcodeOp operation = op(opcode);
		return PcodeSign.TOP.evalBinaryExpression(new PcodeBinaryOperator(operation), left,
			right, pp(operation), null);
	}

	private PcodeSign eval(int opcode, ValueExpression left, ValueExpression right)
			throws SemanticException {
		PcodeOp operation = op(opcode);
		BinaryExpression expression = new BinaryExpression(Int32Type.INSTANCE, left, right,
			new PcodeBinaryOperator(operation), new PcodeLocation(operation));
		return PcodeSign.TOP.eval(expression, new ValueEnvironment<>(PcodeSign.TOP),
			pp(operation), null);
	}

	@Test
	public void testSignedDivisionSignPairs() {
		PcodeSign[][] expected = {
			{ PcodeSign.BOTTOM, PcodeSign.ZERO, PcodeSign.ZERO, PcodeSign.ZERO },
			{ PcodeSign.BOTTOM, PcodeSign.TOP, PcodeSign.TOP, PcodeSign.TOP },
			{ PcodeSign.BOTTOM, PcodeSign.TOP, PcodeSign.TOP, PcodeSign.TOP },
			{ PcodeSign.BOTTOM, PcodeSign.TOP, PcodeSign.TOP, PcodeSign.TOP }
		};
		for (int left = 0; left < NON_BOTTOM.length; left++) {
			for (int right = 0; right < NON_BOTTOM.length; right++) {
				assertSame(NON_BOTTOM[left] + " / " + NON_BOTTOM[right], expected[left][right],
					binary(PcodeOp.INT_SDIV, NON_BOTTOM[left], NON_BOTTOM[right]));
			}
		}
	}

	@Test
	public void testTruncatedConcreteQuotientsAreCovered() throws SemanticException {
		int[] witnesses = { 1, 2, 4, -1, -2, -4 };
		for (int left : witnesses) {
			for (int right : witnesses) {
				PcodeSign result = binary(PcodeOp.INT_SDIV, sign(left), sign(right));
				// Each sign pair admits zero as well as a strictly signed quotient.
				assertSame(PcodeSign.TOP, result);
				assertTrue(left + " / " + right, sign(left / right).lessOrEqual(result));
				assertSame(result, eval(PcodeOp.INT_SDIV, bits(left), bits(right)));
			}
		}
	}

	@Test
	public void testZeroAndUnknownOperandsThroughVisitor() throws SemanticException {
		ValueExpression unknown =
			new Variable(Int32Type.INSTANCE, "unknown", SyntheticLocation.INSTANCE);
		for (ValueExpression divisor : new ValueExpression[] { bits(2), bits(-2), unknown }) {
			// Normal-result policy: a possibly zero divisor does not change a zero quotient.
			assertSame(PcodeSign.ZERO, eval(PcodeOp.INT_SDIV, bits(0), divisor));
			assertSame(PcodeSign.TOP, eval(PcodeOp.INT_SDIV, unknown, divisor));
		}
		for (ValueExpression numerator : new ValueExpression[] {
			bits(0), bits(1), bits(-1), unknown }) {
			assertSame(PcodeSign.BOTTOM, eval(PcodeOp.INT_SDIV, numerator, bits(0)));
		}
		assertSame(PcodeSign.TOP, eval(PcodeOp.INT_SDIV, bits(1), unknown));
		assertSame(PcodeSign.TOP, eval(PcodeOp.INT_SDIV, bits(-1), unknown));
	}

	@Test
	public void testBottomOperandsRemainStrict() throws SemanticException {
		ValueExpression invalid = new PushInv(Int32Type.INSTANCE, SyntheticLocation.INSTANCE);
		ValueExpression unknown =
			new Variable(Int32Type.INSTANCE, "unknown", SyntheticLocation.INSTANCE);
		for (int opcode : new int[] { PcodeOp.INT_SDIV, PcodeOp.INT_DIV, PcodeOp.FLOAT_DIV }) {
			for (ValueExpression operand : new ValueExpression[] {
				bits(0), bits(1), bits(-1), unknown, invalid }) {
				assertSame(PcodeSign.BOTTOM, eval(opcode, invalid, operand));
				assertSame(PcodeSign.BOTTOM, eval(opcode, operand, invalid));
			}
		}
	}

	@Test
	public void testUnsignedAndFloatingDivisionRemainTop() throws SemanticException {
		ValueExpression[] operands = {
			bits(0), bits(1), bits(-1),
			new Variable(Int32Type.INSTANCE, "unknown", SyntheticLocation.INSTANCE)
		};
		for (int opcode : new int[] { PcodeOp.INT_DIV, PcodeOp.FLOAT_DIV }) {
			for (int left = 0; left < NON_BOTTOM.length; left++) {
				for (int right = 0; right < NON_BOTTOM.length; right++) {
					assertSame(PcodeSign.TOP, binary(opcode, NON_BOTTOM[left], NON_BOTTOM[right]));
					assertSame(PcodeSign.TOP, eval(opcode, operands[left], operands[right]));
				}
			}
		}
	}
}
