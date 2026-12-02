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

import java.math.BigInteger;

import org.junit.Test;

import ghidra.lisa.pcode.locations.PcodeLocation;
import ghidra.lisa.pcode.statements.PcodeBinaryOperator;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.pcode.*;
import it.unive.lisa.analysis.nonrelational.value.ValueEnvironment;
import it.unive.lisa.program.SyntheticLocation;
import it.unive.lisa.program.cfg.*;
import it.unive.lisa.symbolic.value.Identifier;
import it.unive.lisa.symbolic.value.Variable;
import it.unive.lisa.type.Untyped;
import it.unive.lisa.util.numeric.MathNumber;

/**
 * Unit-level regression tests for the pcode abstract domain fixes.  These
 * construct {@link PcodeOp}s directly and exercise the domain transfer
 * functions without requiring a program database or decompiler
 */
public class PcodeDomainRegressionTest {

	private final AddressSpace ram =
		new GenericAddressSpace("ram", 32, AddressSpace.TYPE_RAM, 0);
	private final AddressSpace reg =
		new GenericAddressSpace("register", 32, AddressSpace.TYPE_REGISTER, 1);
	private final AddressSpace cst =
		new GenericAddressSpace("const", 32, AddressSpace.TYPE_CONSTANT, 2);

	private int seq = 0;

	private PcodeOp op(int opcode, Varnode out, Varnode... in) {
		SequenceNumber sn = new SequenceNumber(ram.getAddress(0x1000), seq++);
		return new PcodeOp(sn, opcode, in, out);
	}

	private Varnode rvn(long offset, int size) {
		return new Varnode(reg.getAddress(offset), size);
	}

	private Varnode cvn(long value, int size) {
		return new Varnode(cst.getAddress(value), size);
	}

	private ProgramPoint pp(PcodeOp op) {
		return new ProgramPoint() {
			@Override
			public CFG getCFG() {
				return null;
			}

			@Override
			public CodeLocation getLocation() {
				return new PcodeLocation(op);
			}
		};
	}

	private PcodeInterval interval(long low, long high) {
		return new PcodeInterval(new LongInterval(low, high));
	}

	@Test
	public void testLongIntervalIsLong() {
		// is(long) used to truncate its argument to int
		LongInterval big = new LongInterval(0x100000000L, 0x100000000L);
		assertTrue(big.is(0x100000000L));
		assertFalse(big.is(0));   // 0x100000000 truncated to int is 0
		assertFalse(big.is(1));
	}

	@Test
	public void testIntervalIntNegateIsBitwiseNot() {
		// INT_NEGATE is ~x == -x - 1, INT_2COMP is -x
		PcodeOp not = op(PcodeOp.INT_NEGATE, rvn(0, 8), rvn(8, 8));
		PcodeOp neg = op(PcodeOp.INT_2COMP, rvn(0, 8), rvn(8, 8));
		PcodeInterval arg = interval(5, 5);
		assertEquals(interval(-6, -6),
			PcodeInterval.TOP.evalUnaryExpression(null, arg, pp(not), null));
		assertEquals(interval(-5, -5),
			PcodeInterval.TOP.evalUnaryExpression(null, arg, pp(neg), null));
	}

	@Test
	public void testIntervalUnhandledBinaryOpIsTop() {
		// unhandled binary ops used to evaluate to the left operand
		PcodeOp and = op(PcodeOp.INT_AND, rvn(0, 8), rvn(8, 8), rvn(16, 8));
		PcodeInterval result = PcodeInterval.TOP.evalBinaryExpression(
			new PcodeBinaryOperator(and), interval(5, 5), interval(3, 3), pp(and), null);
		assertTrue(result.isTop());
	}

	@Test
	public void testSignBitwiseOps() throws Exception {
		PcodeOp or = op(PcodeOp.INT_OR, rvn(0, 8), rvn(8, 8), rvn(16, 8));
		PcodeOp and = op(PcodeOp.INT_AND, rvn(0, 8), rvn(8, 8), rvn(16, 8));
		PcodeOp xor = op(PcodeOp.INT_XOR, rvn(0, 8), rvn(8, 8), rvn(16, 8));
		PcodeSign top = PcodeSign.TOP;

		// TOP | TOP used to yield POS
		assertTrue(top.evalBinaryExpression(null, top, top, pp(or), null).isTop());
		// NEG | anything has the sign bit set
		assertEquals(PcodeSign.NEG,
			top.evalBinaryExpression(null, PcodeSign.NEG, top, pp(or), null));
		// POS & POS may be zero (e.g. 1 & 2)
		assertTrue(top.evalBinaryExpression(null, PcodeSign.POS, top, pp(and), null).isTop());
		// 0 ^ x == x (used to yield x.opposite())
		assertEquals(PcodeSign.NEG,
			top.evalBinaryExpression(null, PcodeSign.ZERO, PcodeSign.NEG, pp(xor), null));
		// POS ^ POS may be zero (e.g. 5 ^ 5)
		assertTrue(
			top.evalBinaryExpression(null, PcodeSign.POS, PcodeSign.POS, pp(xor), null).isTop());
	}

	@Test
	public void testSignGetValue() {
		// getValue used to construct invalid lattice elements (byte 1 == BOTTOM)
		Register r = new Register("TESTREG", "", reg.getAddress(0x20), 8, true, 0);
		PcodeSign sign = new PcodeSign();
		assertSame(PcodeSign.POS, sign.getValue(new RegisterValue(r, BigInteger.valueOf(4))));
		assertSame(PcodeSign.ZERO, sign.getValue(new RegisterValue(r, BigInteger.ZERO)));
		PcodeSign fromReg = sign.getValue(new RegisterValue(r, BigInteger.valueOf(4)));
		assertFalse(fromReg.isBottom());
		assertFalse(fromReg.isTop());
	}

	@Test
	public void testTaintLubCanonicalJoinTable() throws Exception {
		PcodeTaint domain = new PcodeTaint();
		PcodeTaint bottom = domain.bottom();
		PcodeTaint clean = domain.clean();
		PcodeTaint tainted = domain.tainted();
		// Check the join table for the canonical bottom, clean, and tainted values.
		PcodeTaint[] values = { bottom, clean, tainted };
		PcodeTaint[][] expected = {
			{ bottom, clean, tainted },
			{ clean, clean, tainted },
			{ tainted, tainted, tainted }
		};
		for (int i = 0; i < values.length; i++) {
			for (int j = 0; j < values.length; j++) {
				assertSame("join table [" + i + "][" + j + "]", expected[i][j],
					values[i].lub(values[j]));
			}
		}
	}

	@Test
	public void testTaintLubIsCommutative() throws Exception {
		PcodeTaint domain = new PcodeTaint();
		PcodeTaint[] values = { domain.bottom(), domain.clean(), domain.tainted() };
		for (PcodeTaint left : values) {
			for (PcodeTaint right : values) {
				assertSame(left.lub(right), right.lub(left));
			}
		}
	}

	@Test
	public void testTaintLubIdempotenceAndBottomIdentity() throws Exception {
		PcodeTaint domain = new PcodeTaint();
		PcodeTaint bottom = domain.bottom();
		PcodeTaint[] values = { bottom, domain.clean(), domain.tainted() };
		for (PcodeTaint value : values) {
			assertSame(value, value.lub(value));
			assertSame(value, bottom.lub(value));
			assertSame(value, value.lub(bottom));
		}
	}

	@Test
	public void testTaintLubNullPreservesReceiver() throws Exception {
		PcodeTaint domain = new PcodeTaint();
		PcodeTaint[] values = { domain.bottom(), domain.clean(), domain.tainted() };
		// Match LiSA BaseLattice's convention for a null right operand.
		for (PcodeTaint value : values) {
			assertSame(value, value.lub(null));
		}
	}

	@Test
	public void testByteCPTopOperands() throws Exception {
		PcodeByteBasedConstantPropagation topv =
			new PcodeByteBasedConstantPropagation(5L).top();
		PcodeByteBasedConstantPropagation zero = new PcodeByteBasedConstantPropagation(0L);
		PcodeByteBasedConstantPropagation five = new PcodeByteBasedConstantPropagation(5L);

		// TOP * 5 used to yield constant 0 (TOP's sentinel value is 0)
		PcodeOp mul = op(PcodeOp.INT_MULT, rvn(0, 8), rvn(8, 8), cvn(5, 8));
		assertTrue(topv.evalBinaryExpression(new PcodeBinaryOperator(mul), topv, five,
			pp(null), null).isTop());

		// TOP * 0 is still constant 0
		assertEquals(zero, topv.evalBinaryExpression(new PcodeBinaryOperator(mul), topv, zero,
			pp(null), null));

		// TOP - TOP used to yield constant 0 ("same abstract value" is not "same variable"
		PcodeOp sub = op(PcodeOp.INT_SUB, rvn(0, 8), rvn(8, 8), rvn(16, 8));
		assertTrue(topv.evalBinaryExpression(new PcodeBinaryOperator(sub), topv, topv,
			pp(sub), null).isTop());
	}

	@Test
	public void testParityNegativeDivAndDefault() throws Exception {
		PcodeOp not = op(PcodeOp.INT_NEGATE, rvn(0, 8), rvn(8, 8));
		// ~x flips parity (used to pass parity through unchanged)
		assertEquals(PcodeParity.ODD,
			PcodeParity.TOP.evalUnaryExpression(null, PcodeParity.EVEN, pp(not), null));
		assertEquals(PcodeParity.EVEN,
			PcodeParity.TOP.evalUnaryExpression(null, PcodeParity.ODD, pp(not), null));

		// truncating division does not preserve parity (7/3 == 2)
		PcodeOp div = op(PcodeOp.INT_DIV, rvn(0, 8), rvn(8, 8), rvn(16, 8));
		assertTrue(PcodeParity.TOP.evalBinaryExpression(null, PcodeParity.ODD, PcodeParity.ODD,
			pp(div), null).isTop());

		// unhandled ops (e.g. shifts) used to pass the left parity through
		PcodeOp shl = op(PcodeOp.INT_LEFT, rvn(0, 8), rvn(8, 8), cvn(1, 4));
		assertTrue(PcodeParity.TOP.evalBinaryExpression(null, PcodeParity.ODD, PcodeParity.ODD,
			pp(shl), null).isTop());
	}

	@Test
	public void testLowX86UnmatchedFlagPatternNoNPE() throws Exception {
		// An unmatched flag pattern used to throw NPE (switch on null string in
		//  buildInterval); it must instead leave the environmnent unrefined
		Varnode ofFlag = rvn(0x20b, 1);
		Varnode sfFlag = rvn(0x207, 1);
		// INT_NOTEQUAL SF, OF -> SF : terminal, but pattern "(207)" is not an
		//  entry of the jump table
		PcodeOp cmp = op(PcodeOp.INT_NOTEQUAL, sfFlag, ofFlag, sfFlag);

		Identifier ofId = new Variable(Untyped.INSTANCE, ofFlag.getAddress().toString(),
			SyntheticLocation.INSTANCE);
		Identifier sfId = new Variable(Untyped.INSTANCE, sfFlag.getAddress().toString(),
			SyntheticLocation.INSTANCE);

		PcodeInterval flagVal = interval(0, 1);  // no targetL terminates buildKey
		PcodeInterval cmpVal = interval(0, 1);
		cmpVal.bound = new MathNumber(5);

		ValueEnvironment<PcodeInterval> env =
			new ValueEnvironment<PcodeInterval>(new PcodeIntervalLowX86());
		env = env.putState(ofId, flagVal);
		env = env.putState(sfId, cmpVal);

		PcodeInterval val = interval(0, 1);
		val.target = cmp;
		val.bound = new MathNumber(5);

		PcodeIntervalLowX86 dom = new PcodeIntervalLowX86();
		ValueEnvironment<PcodeInterval> result =
			dom.updateImpliedConditions(env, pp(cmp), pp(cmp), val, false);
		assertEquals(env, result);
	}

}
