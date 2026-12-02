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
import ghidra.lisa.pcode.statements.PcodeUnaryOperator;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.pcode.*;
import it.unive.lisa.analysis.SemanticException;
import it.unive.lisa.analysis.lattices.Satisfiability;
import it.unive.lisa.analysis.nonrelational.value.ValueEnvironment;
import it.unive.lisa.program.SyntheticLocation;
import it.unive.lisa.program.cfg.*;
import it.unive.lisa.program.type.Int32Type;
import it.unive.lisa.symbolic.value.*;
import it.unive.lisa.symbolic.value.operator.binary.*;
import it.unive.lisa.symbolic.value.operator.unary.LogicalNegation;

/**
 * Integer-only sign policy tests using pcode and LiSA expressions without a program database.
 */
public class PcodeSignFloatingPointTest {

	private static final PcodeSign[] NON_BOTTOM = {
		PcodeSign.ZERO, PcodeSign.POS, PcodeSign.NEG, PcodeSign.TOP
	};
	private static final int[] FLOAT_UNARY = {
		PcodeOp.FLOAT_NAN, PcodeOp.FLOAT_NEG, PcodeOp.FLOAT_ABS, PcodeOp.FLOAT_SQRT,
		PcodeOp.FLOAT_INT2FLOAT, PcodeOp.FLOAT_FLOAT2FLOAT, PcodeOp.FLOAT_TRUNC,
		PcodeOp.FLOAT_CEIL, PcodeOp.FLOAT_FLOOR, PcodeOp.FLOAT_ROUND
	};
	private static final int[] FLOAT_BINARY = {
		PcodeOp.FLOAT_ADD, PcodeOp.FLOAT_SUB, PcodeOp.FLOAT_DIV, PcodeOp.FLOAT_MULT,
		PcodeOp.FLOAT_EQUAL, PcodeOp.FLOAT_NOTEQUAL, PcodeOp.FLOAT_LESS,
		PcodeOp.FLOAT_LESSEQUAL
	};
	private static final int[] FLOAT_COMPARISONS = {
		PcodeOp.FLOAT_EQUAL, PcodeOp.FLOAT_NOTEQUAL, PcodeOp.FLOAT_LESS,
		PcodeOp.FLOAT_LESSEQUAL
	};
	private final AddressSpace ram =
		new GenericAddressSpace("ram", 32, AddressSpace.TYPE_RAM, 0);
	private final AddressSpace registers =
		new GenericAddressSpace("register", 32, AddressSpace.TYPE_REGISTER, 1);
	private int sequence;

	private PcodeOp op(int opcode, int arity) {
		Varnode[] inputs = new Varnode[arity];
		for (int i = 0; i < arity; i++) {
			inputs[i] = new Varnode(registers.getAddress(4L * (i + 1)), 4);
		}
		return new PcodeOp(new SequenceNumber(ram.getAddress(0x1000), sequence++), opcode,
			inputs, new Varnode(registers.getAddress(0), 4));
	}

	private ProgramPoint pp(PcodeOp op) {
		return point(new PcodeLocation(op));
	}

	private ProgramPoint point(CodeLocation location) {
		return new ProgramPoint() {
			@Override
			public CFG getCFG() {
				return null;
			}

			@Override
			public CodeLocation getLocation() {
				return location;
			}
		};
	}

	private Constant bits(int value) {
		return new Constant(Int32Type.INSTANCE, value, SyntheticLocation.INSTANCE);
	}

	private Identifier variable(String name) {
		return new Variable(Int32Type.INSTANCE, name, SyntheticLocation.INSTANCE);
	}

	private BinaryOperator comparison(int opcode) {
		return switch (opcode) {
			case PcodeOp.FLOAT_EQUAL -> ComparisonEq.INSTANCE;
			case PcodeOp.FLOAT_NOTEQUAL -> ComparisonNe.INSTANCE;
			case PcodeOp.FLOAT_LESS -> ComparisonLt.INSTANCE;
			case PcodeOp.FLOAT_LESSEQUAL -> ComparisonLe.INSTANCE;
			default -> throw new IllegalArgumentException("Not a floating-point comparison");
		};
	}

	private BinaryExpression binary(PcodeOp op, BinaryOperator operator,
			ValueExpression left, ValueExpression right) {
		return new BinaryExpression(Int32Type.INSTANCE, left, right, operator,
			new PcodeLocation(op));
	}

	private PcodeSign unary(int opcode, PcodeSign argument) {
		PcodeOp operation = op(opcode, 1);
		return PcodeSign.TOP.evalUnaryExpression(new PcodeUnaryOperator(operation), argument,
			pp(operation), null);
	}

	private PcodeSign binary(int opcode, PcodeSign left, PcodeSign right) {
		PcodeOp operation = op(opcode, 2);
		return PcodeSign.TOP.evalBinaryExpression(new PcodeBinaryOperator(operation), left,
			right, pp(operation), null);
	}

	/** Tests every unary floating-point opcode, including previously unhandled conversions. */
	@Test
	public void testAllFloatingPointUnaryOperationsAreTop() {
		for (int opcode : FLOAT_UNARY) {
			for (PcodeSign argument : NON_BOTTOM) {
				assertSame(PcodeOp.getMnemonic(opcode), PcodeSign.TOP, unary(opcode, argument));
			}
		}
	}

	/** Tests direct numeric evaluation of every binary floating-point opcode. */
	@Test
	public void testAllFloatingPointBinaryOperationsAreTop() {
		for (int opcode : FLOAT_BINARY) {
			for (PcodeSign left : NON_BOTTOM) {
				for (PcodeSign right : NON_BOTTOM) {
					assertSame(PcodeOp.getMnemonic(opcode), PcodeSign.TOP,
						binary(opcode, left, right));
				}
			}
		}
	}

	/** Tests raw integer encodings, not a floating-point interpretation of constants. */
	@Test
	public void testSignedZeroNaNAndUnderflowEncodingsLosePrecision() {
		PcodeSign positiveZero = PcodeSign.TOP.evalNonNullConstant(bits(0), null, null);
		PcodeSign negativeZero =
			PcodeSign.TOP.evalNonNullConstant(bits(0x80000000), null, null);
		assertSame(PcodeSign.ZERO, positiveZero);
		assertSame(PcodeSign.NEG, negativeZero);
		for (PcodeSign zeroBits : new PcodeSign[] { positiveZero, negativeZero }) {
			assertSame(PcodeSign.TOP, unary(PcodeOp.FLOAT_NEG, zeroBits));
			assertSame(PcodeSign.TOP, unary(PcodeOp.FLOAT_ABS, zeroBits));
		}
		PcodeSign nanBits = PcodeSign.TOP.evalNonNullConstant(bits(0x7fc00000), null, null);
		PcodeSign tinyBits = PcodeSign.TOP.evalNonNullConstant(bits(1), null, null);
		PcodeSign infinityBits =
			PcodeSign.TOP.evalNonNullConstant(bits(0x7f800000), null, null);
		assertSame(PcodeSign.TOP, binary(PcodeOp.FLOAT_ADD, nanBits, positiveZero));
		assertSame(PcodeSign.TOP, binary(PcodeOp.FLOAT_SUB, positiveZero, nanBits));
		assertSame(PcodeSign.TOP, binary(PcodeOp.FLOAT_DIV, positiveZero, positiveZero));
		assertSame(PcodeSign.TOP, binary(PcodeOp.FLOAT_MULT, positiveZero, infinityBits));
		assertSame(PcodeSign.TOP, binary(PcodeOp.FLOAT_MULT, tinyBits, tinyBits));
		assertSame(PcodeSign.TOP, binary(PcodeOp.FLOAT_DIV, tinyBits, infinityBits));
	}

	/** Tests generic comparison operators through direct hooks and LiSA's expression paths. 
	 * @throws SemanticException */
	@SuppressWarnings("javadoc")
	@Test
	public void testFloatingPointComparisonsAreUnknown() throws SemanticException {
		Identifier x = variable("x");
		Identifier y = variable("y");
		for (int opcode : FLOAT_COMPARISONS) {
			PcodeOp operation = op(opcode, 2);
			ProgramPoint point = pp(operation);
			BinaryOperator operator = comparison(opcode);
			for (PcodeSign left : NON_BOTTOM) {
				for (PcodeSign right : NON_BOTTOM) {
					ValueEnvironment<PcodeSign> environment =
						new ValueEnvironment<>(PcodeSign.TOP).putState(x, left).putState(y, right);
					BinaryExpression expression = binary(operation, operator, x, y);
					assertSame(Satisfiability.UNKNOWN, PcodeSign.TOP.satisfiesBinaryExpression(
						operator, left, right, point, null));
					assertSame(Satisfiability.UNKNOWN,
						PcodeSign.TOP.satisfies(expression, environment, point, null));
					assertSame(PcodeSign.TOP,
						PcodeSign.TOP.eval(expression, environment, point, null));
					for (ProgramPoint query : new ProgramPoint[] {
						pp(op(PcodeOp.CBRANCH, 2)), point(SyntheticLocation.INSTANCE) }) {
						assertSame(Satisfiability.UNKNOWN,
							PcodeSign.TOP.satisfies(expression, environment, query, null));
						assertSame(PcodeSign.TOP,
							PcodeSign.TOP.eval(expression, environment, query, null));
						assertSame(environment, PcodeSign.TOP.assume(environment, expression,
							query, query, null));
						BinaryExpression sameId = binary(operation, operator, x, x);
						assertSame(Satisfiability.UNKNOWN,
							PcodeSign.TOP.satisfies(sameId, environment, query, null));
						assertSame(environment,
							PcodeSign.TOP.assume(environment, sameId, query, query, null));
					}
				}
			}
		}
	}

	/** Tests that FP assumptions neither discard contradictory branches nor refine identifiers. */
	@SuppressWarnings("javadoc")
	@Test
	public void testFloatingPointAssumptionsPreserveEnvironment() throws SemanticException {
		Identifier x = variable("x");
		ProgramPoint destination = pp(op(PcodeOp.COPY, 1));
		for (int opcode : FLOAT_COMPARISONS) {
			PcodeOp operation = op(opcode, 2);
			ProgramPoint source = pp(operation);
			BinaryOperator operator = comparison(opcode);
			for (PcodeSign value : NON_BOTTOM) {
				ValueEnvironment<PcodeSign> environment =
					new ValueEnvironment<>(PcodeSign.TOP).putState(x, value);
				for (ValueExpression right : new ValueExpression[] { bits(0), x }) {
					assertSame(environment, PcodeSign.TOP.assumeBinaryExpression(environment,
						operator, x, right, source, destination, null));
					assertSame(environment, PcodeSign.TOP.assume(environment,
						binary(operation, operator, x, right), source, destination, null));
					assertSame(environment, PcodeSign.TOP.assume(environment,
						binary(operation, operator, right, x), source, destination, null));
				}
				// The hook must return before even evaluating an unsupported operand.
				assertSame(environment, PcodeSign.TOP.assumeBinaryExpression(environment,
					operator, x, new PushInv(Int32Type.INSTANCE, SyntheticLocation.INSTANCE),
					source, destination, null));
			}
		}
	}

	/** Tests bottom propagation in LiSA's visitors, outside the non-bottom transfer hooks. */
	@SuppressWarnings("javadoc")
	@Test
	public void testVisitorsStillPropagateBottom() throws SemanticException {
		Identifier x = variable("x");
		ValueEnvironment<PcodeSign> bottom = new ValueEnvironment<>(PcodeSign.TOP).bottom();
		PcodeOp negation = op(PcodeOp.FLOAT_NEG, 1);
		UnaryExpression unary = new UnaryExpression(Int32Type.INSTANCE, x,
			new PcodeUnaryOperator(negation), new PcodeLocation(negation));
		assertSame(PcodeSign.BOTTOM, PcodeSign.TOP.eval(unary, bottom, pp(negation), null));
		assertSame(PcodeSign.BOTTOM, PcodeSign.TOP.eval(unary, bottom,
			point(SyntheticLocation.INSTANCE), null));
		PcodeOp equality = op(PcodeOp.FLOAT_EQUAL, 2);
		for (BinaryExpression expression : new BinaryExpression[] {
			binary(equality, ComparisonEq.INSTANCE, x, bits(0)),
			binary(equality, ComparisonEq.INSTANCE, bits(0), x) }) {
			assertSame(PcodeSign.BOTTOM,
				PcodeSign.TOP.eval(expression, bottom, pp(equality), null));
			assertSame(Satisfiability.BOTTOM,
				PcodeSign.TOP.satisfies(expression, bottom, pp(equality), null));
			assertSame(PcodeSign.BOTTOM, PcodeSign.TOP.eval(expression, bottom,
				point(SyntheticLocation.INSTANCE), null));
			assertSame(Satisfiability.BOTTOM, PcodeSign.TOP.satisfies(expression, bottom,
				point(SyntheticLocation.INSTANCE), null));
		}
	}

	/** Tests embedded opcode guards even when the caller's point is not floating-point pcode. */
	@SuppressWarnings("javadoc")
	@Test
	public void testEmbeddedFloatingPointOperatorsRetainProvenance() throws SemanticException {
		Identifier x = variable("x");
		ValueEnvironment<PcodeSign> environment =
			new ValueEnvironment<>(PcodeSign.TOP).putState(x, PcodeSign.ZERO);
		for (ProgramPoint query : new ProgramPoint[] {
			pp(op(PcodeOp.CBRANCH, 2)), point(SyntheticLocation.INSTANCE) }) {
			for (int opcode : FLOAT_UNARY) {
				PcodeOp operation = op(opcode, 1);
				assertSame(PcodeSign.TOP, PcodeSign.TOP.evalUnaryExpression(
					new PcodeUnaryOperator(operation), PcodeSign.ZERO, query, null));
			}
			for (int opcode : FLOAT_BINARY) {
				PcodeOp operation = op(opcode, 2);
				BinaryOperator operator = new PcodeBinaryOperator(operation);
				assertSame(PcodeSign.TOP, PcodeSign.TOP.evalBinaryExpression(operator,
					PcodeSign.ZERO, PcodeSign.ZERO, query, null));
				assertSame(Satisfiability.UNKNOWN, PcodeSign.TOP.satisfiesBinaryExpression(
					operator, PcodeSign.ZERO, PcodeSign.ZERO, query, null));
				assertSame(environment, PcodeSign.TOP.assumeBinaryExpression(environment,
					operator, x, bits(0), query, query, null));
			}
		}
	}

	/** Tests that a boolean branch wrapper can refine an unknown floating-point result flag. */
	@SuppressWarnings("javadoc")
	@Test
	public void testBranchFlagRefinementIsStillIntegerSemantics() throws SemanticException {
		Identifier flag = variable("flag");
		PcodeSign result = binary(PcodeOp.FLOAT_EQUAL, PcodeSign.ZERO, PcodeSign.ZERO);
		ValueEnvironment<PcodeSign> environment =
			new ValueEnvironment<>(PcodeSign.TOP).putState(flag, result);
		PcodeOp branch = op(PcodeOp.CBRANCH, 2);
		Constant truth = new Constant(Int32Type.INSTANCE, true, SyntheticLocation.INSTANCE);
		BinaryExpression condition = binary(branch, ComparisonEq.INSTANCE, flag, truth);
		for (ProgramPoint source : new ProgramPoint[] {
			pp(branch), point(SyntheticLocation.INSTANCE) }) {
			assertSame(Satisfiability.UNKNOWN,
				PcodeSign.TOP.satisfies(condition, environment, source, null));
			ValueEnvironment<PcodeSign> refined =
				PcodeSign.TOP.assume(environment, condition, source, source, null);
			assertSame(PcodeSign.POS, refined.getState(flag));
			assertFalse(refined.isBottom());
		}
	}

	/** Tests per-node FP metadata without changing the point used by integer siblings. */
	@SuppressWarnings("javadoc")
	@Test
	public void testNestedFloatingPointComparisonsUseTheirOwnLocation()
			throws SemanticException {
		PcodeOp equality = op(PcodeOp.FLOAT_EQUAL, 2);
		BinaryExpression predicate = binary(equality, ComparisonEq.INSTANCE, bits(0), bits(0));
		ValueEnvironment<PcodeSign> environment = new ValueEnvironment<>(PcodeSign.TOP);
		for (int opcode : new int[] { PcodeOp.INT_ADD, PcodeOp.INT_SDIV }) {
			PcodeOp operation = op(opcode, 2);
			BinaryExpression expression = binary(operation, new PcodeBinaryOperator(operation),
				predicate, bits(opcode == PcodeOp.INT_ADD ? 0 : 1));
			assertSame(PcodeSign.TOP,
				PcodeSign.TOP.eval(expression, environment, pp(operation), null));
		}
		PcodeOp multiplication = op(PcodeOp.INT_MULT, 2);
		PcodeOp addition = op(PcodeOp.INT_ADD, 2);
		BinaryExpression integerSibling = binary(addition, new PcodeBinaryOperator(addition),
			bits(0), bits(0));
		BinaryExpression expression = binary(multiplication,
			new PcodeBinaryOperator(multiplication), predicate, integerSibling);
		// Integer zero multiplication remains ZERO, even with an unknown FP result.
		assertSame(PcodeSign.ZERO,
			PcodeSign.TOP.eval(expression, environment, pp(multiplication), null));
	}

	/** Tests genuine bottom operands in nested FP expressions still reach the base visitor. */
	@SuppressWarnings("javadoc")
	@Test
	public void testNestedFloatingPointBottomOperandsPropagate() throws SemanticException {
		PcodeOp equality = op(PcodeOp.FLOAT_EQUAL, 2);
		PcodeOp addition = op(PcodeOp.INT_ADD, 2);
		ValueExpression invalid = new PushInv(Int32Type.INSTANCE, SyntheticLocation.INSTANCE);
		ValueEnvironment<PcodeSign> environment = new ValueEnvironment<>(PcodeSign.TOP);
		for (BinaryExpression predicate : new BinaryExpression[] {
			binary(equality, ComparisonEq.INSTANCE, invalid, bits(0)),
			binary(equality, ComparisonEq.INSTANCE, bits(0), invalid) }) {
			BinaryExpression expression = binary(addition, new PcodeBinaryOperator(addition),
				predicate, bits(0));
			assertSame(PcodeSign.BOTTOM,
				PcodeSign.TOP.eval(expression, environment, pp(addition), null));
			PcodeOp comparison = op(PcodeOp.INT_EQUAL, 2);
			assertSame(Satisfiability.BOTTOM, PcodeSign.TOP.satisfies(
				binary(comparison, ComparisonEq.INSTANCE, expression, bits(0)), environment,
				pp(comparison), null));
		}
	}

	/** Tests nested queries and composite assumptions refine only ordinary integer conditions. */
	@SuppressWarnings("javadoc")
	@Test
	public void testNestedFloatingPointQueriesAndCompositeAssumptions()
			throws SemanticException {
		Identifier x = variable("x");
		Identifier y = variable("y");
		Identifier flag = variable("flag");
		// LiSA 0.1's AND meet retains only shared keys: track the produced flag explicitly.
		ValueEnvironment<PcodeSign> environment = new ValueEnvironment<>(PcodeSign.TOP)
				.putState(x, PcodeSign.ZERO).putState(y, PcodeSign.ZERO)
				.putState(flag, PcodeSign.TOP);
		PcodeOp equality = op(PcodeOp.FLOAT_EQUAL, 2);
		BinaryExpression predicate = binary(equality, ComparisonEq.INSTANCE, x, y);
		PcodeOp integerEquality = op(PcodeOp.INT_EQUAL, 2);
		BinaryExpression query = binary(integerEquality, ComparisonEq.INSTANCE, predicate,
			bits(0));
		assertSame(Satisfiability.UNKNOWN,
			PcodeSign.TOP.satisfies(query, environment, pp(integerEquality), null));
		assertSame(environment, PcodeSign.TOP.assume(environment, query, pp(integerEquality),
			pp(integerEquality), null));
		PcodeOp branch = op(PcodeOp.CBRANCH, 2);
		Constant truth = new Constant(Int32Type.INSTANCE, true, SyntheticLocation.INSTANCE);
		BinaryExpression flagCondition = binary(branch, ComparisonEq.INSTANCE, flag, truth);
		BinaryExpression composite = binary(branch, LogicalAnd.INSTANCE, predicate, flagCondition);
		ValueEnvironment<PcodeSign> refined =
			PcodeSign.TOP.assume(environment, composite, pp(branch), pp(branch), null);
		assertFalse(refined.isBottom());
		assertSame(PcodeSign.POS, refined.getState(flag));
		assertSame(PcodeSign.ZERO, refined.getState(x));
		assertSame(PcodeSign.ZERO, refined.getState(y));
	}

	/** Tests negated FP comparisons remain unknown, including equal identifiers and NaN bits. */
	@SuppressWarnings("javadoc")
	@Test
	public void testNegatedFloatingPointComparisonsDoNotRefine() throws SemanticException {
		Identifier x = variable("x");
		ProgramPoint branch = pp(op(PcodeOp.CBRANCH, 2));
		for (int opcode : FLOAT_COMPARISONS) {
			PcodeOp operation = op(opcode, 2);
			for (ValueExpression right : new ValueExpression[] { x, bits(0x7fc00000) }) {
				BinaryExpression predicate = binary(operation, comparison(opcode), x, right);
				UnaryExpression negated = new UnaryExpression(Int32Type.INSTANCE, predicate,
					LogicalNegation.INSTANCE, new PcodeLocation(operation));
				for (PcodeSign value : NON_BOTTOM) {
					ValueEnvironment<PcodeSign> environment =
						new ValueEnvironment<>(PcodeSign.TOP).putState(x, value);
					assertSame(Satisfiability.UNKNOWN,
						PcodeSign.TOP.satisfies(negated, environment, branch, null));
					assertSame(environment,
						PcodeSign.TOP.assume(environment, negated, branch, branch, null));
				}
			}
		}
	}

	/** Tests that integer unary, copy, arithmetic, and bitwise transfers retain their rules. */
	@Test
	public void testIntegerTransfersAreUnchanged() {
		for (PcodeSign value : NON_BOTTOM) {
			assertSame(value, unary(PcodeOp.COPY, value));
			assertSame(value.opposite(), unary(PcodeOp.INT_2COMP, value));
		}
		assertSame(PcodeSign.NEG, unary(PcodeOp.INT_NEGATE, PcodeSign.ZERO));
		assertSame(PcodeSign.NEG, unary(PcodeOp.INT_NEGATE, PcodeSign.POS));
		assertSame(PcodeSign.TOP, unary(PcodeOp.INT_NEGATE, PcodeSign.NEG));
		assertSame(PcodeSign.NEG, binary(PcodeOp.INT_ADD, PcodeSign.ZERO, PcodeSign.NEG));
		assertSame(PcodeSign.POS, binary(PcodeOp.INT_ADD, PcodeSign.POS, PcodeSign.POS));
		assertSame(PcodeSign.POS, binary(PcodeOp.INT_SUB, PcodeSign.ZERO, PcodeSign.NEG));
		assertSame(PcodeSign.NEG, binary(PcodeOp.INT_MULT, PcodeSign.NEG, PcodeSign.POS));
		assertSame(PcodeSign.ZERO, binary(PcodeOp.INT_MULT, PcodeSign.ZERO, PcodeSign.TOP));
		assertSame(PcodeSign.TOP, binary(PcodeOp.INT_SDIV, PcodeSign.NEG, PcodeSign.NEG));
		assertSame(PcodeSign.TOP, binary(PcodeOp.INT_SDIV, PcodeSign.NEG, PcodeSign.POS));
		assertSame(PcodeSign.BOTTOM, binary(PcodeOp.INT_SDIV, PcodeSign.POS, PcodeSign.ZERO));
		assertSame(PcodeSign.NEG, binary(PcodeOp.INT_AND, PcodeSign.NEG, PcodeSign.NEG));
		assertSame(PcodeSign.NEG, binary(PcodeOp.INT_OR, PcodeSign.NEG, PcodeSign.TOP));
		assertSame(PcodeSign.POS, binary(PcodeOp.INT_XOR, PcodeSign.ZERO, PcodeSign.POS));
	}

	/** Tests integer comparisons, same-identifier queries, refinement, and source selection. */
	@SuppressWarnings("javadoc")
	@Test
	public void testIntegerComparisonsAndAssumptionsAreUnchanged() throws SemanticException {
		Identifier x = variable("x");
		PcodeOp equality = op(PcodeOp.INT_EQUAL, 2);
		ProgramPoint source = pp(equality);
		ProgramPoint destination = pp(op(PcodeOp.FLOAT_EQUAL, 2));
		assertSame(Satisfiability.SATISFIED, PcodeSign.TOP.satisfiesBinaryExpression(
			ComparisonEq.INSTANCE, PcodeSign.ZERO, PcodeSign.ZERO, source, null));
		assertSame(Satisfiability.NOT_SATISFIED, PcodeSign.TOP.satisfiesBinaryExpression(
			ComparisonEq.INSTANCE, PcodeSign.POS, PcodeSign.ZERO, source, null));
		assertSame(Satisfiability.SATISFIED, PcodeSign.TOP.satisfiesBinaryExpression(
			ComparisonLt.INSTANCE, PcodeSign.NEG, PcodeSign.ZERO, source, null));
		// Generic non-pcode queries must not be rejected as floating-point comparisons.
		assertSame(Satisfiability.SATISFIED, PcodeSign.TOP.satisfiesBinaryExpression(
			ComparisonEq.INSTANCE, PcodeSign.ZERO, PcodeSign.ZERO, null, null));
		ValueEnvironment<PcodeSign> environment = new ValueEnvironment<>(PcodeSign.TOP);
		ValueEnvironment<PcodeSign> refined = PcodeSign.TOP.assume(environment,
			binary(equality, ComparisonEq.INSTANCE, x, bits(0)), source, destination, null);
		assertSame(PcodeSign.ZERO, refined.getState(x));
		assertSame(Satisfiability.SATISFIED, PcodeSign.TOP.satisfies(
			binary(equality, ComparisonEq.INSTANCE, x, x), refined, source, null));
		assertSame(Satisfiability.UNKNOWN, PcodeSign.TOP.satisfies(
			binary(equality, ComparisonEq.INSTANCE, x, x),
			environment.putState(x, PcodeSign.POS), source, null));
		assertTrue(PcodeSign.TOP.assume(environment.putState(x, PcodeSign.POS),
			binary(equality, ComparisonEq.INSTANCE, x, bits(0)), source, destination, null)
				.isBottom());
		PcodeOp less = op(PcodeOp.INT_SLESS, 2);
		assertSame(PcodeSign.NEG, PcodeSign.TOP.assume(environment,
			binary(less, ComparisonLt.INSTANCE, x, bits(0)), pp(less), destination, null)
				.getState(x));
	}
}
