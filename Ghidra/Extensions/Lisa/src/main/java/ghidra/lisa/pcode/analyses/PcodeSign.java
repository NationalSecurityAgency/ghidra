/* ###
 * IP: MIT
 */
package ghidra.lisa.pcode.analyses;

import java.math.BigInteger;

import ghidra.lisa.pcode.locations.PcodeLocation;
import ghidra.lisa.pcode.statements.PcodeBinaryOperator;
import ghidra.lisa.pcode.statements.PcodeUnaryOperator;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.util.Msg;
import it.unive.lisa.analysis.*;
import it.unive.lisa.analysis.lattices.Satisfiability;
import it.unive.lisa.analysis.nonrelational.value.BaseNonRelationalValueDomain;
import it.unive.lisa.analysis.nonrelational.value.ValueEnvironment;
import it.unive.lisa.program.cfg.*;
import it.unive.lisa.symbolic.value.*;
import it.unive.lisa.symbolic.value.operator.binary.*;
import it.unive.lisa.symbolic.value.operator.ternary.TernaryOperator;
import it.unive.lisa.symbolic.value.operator.unary.UnaryOperator;
import it.unive.lisa.util.representation.StringRepresentation;
import it.unive.lisa.util.representation.StructuredRepresentation;

/**
 * The basic overflow-insensitive Sign abstract domain, tracking zero, strictly
 * positive and strictly negative integer values, implemented as a
 * {@link BaseNonRelationalValueDomain}, handling top and bottom values for the
 * expression evaluation and bottom values for the expression satisfiability.
 * Top and bottom cases for least upper bounds, widening and less or equals
 * operations are handled by {@link BaseLattice} in {@link BaseLattice#lub},
 * {@link BaseLattice#widening} and {@link BaseLattice#lessOrEqual} methods,
 * respectively.
 * <p>
 * This domain tracks integers only. All floating-point pcode operations, including
 * conversions and comparisons, evaluate to top for non-bottom operands; floating-point
 * conditions have unknown satisfiability and do not refine environments. LiSA's
 * evaluation visitor propagates bottom before invoking the transfer functions.
 * Constants are classified as raw integer values: zero means integer zero, not a
 * decoded floating-point zero. No floating-point bit patterns are decoded here.
 * Recognition uses available pcode operator and location metadata, not inferred
 * provenance of identifiers. Ordinary boolean branch tests still refine their flags.
 * 
 * <p>
 * Modified to handle pcode from original source written by:
 * <p>
 * @author <a href="mailto:vincenzo.arceri@unive.it">Vincenzo Arceri</a>
 */
public class PcodeSign implements PcodeNonRelationalValueDomain<PcodeSign> {

	public static final PcodeSign POS = new PcodeSign((byte) 4);
	public static final PcodeSign NEG = new PcodeSign((byte) 3);
	public static final PcodeSign ZERO = new PcodeSign((byte) 2);

	public static final PcodeSign TOP = new PcodeSign((byte) 0);
	public static final PcodeSign BOTTOM = new PcodeSign((byte) 1);

	private final byte sign;

	private static boolean isFloatingPoint(ProgramPoint pp) {
		// FP comparisons use generic LiSA operators; the generating point retains the opcode.
		return pp != null && pp.getLocation() instanceof PcodeLocation location &&
			isFloatingPoint(location.op);
	}

	private static boolean isFloatingPoint(PcodeOp op) {
		if (op == null) {
			return false;
		}
		// PcodeOp's conversion/rounding mnemonics omit the FLOAT_ prefix.
		return op.getMnemonic().startsWith("FLOAT_") ||
			switch (op.getOpcode()) {
				case PcodeOp.FLOAT_INT2FLOAT, PcodeOp.FLOAT_FLOAT2FLOAT,
						PcodeOp.FLOAT_TRUNC, PcodeOp.FLOAT_CEIL, PcodeOp.FLOAT_FLOOR,
						PcodeOp.FLOAT_ROUND -> true;
				default -> false;
			};
	}

	private static boolean isFloatingPoint(BinaryOperator operator, ProgramPoint pp) {
		return isFloatingPoint(pp) || operator instanceof PcodeBinaryOperator pcode &&
			isFloatingPoint(pcode.getOp());
	}

	private static ProgramPoint expressionPoint(ValueExpression expression, ProgramPoint pp) {
		if (isFloatingPoint(pp) ||
			!(expression.getCodeLocation() instanceof PcodeLocation location) ||
			!isFloatingPoint(location.op)) {
			return pp;
		}
		// Keep symbolic FP provenance when a condition is queried at a later branch point.
		return new ProgramPoint() {
			@Override
			public CFG getCFG() {
				return pp == null ? null : pp.getCFG();
			}

			@Override
			public CodeLocation getLocation() {
				return location;
			}
		};
	}

	private static final class SignEvaluationVisitor
			extends BaseNonRelationalValueDomain.EvaluationVisitor<PcodeSign> {

		private SignEvaluationVisitor(PcodeSign singleton) {
			super(singleton);
		}

		private Object[] expressionParams(ValueExpression expression, Object[] params) {
			ProgramPoint original = (ProgramPoint) params[1];
			ProgramPoint point = expressionPoint(expression, original);
			if (point == original) {
				return params;
			}
			// Child nodes and siblings share params: never overwrite their program point.
			Object[] adapted = params.clone();
			adapted[1] = point;
			return adapted;
		}

		@Override
		public PcodeSign visit(UnaryExpression expression, PcodeSign arg, Object... params)
				throws SemanticException {
			return super.visit(expression, arg, expressionParams(expression, params));
		}

		@Override
		public PcodeSign visit(BinaryExpression expression, PcodeSign left, PcodeSign right,
				Object... params) throws SemanticException {
			return super.visit(expression, left, right, expressionParams(expression, params));
		}
	}

	/**
	 * Builds the sign abstract domain, representing the top of the sign
	 * abstract domain.
	 */
	public PcodeSign() {
		this((byte) 0);
	}

	/**
	 * Builds the sign instance for the given sign value.
	 * 
	 * @param sign the sign (0 = top, 1 = bottom, 2 = zero, 3 = negative, 4 =
	 *                 positive)
	 */
	public PcodeSign(byte sign) {
		this.sign = sign;
	}

	@Override
	public PcodeSign evalNullConstant(
			ProgramPoint pp,
			SemanticOracle oracle) {
		return top();
	}

	@Override
	public PcodeSign evalNonNullConstant(
			Constant constant,
			ProgramPoint pp,
			SemanticOracle oracle) {

		Object cval = constant.getValue();
		if (cval instanceof Long lval) {
			return lval == 0 ? ZERO : lval > 0 ? POS : NEG;
		}
		if (cval instanceof Integer ival) {
			return ival == 0 ? ZERO : ival > 0 ? POS : NEG;
		}
		if (cval instanceof Short sval) {
			return sval == 0 ? ZERO : sval > 0 ? POS : NEG;
		}
		if (cval instanceof Byte bval) {
			return bval == 0 ? ZERO : bval > 0 ? POS : NEG;
		}
		if (cval instanceof Boolean bval) {
			return bval ? POS : ZERO;
		}
		Msg.error(this, "Unknown type for constant: " + cval);

		return top();
	}

	/**
	 * Yields whether or not this is the positive sign.
	 * 
	 * @return {@code true} if that condition holds
	 */
	public boolean isPositive() {
		return this == POS;
	}

	/**
	 * Yields whether or not this is the zero sign.
	 * 
	 * @return {@code true} if that condition holds
	 */
	public boolean isZero() {
		return this == ZERO;
	}

	/**
	 * Yields whether or not this is the negative sign.
	 * 
	 * @return {@code true} if that condition holds
	 */
	public boolean isNegative() {
		return this == NEG;
	}

	/**
	 * Yields the sign opposite to this one. Top and bottom elements do not
	 * change.
	 * 
	 * @return the opposite sign
	 */
	public PcodeSign opposite() {
		if (isTop() || isBottom()) {
			return this;
		}
		return isPositive() ? NEG : isNegative() ? POS : ZERO;
	}

	@Override
	public PcodeSign eval(
			ValueExpression expression,
			ValueEnvironment<PcodeSign> environment,
			ProgramPoint pp,
			SemanticOracle oracle)
			throws SemanticException {
		return expression.accept(new SignEvaluationVisitor(this), environment, pp, oracle);
	}

	@Override
	public Satisfiability satisfies(
			ValueExpression expression,
			ValueEnvironment<PcodeSign> environment,
			ProgramPoint pp,
			SemanticOracle oracle)
			throws SemanticException {
		return PcodeNonRelationalValueDomain.super.satisfies(expression, environment,
			expressionPoint(expression, pp), oracle);
	}

	@Override
	public ValueEnvironment<PcodeSign> assume(
			ValueEnvironment<PcodeSign> environment,
			ValueExpression expression,
			ProgramPoint src,
			ProgramPoint dest,
			SemanticOracle oracle)
			throws SemanticException {
		return PcodeNonRelationalValueDomain.super.assume(environment, expression,
			expressionPoint(expression, src), dest, oracle);
	}

	@Override
	public PcodeSign evalUnaryExpression(
			UnaryOperator operator,
			PcodeSign arg,
			ProgramPoint pp,
			SemanticOracle oracle) {
		if (isFloatingPoint(pp) || operator instanceof PcodeUnaryOperator pcode &&
			isFloatingPoint(pcode.getOp())) {
			return top();
		}
		PcodeLocation ploc = (PcodeLocation) pp.getLocation();
		PcodeOp op = ploc.op;
		int opcode = op.getOpcode();

		if (opcode == PcodeOp.INT_2COMP) {
			if (arg.isPositive()) {
				return NEG;
			}
			else if (arg.isNegative()) {
				return POS;
			}
			else if (arg.isZero()) {
				return ZERO;
			}
		}
		if (opcode == PcodeOp.INT_NEGATE) {
			// INT_NEGATE is bitwise NOT: ~x = -x - 1
			if (arg.isPositive() || arg.isZero()) {
				return NEG;
			}
			return top();  // ~NEG is >= 0, could be zero or positive
		}
		return arg;
	}

	@Override
	public PcodeSign evalBinaryExpression(
			BinaryOperator operator,
			PcodeSign left,
			PcodeSign right,
			ProgramPoint pp,
			SemanticOracle oracle) {
		if (isFloatingPoint(operator, pp)) {
			return top();
		}
		PcodeLocation ploc = (PcodeLocation) pp.getLocation();
		PcodeOp op = ploc.op;
		int opcode = op.getOpcode();

		if (opcode == PcodeOp.INT_ADD) {
			if (left.isZero()) {
				return right;
			}
			else if (right.isZero()) {
				return left;
			}
			else if (left.equals(right)) {
				return left;
			}
			return top();
		}
		if (opcode == PcodeOp.INT_SUB) {
			if (left.isTop() || right.isTop()) {
				return top();
			}
			if (left.isZero()) {
				return right.opposite();
			}
			else if (right.isZero()) {
				return left;
			}
			else if (left.equals(right)) {
				return top();
			}
			return left;
		}
		else if (opcode == PcodeOp.INT_SDIV) {
			if (right.isZero()) {
				return bottom();
			}
			else if (left.isZero()) {
				return ZERO;
			}
			// Integer division can truncate a nonzero numerator to zero. This flat domain
			// has no nonnegative or nonpositive element to join zero with either sign.
			return top();
		}
		else if (opcode == PcodeOp.INT_MULT) {
			if (left.isZero() || right.isZero()) {
				return ZERO;
			}
			else if (left.isTop() || right.isTop()) {
				return top();
			}
			else if (left.equals(right)) {
				return POS;
			}
			else {
				return NEG;
			}
		}
		else if (opcode == PcodeOp.INT_AND) {
			if (left.isZero() || right.isZero()) {
				return ZERO;
			}
			else if (left.isNegative() && right.isNegative()) {
				return NEG;  // both sign bits set;
			}
			else {
				return top();  // result >= 0 but may be zero
			}
		}
		else if (opcode == PcodeOp.INT_OR) {
			if (left.isNegative() || right.isNegative()) {
				return NEG;  // sign bit set
			}
			else if (left.isZero() && right.isZero()) {
				return ZERO;
			}
			else if ((left.isPositive() || left.isZero()) &&
				(right.isPositive() || right.isZero())) {
				return POS;
			}
			else {
				return top();
			}
		}
		else if (opcode == PcodeOp.INT_XOR) {
			if (left.isZero()) {
				return right;
			}
			else if (right.isZero()) {
				return left;
			}
			else if ((left.isPositive() && right.isNegative()) ||
				(left.isNegative() && right.isPositive())) {
				return NEG;  //exactly one sign bit set
			}
			else {
				return top();  // same sign: result >= 0, may be zero
			}
		}
		else {
			// Unmodeled binary opcodes conservatively yield TOP, including INT_DIV,
			// INT_REM/INT_SREM, shifts, carry/borrow flags, and boolean operations.
			// Comparison values also yield TOP here; satisfiability is handled separately.
			return top();
		}
	}

	@Override
	public PcodeSign lubAux(
			PcodeSign other)
			throws SemanticException {
		return TOP;
	}

	@Override
	public boolean lessOrEqualAux(
			PcodeSign other)
			throws SemanticException {
		return false;
	}

	@Override
	public PcodeSign top() {
		return TOP;
	}

	@Override
	public PcodeSign bottom() {
		return BOTTOM;
	}

	@Override
	public String toString() {
		return representation().toString();
	}

	@Override
	public StructuredRepresentation representation() {
		if (isBottom()) {
			return Lattice.bottomRepresentation();
		}
		if (isTop()) {
			return Lattice.topRepresentation();
		}

		String repr;
		if (this == ZERO) {
			repr = "0";
		}
		else if (this == POS) {
			repr = "+";
		}
		else {
			repr = "-";
		}

		return new StringRepresentation(repr);
	}

	@Override
	public int hashCode() {
		final int prime = 31;
		int result = 1;
		result = prime * result + sign;
		return result;
	}

	@Override
	public boolean equals(
			Object obj) {
		if (this == obj) {
			return true;
		}
		if (obj == null) {
			return false;
		}
		if (getClass() != obj.getClass()) {
			return false;
		}
		PcodeSign other = (PcodeSign) obj;
		if (sign != other.sign) {
			return false;
		}
		return true;
	}

	@Override
	public Satisfiability satisfiesBinaryExpression(
			BinaryOperator operator,
			PcodeSign left,
			PcodeSign right,
			ProgramPoint pp,
			SemanticOracle oracle) {
		if (isFloatingPoint(operator, pp)) {
			return Satisfiability.UNKNOWN;
		}
		if (left.isTop() || right.isTop()) {
			return Satisfiability.UNKNOWN;
		}

		if (operator instanceof ComparisonEq) {
			return left.eq(right);
		}
		// e1 <= e2 same as !(e1 > e2)
		if (operator instanceof ComparisonLe) {
			return left.gt(right).negate();
		}
		// e1 < e2 -> !(e1 >= e2) && !(e1 == e2)
		if (operator instanceof ComparisonLt) {
			return left.gt(right)
					.negate()
					.and(left.eq(right).negate());
		}
		if (operator instanceof ComparisonNe) {
			return left.eq(right).negate();
		}

		return Satisfiability.UNKNOWN;
	}

	/**
	 * Tests if this instance is equal to the given one, returning a
	 * {@link Satisfiability} element.
	 * 
	 * @param other the instance
	 * 
	 * @return the satisfiability of {@code this = other}
	 */
	public Satisfiability eq(
			PcodeSign other) {
		if (!this.equals(other)) {
			return Satisfiability.NOT_SATISFIED;
		}
		else if (isZero()) {
			return Satisfiability.SATISFIED;
		}
		else {
			return Satisfiability.UNKNOWN;
		}
	}

	/**
	 * Tests if this instance is greater than the given one, returning a
	 * {@link Satisfiability} element.
	 * 
	 * @param other the instance
	 * 
	 * @return the satisfiability of {@code this > other}
	 */
	public Satisfiability gt(
			PcodeSign other) {
		if (this.equals(other)) {
			return this.isZero() ? Satisfiability.NOT_SATISFIED : Satisfiability.UNKNOWN;
		}
		else if (this.isZero()) {
			return other.isPositive() ? Satisfiability.NOT_SATISFIED : Satisfiability.SATISFIED;
		}
		else if (this.isPositive()) {
			return Satisfiability.SATISFIED;
		}
		else {
			return Satisfiability.NOT_SATISFIED;
		}
	}

	@Override
	public Satisfiability satisfiesTernaryExpression(
			TernaryOperator operator,
			PcodeSign left,
			PcodeSign middle,
			PcodeSign right,
			ProgramPoint pp,
			SemanticOracle oracle) {
		return Satisfiability.UNKNOWN;
	}

	@Override
	public ValueEnvironment<PcodeSign> assumeBinaryExpression(
			ValueEnvironment<PcodeSign> environment,
			BinaryOperator operator,
			ValueExpression left,
			ValueExpression right,
			ProgramPoint src,
			ProgramPoint dest,
			SemanticOracle oracle)
			throws SemanticException {
		if (isFloatingPoint(operator, src)) {
			return environment;
		}
		Identifier id;
		PcodeSign eval;
		boolean rightIsExpr;
		if (left instanceof Identifier) {
			eval = eval(right, environment, src, oracle);
			id = (Identifier) left;
			rightIsExpr = true;
		}
		else if (right instanceof Identifier) {
			eval = eval(left, environment, src, oracle);
			id = (Identifier) right;
			rightIsExpr = false;
		}
		else {
			return environment;
		}

		PcodeSign starting = environment.getState(id);
		if (eval.isBottom() || starting.isBottom()) {
			return environment.bottom();
		}

		PcodeSign update = null;
		if (!(operator instanceof PcodeBinaryOperator)) {
			if (operator instanceof ComparisonEq) {
				update = eval;
			}
			else if (operator instanceof ComparisonLe) {
				if (rightIsExpr && eval.isNegative()) {
					update = eval;
				}
				else if (!rightIsExpr && eval.isPositive()) {
					update = eval;
				}
			}
			else if (operator instanceof ComparisonLt) {
				if (rightIsExpr && (eval.isNegative() || eval.isZero())) {
					// x < 0/-
					update = NEG;
				}
				else if (!rightIsExpr && (eval.isPositive() || eval.isZero())) {
					// 0/+ < x
					update = POS;
				}
			}
		}

		if (update == null) {
			return environment;
		}
		else if (update.isBottom()) {
			return environment.bottom();
		}
		else {
			return environment.putState(id, update);
		}
	}

	@Override
	public PcodeSign getValue(RegisterValue rv) {
		if (rv != null) {
			BigInteger val = rv.getUnsignedValue();
			if (val != null) {
				long lval = val.longValue();
				return lval == 0 ? ZERO : (lval > 0 ? POS : NEG);
			}
		}
		return top();
	}
}
