/* ###
 * IP: MIT
 */
package ghidra.lisa.pcode.analyses;

import ghidra.lisa.pcode.locations.PcodeLocation;
import it.unive.lisa.analysis.*;
import it.unive.lisa.analysis.taint.BaseTaint;
import it.unive.lisa.program.annotations.Annotation;
import it.unive.lisa.program.annotations.Annotations;
import it.unive.lisa.program.cfg.ProgramPoint;
import it.unive.lisa.symbolic.value.Identifier;
import it.unive.lisa.util.representation.StringRepresentation;
import it.unive.lisa.util.representation.StructuredRepresentation;

/**
 * A may-taint domain with the chain {@code BOTTOM < CLEAN < TAINTED}. Bottom
 * represents no reachable values, clean represents values that are always clean,
 * and tainted is top: values that may be tainted, but are not necessarily always
 * tainted. Joining clean and tainted values therefore yields tainted.
 * 
 * <p>
 * Modified to handle pcode from original source written by:
 * <p>
 * @author <a href="mailto:luca.negrini@unive.it">Luca Negrini</a>
 */
public class PcodeTaint extends BaseTaint<PcodeTaint> {

	private static final PcodeTaint TAINTED = new PcodeTaint(true);

	private static final PcodeTaint CLEAN = new PcodeTaint(false);

	private static final PcodeTaint BOTTOM = new PcodeTaint(null);

	private final Boolean taint;

	/**
	 * Builds a possibly tainted (top) value.
	 */
	public PcodeTaint() {
		this(true);
	}

	/**
	 * Builds a value in the may-taint chain. Fresh instances have the same lattice
	 * semantics as the corresponding canonical values.
	 *
	 * @param taint {@code null} for bottom, {@code false} for clean, or {@code true}
	 *            for possibly tainted (top)
	 */
	public PcodeTaint(
			Boolean taint) {
		this.taint = taint;
	}

	@Override
	protected PcodeTaint tainted() {
		return TAINTED;
	}

	@Override
	protected PcodeTaint clean() {
		return CLEAN;
	}

	@Override
	public boolean isPossiblyTainted() {
		return Boolean.TRUE.equals(taint);
	}

	@Override
	public boolean isAlwaysTainted() {
		return false;
	}

	@Override
	public StructuredRepresentation representation() {
		if (isBottom()) {
			return Lattice.bottomRepresentation();
		}
		return isPossiblyTainted() ? new StringRepresentation("#") : new StringRepresentation("_");
	}

	@Override
	public PcodeTaint top() {
		return TAINTED;
	}

	@Override
	public PcodeTaint bottom() {
		return BOTTOM;
	}

	@Override
	public boolean isTop() {
		return Boolean.TRUE.equals(taint);
	}

	@Override
	public boolean isBottom() {
		return taint == null;
	}

	@Override
	protected PcodeTaint defaultApprox(
			Identifier id,
			ProgramPoint pp,
			SemanticOracle oracle)
			throws SemanticException {
		Annotations annots = id.getAnnotations();
		if (annots.isEmpty()) {
			return super.defaultApprox(id, pp, oracle);
		}

		if (pp.getLocation() instanceof PcodeLocation ploc) {
			for (Annotation annotation : annots) {
				String name = annotation.getAnnotationName();
				if (name.contains("@" + ploc.getAddress())) {
					if (name.contains("Tainted")) {
						return tainted();
					}

					if (name.contains("Clean")) {
						return clean();
					}
				}
			}
		}

		return bottom();
	}

	/**
	 * {@inheritDoc}
	 * <p>
	 * Delegates to the standard lattice join while retaining the concrete method
	 * signature for binary compatibility with previously compiled clients.
	 */
	@Override
	public PcodeTaint lub(PcodeTaint other) throws SemanticException {
		return super.lub(other);
	}

	@Override
	public PcodeTaint lubAux(
			PcodeTaint other)
			throws SemanticException {
		return TAINTED;
	}

	@Override
	public PcodeTaint wideningAux(
			PcodeTaint other)
			throws SemanticException {
		return TAINTED; // should never happen
	}

	/**
	 * {@inheritDoc}
	 * <p>
	 * Narrowing is exact meet on this finite chain. LiSA 0.1 can pass a top right
	 * operand here, so use the full meet rather than {@code glbAux}.
	 */
	@Override
	public PcodeTaint narrowingAux(PcodeTaint other) throws SemanticException {
		return glb(other);
	}

	@Override
	public boolean lessOrEqualAux(
			PcodeTaint other)
			throws SemanticException {
		return false; // should never happen
	}

	@Override
	public int hashCode() {
		final int prime = 31;
		int result = 1;
		result = prime * result + ((taint == null) ? 0 : taint.hashCode());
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
		PcodeTaint other = (PcodeTaint) obj;
		if (taint == null) {
			if (other.taint != null) {
				return false;
			}
		}
		else if (!taint.equals(other.taint)) {
			return false;
		}
		return true;
	}

	@Override
	public String toString() {
		return representation().toString();
	}

}
