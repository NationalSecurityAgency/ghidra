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
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.pcode.*;
import it.unive.lisa.analysis.Lattice;
import it.unive.lisa.analysis.nonrelational.value.ValueEnvironment;
import it.unive.lisa.analysis.taint.BaseTaint;
import it.unive.lisa.program.SyntheticLocation;
import it.unive.lisa.program.annotations.Annotation;
import it.unive.lisa.program.annotations.Annotations;
import it.unive.lisa.program.cfg.*;
import it.unive.lisa.symbolic.value.*;
import it.unive.lisa.type.Untyped;

/**
 * Tests the may-taint chain and its LiSA environment lifting without a program
 * database, decompiler, or native analysis.
 */
public class PcodeTaintLatticeTest {

	private final PcodeTaint domain = new PcodeTaint();
	private final PcodeTaint[] canonical = {
		domain.bottom(), domain.clean(), domain.tainted()
	};
	private final int[] ranks = { 0, 1, 2, 0, 1, 2, 2 };

	private PcodeTaint[] values() {
		return new PcodeTaint[] {
			canonical[0], canonical[1], canonical[2], new PcodeTaint(null),
			new PcodeTaint(false), new PcodeTaint(true), new PcodeTaint()
		};
	}

	private Variable variable(String name, Annotation... annotations) {
		return new Variable(Untyped.INSTANCE, name, new Annotations(annotations),
			SyntheticLocation.INSTANCE);
	}

	private ProgramPoint point(long offset) {
		AddressSpace ram = new GenericAddressSpace("ram", 32, AddressSpace.TYPE_RAM, 0);
		SequenceNumber sequence = new SequenceNumber(ram.getAddress(offset), 0);
		PcodeOp op = new PcodeOp(sequence, PcodeOp.COPY, new Varnode[0], null);
		PcodeLocation location = new PcodeLocation(op);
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

	private Annotation scoped(Annotation annotation, ProgramPoint pp) {
		PcodeLocation location = (PcodeLocation) pp.getLocation();
		return new Annotation(annotation.getAnnotationName() + "@" + location.getAddress());
	}

	@Test
	public void testConstructorsPredicatesAndRepresentation() throws Exception {
		// Keep the concrete join descriptor available to previously compiled callers.
		assertEquals(PcodeTaint.class,
			PcodeTaint.class.getDeclaredMethod("lub", PcodeTaint.class).getReturnType());
		PcodeTaint[] values = values();
		String[] representations = { Lattice.BOTTOM_STRING, "_", "#" };
		assertEquals(domain.tainted(), domain.top());
		for (int i = 0; i < values.length; i++) {
			PcodeTaint value = values[i];
			int rank = ranks[i];
			assertEquals(canonical[rank], value);
			assertEquals(canonical[rank].hashCode(), value.hashCode());
			assertEquals(rank == 0, value.isBottom());
			assertEquals(rank == 2, value.isTop());
			assertEquals(rank == 2, value.isPossiblyTainted());
			assertEquals(rank == 1, value.isAlwaysClean());
			assertFalse(value.isAlwaysTainted());
			assertEquals(representations[rank], value.representation().toString());
			assertEquals(representations[rank], value.toString());
		}
	}

	@Test
	public void testAllLatticeOperationPairs() throws Exception {
		PcodeTaint[] values = values();
		for (int i = 0; i < values.length; i++) {
			for (int j = 0; j < values.length; j++) {
				PcodeTaint left = values[i];
				PcodeTaint right = values[j];
				PcodeTaint join = canonical[Math.max(ranks[i], ranks[j])];
				PcodeTaint meet = canonical[Math.min(ranks[i], ranks[j])];
				String pair = "pair [" + i + "][" + j + "]";
				assertEquals(pair + " lub", join, left.lub(right));
				assertEquals(pair + " glb", meet, left.glb(right));
				assertEquals(pair + " order", ranks[i] <= ranks[j], left.lessOrEqual(right));
				assertEquals(pair + " widening", join, left.widening(right));
				assertEquals(pair + " narrowing", meet, left.narrowing(right));
			}
		}
	}

	@Test
	public void testNullRightOperandConvention() throws Exception {
		for (PcodeTaint value : values()) {
			assertEquals(value, value.lub(null));
			assertEquals(value, value.glb(null));
			assertEquals(value, value.widening(null));
			assertEquals(value, value.narrowing(null));
			assertFalse(value.lessOrEqual(null));
		}
	}

	@Test
	public void testEnvironmentExtremesAndUnknownLookup() {
		Variable unknown = variable("unknown");
		ValueEnvironment<PcodeTaint> top = new ValueEnvironment<>(new PcodeTaint(true));
		ValueEnvironment<PcodeTaint> bottom = new ValueEnvironment<>(new PcodeTaint(null));
		ValueEnvironment<PcodeTaint> clean = new ValueEnvironment<>(new PcodeTaint(false));
		assertTrue(top.isTop());
		assertFalse(top.isBottom());
		assertTrue(bottom.isBottom());
		assertFalse(bottom.isTop());
		assertFalse(clean.isTop());
		assertFalse(clean.isBottom());
		assertEquals(domain.tainted(), top.getState(unknown));
		assertEquals(domain.bottom(), bottom.getState(unknown));
		// A clean representative does not make untracked variables clean.
		assertEquals(domain.tainted(), clean.getState(unknown));
		assertTrue(new ValueEnvironment<>(new PcodeTaint()).isTop());
	}

	@Test
	public void testEnvironmentLiftedOperations() throws Exception {
		Variable key = variable("tracked");
		ValueEnvironment<PcodeTaint> base = new ValueEnvironment<>(new PcodeTaint(false));
		ValueEnvironment<PcodeTaint> clean = base.putState(key, new PcodeTaint(false));
		ValueEnvironment<PcodeTaint> tainted = base.putState(key, new PcodeTaint(true));
		assertTrue(clean.lessOrEqual(tainted));
		assertFalse(tainted.lessOrEqual(clean));
		assertEquals(domain.tainted(), clean.lub(tainted).getState(key));
		assertEquals(domain.tainted(), tainted.lub(clean).getState(key));
		assertEquals(domain.tainted(), clean.widening(tainted).getState(key));
		assertEquals(domain.tainted(), tainted.widening(clean).getState(key));
		assertEquals(domain.clean(), clean.glb(tainted).getState(key));
		assertEquals(domain.clean(), tainted.glb(clean).getState(key));
		assertEquals(domain.clean(), clean.narrowing(tainted).getState(key));
		assertEquals(domain.clean(), tainted.narrowing(clean).getState(key));
		ValueEnvironment<PcodeTaint> top = new ValueEnvironment<>(new PcodeTaint(true));
		assertTrue(top.lub(clean).isTop());
		assertTrue(clean.lub(top).isTop());
		assertEquals(domain.tainted(), top.lub(tainted).getState(key));
		assertEquals(domain.tainted(), tainted.lub(top).getState(key));
	}

	@Test
	public void testUnknownInputsAndConstants() throws Exception {
		ProgramPoint pp = point(0x1000);
		ValueEnvironment<PcodeTaint> environment = new ValueEnvironment<>(new PcodeTaint(false));
		Variable unknown = variable("unknown");
		assertEquals(domain.bottom(), domain.fixedVariable(unknown, pp, null));
		assertEquals(domain.tainted(), domain.eval(unknown, environment, pp, null));
		PushAny any = new PushAny(Untyped.INSTANCE, SyntheticLocation.INSTANCE);
		assertEquals(domain.tainted(), domain.eval(any, environment, pp, null));
		Constant constant = new Constant(Untyped.INSTANCE, 42, SyntheticLocation.INSTANCE);
		assertEquals(domain.clean(), domain.eval(constant, environment, pp, null));
		assertEquals(domain.clean(),
			domain.eval(new NullConstant(SyntheticLocation.INSTANCE), environment, pp, null));
	}

	@Test
	public void testMatchingAddressAnnotationsOverrideStoredValues() throws Exception {
		ProgramPoint pp = point(0x1000);
		Variable source = variable("source", scoped(BaseTaint.TAINTED_ANNOTATION, pp));
		Variable sanitizer = variable("sanitizer", scoped(BaseTaint.CLEAN_ANNOTATION, pp));
		ValueEnvironment<PcodeTaint> environment = new ValueEnvironment<>(domain)
			.putState(source, new PcodeTaint(false))
			.putState(sanitizer, new PcodeTaint(true));
		assertEquals(domain.tainted(), domain.fixedVariable(source, pp, null));
		assertEquals(domain.clean(), domain.fixedVariable(sanitizer, pp, null));
		assertEquals(domain.tainted(), domain.eval(source, environment, pp, null));
		assertEquals(domain.clean(), domain.eval(sanitizer, environment, pp, null));
	}

	@Test
	public void testUnmatchedAnnotationsFallBackToEnvironment() throws Exception {
		ProgramPoint pp = point(0x1000);
		Variable elsewhere = variable("elsewhere",
			scoped(BaseTaint.TAINTED_ANNOTATION, point(0x2000)));
		// Preserve PcodeTaint's address-scoped policy, including unscoped annotations.
		Variable unscopedSource = variable("unscopedSource", BaseTaint.TAINTED_ANNOTATION);
		Variable unscopedSanitizer = variable("unscopedSanitizer", BaseTaint.CLEAN_ANNOTATION);
		ValueEnvironment<PcodeTaint> environment = new ValueEnvironment<>(domain)
			.putState(elsewhere, new PcodeTaint(false))
			.putState(unscopedSource, domain.clean())
			.putState(unscopedSanitizer, domain.tainted());
		assertEquals(domain.bottom(), domain.fixedVariable(elsewhere, pp, null));
		assertEquals(domain.clean(), domain.eval(elsewhere, environment, pp, null));
		assertEquals(domain.bottom(), domain.fixedVariable(unscopedSource, pp, null));
		assertEquals(domain.bottom(), domain.fixedVariable(unscopedSanitizer, pp, null));
		assertEquals(domain.clean(), domain.eval(unscopedSource, environment, pp, null));
		assertEquals(domain.tainted(), domain.eval(unscopedSanitizer, environment, pp, null));
	}
}
