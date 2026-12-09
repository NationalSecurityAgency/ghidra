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
package ghidra.program.database.map;

import static org.junit.Assert.*;

import java.util.ArrayList;
import java.util.List;

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import db.NativeAddressMap;
import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Program;

/**
 * UC-C1 differential test: the same 64-bit program is built twice (once with the
 * native address map off, once on) and every public mapping entry point is
 * compared: {@code getKey} (create and match), {@code getAbsoluteEncoding},
 * {@code decodeAddress} and {@code getKeyRanges}. The Java side is the oracle;
 * the test fails on any divergence, not on timing.
 */
public class AddressMapNativeDifferentialTest extends AbstractGenericTest {

	private ProgramBuilder javaBuilder;
	private ProgramBuilder nativeBuilder;
	private Program javaProgram;
	private Program nativeProgram;
	private AddressMapDB javaMap;
	private AddressMapDB nativeMap;
	private int javaTx;
	private int nativeTx;

	@Before
	public void setUp() throws Exception {
		Assume.assumeTrue("ghidra.db.nativeAddressMap.enabled is off",
			NativeAddressMap.isRequested());
		Assume.assumeNotNull(NativeAddressMap.get());

		System.setProperty("ghidra.db.nativeAddressMap.enabled", "false");
		javaBuilder = build("JavaMap");
		javaProgram = javaBuilder.getProgram();
		javaMap = (AddressMapDB) getInstanceField("addrMap", javaProgram.getMemory());

		System.setProperty("ghidra.db.nativeAddressMap.enabled", "true");
		nativeBuilder = build("NativeMap");
		nativeProgram = nativeBuilder.getProgram();
		nativeMap = (AddressMapDB) getInstanceField("addrMap", nativeProgram.getMemory());
		Assume.assumeNotNull("native address map did not activate",
			getInstanceField("nativeHandle", nativeMap));

		javaTx = javaProgram.startTransaction("UC-C1");
		nativeTx = nativeProgram.startTransaction("UC-C1");
		setImageBase(javaProgram, 0x1_0000);
		setImageBase(nativeProgram, 0x1_0000);
	}

	@After
	public void tearDown() {
		if (javaProgram != null) {
			javaProgram.endTransaction(javaTx, true);
			javaBuilder.dispose();
		}
		if (nativeProgram != null) {
			nativeProgram.endTransaction(nativeTx, true);
			nativeBuilder.dispose();
		}
	}

	@Test
	public void encodeDecodeAndRangesMatchJava() throws Exception {
		List<Probe> probes = probes();
		for (Probe probe : probes) {
			Address javaAddress = address(javaProgram, probe);
			Address nativeAddress = address(nativeProgram, probe);
			long javaKey = javaMap.getKey(javaAddress, true);
			long nativeKey = nativeMap.getKey(nativeAddress, true);
			assertEquals("getKey(create) " + probe, javaKey, nativeKey);
			assertEquals("getKey(match) " + probe, javaMap.getKey(javaAddress, false),
				nativeMap.getKey(nativeAddress, false));
			assertEquals("getAbsoluteEncoding " + probe,
				javaMap.getAbsoluteEncoding(javaAddress, false),
				nativeMap.getAbsoluteEncoding(nativeAddress, false));
			assertEquals("decode " + probe, addressId(javaMap.decodeAddress(javaKey, false)),
				addressId(nativeMap.decodeAddress(nativeKey, false)));
			long absoluteKey = javaMap.getAbsoluteEncoding(javaAddress, false);
			assertEquals("decode absolute " + probe,
				addressId(javaMap.decodeAddress(absoluteKey, false)),
				addressId(nativeMap.decodeAddress(absoluteKey, false)));
		}

		compareRanges(0x1000, 0x3000, false);
		compareRanges(0x1000, 0x3000, true);
		compareRanges(0xffff_fff0L, 0x1_0001_0010L, false);
		compareRanges(0xffff_fff0L, 0x1_0001_0010L, true);
	}

	@Test
	public void oldNamespaceAndSpecialAddresses() {
		oldNamespaceProbe(javaProgram.getAddressFactory().getStackSpace(), -1, 5);
		oldNamespaceProbe(javaProgram.getAddressFactory().getRegisterSpace(), 10, 7);
		oldNamespaceProbe(AddressSpace.EXTERNAL_SPACE, 3, 9);

		assertEquals("NO_ADDRESS", javaMap.getKey(Address.NO_ADDRESS, false),
			nativeMap.getKey(Address.NO_ADDRESS, false));
		assertEquals("EXT_FROM", javaMap.getKey(Address.EXT_FROM_ADDRESS, false),
			nativeMap.getKey(Address.EXT_FROM_ADDRESS, false));
	}

	private void oldNamespaceProbe(AddressSpace javaSpace, long offset, int namespace) {
		Address javaAddress = new OldGenericNamespaceAddress(javaSpace, offset, namespace);
		Address nativeSpaceAddress = new OldGenericNamespaceAddress(
			spaceFor(nativeProgram, javaSpace.getName()), offset, namespace);
		assertEquals("old namespace " + javaSpace.getName() + ":" + offset,
			javaMap.getKey(javaAddress, false),
			nativeMap.getKey(nativeSpaceAddress, false));
	}

	private AddressSpace spaceFor(Program program, String name) {
		AddressFactory factory = program.getAddressFactory();
		if (factory.getDefaultAddressSpace().getName().equals(name)) {
			return factory.getDefaultAddressSpace();
		}
		if (factory.getRegisterSpace().getName().equals(name)) {
			return factory.getRegisterSpace();
		}
		if (factory.getStackSpace().getName().equals(name)) {
			return factory.getStackSpace();
		}
		if (AddressSpace.EXTERNAL_SPACE.getName().equals(name)) {
			return AddressSpace.EXTERNAL_SPACE;
		}
		throw new AssertionError("unknown space " + name);
	}

	private void compareRanges(long startOffset, long endOffset, boolean absolute) {
		Address javaStart = javaProgram.getAddressFactory().getDefaultAddressSpace()
				.getAddress(startOffset);
		Address javaEnd = javaProgram.getAddressFactory().getDefaultAddressSpace()
				.getAddress(endOffset);
		Address nativeStart = nativeProgram.getAddressFactory().getDefaultAddressSpace()
				.getAddress(startOffset);
		Address nativeEnd = nativeProgram.getAddressFactory().getDefaultAddressSpace()
				.getAddress(endOffset);
		List<KeyRange> javaRanges = javaMap.getKeyRanges(javaStart, javaEnd, absolute, false);
		List<KeyRange> nativeRanges = nativeMap.getKeyRanges(nativeStart, nativeEnd, absolute,
			false);
		assertEquals("range count " + startOffset + ".." + endOffset + " absolute=" + absolute,
			javaRanges.size(), nativeRanges.size());
		for (int i = 0; i < javaRanges.size(); i++) {
			assertEquals("range " + i + " min", javaRanges.get(i).minKey,
				nativeRanges.get(i).minKey);
			assertEquals("range " + i + " max", javaRanges.get(i).maxKey,
				nativeRanges.get(i).maxKey);
		}
	}

	private static void setImageBase(Program program, long offset) throws Exception {
		program.setImageBase(
			program.getAddressFactory().getDefaultAddressSpace().getAddress(offset), true);
	}

	private ProgramBuilder build(String name) throws Exception {
		ProgramBuilder builder = new ProgramBuilder(name, ProgramBuilder._TOY64_LE, this);
		builder.createMemory("B1", "1000", 0x2000);
		builder.createMemory("B2", "100010000", 0x2000);
		return builder;
	}

	private static Address address(Program program, Probe probe) {
		AddressFactory factory = program.getAddressFactory();
		switch (probe.kind) {
			case "default":
				return factory.getDefaultAddressSpace().getAddress(probe.offset);
			case "register":
				return factory.getRegisterSpace().getAddress(probe.offset);
			case "stack":
				return factory.getStackSpace().getAddress(probe.offset);
			case "external":
				return AddressSpace.EXTERNAL_SPACE.getAddress(probe.offset);
			case "hash":
				return AddressSpace.HASH_SPACE.getAddress(probe.offset);
			default:
				throw new AssertionError("unknown probe " + probe.kind);
		}
	}

	private static String addressId(Address address) {
		return address == null ? "null"
				: address.getAddressSpace().getName() + ":" + Long.toHexString(address.getOffset());
	}

	private static List<Probe> probes() {
		List<Probe> probes = new ArrayList<>();
		probes.add(new Probe("default", 0x1000));
		probes.add(new Probe("default", 0x1004));
		probes.add(new Probe("default", 0x2fff));
		probes.add(new Probe("default", 0x3000));
		probes.add(new Probe("default", 0x1_0001_0000L));
		probes.add(new Probe("default", 0x1_0001_0004L));
		probes.add(new Probe("register", 0));
		probes.add(new Probe("register", 10));
		probes.add(new Probe("register", -1));
		probes.add(new Probe("stack", 0));
		probes.add(new Probe("stack", 0x10));
		probes.add(new Probe("stack", -1));
		probes.add(new Probe("external", 5));
		probes.add(new Probe("external", -1));
		probes.add(new Probe("hash", 0xabc));
		return probes;
	}

	private static final class Probe {
		final String kind;
		final long offset;

		Probe(String kind, long offset) {
			this.kind = kind;
			this.offset = offset;
		}

		@Override
		public String toString() {
			return kind + ":" + Long.toHexString(offset);
		}
	}
}
