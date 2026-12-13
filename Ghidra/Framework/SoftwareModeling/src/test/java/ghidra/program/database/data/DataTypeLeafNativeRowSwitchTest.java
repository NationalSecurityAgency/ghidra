/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.
 */
package ghidra.program.database.data;

import static org.junit.Assert.*;

import org.junit.*;

import generic.test.AbstractGenericTest;

/**
 * LS-5b M1 switch skeleton contract (contract §10.4 rollback clause):
 * {@code ghidra.db.nativeDataTypeLeafRowCodec.enabled} defaults OFF; the M1
 * read-only projection binds only when explicitly enabled, and disabling it
 * reproduces the stock Java path byte-for-byte.
 * <p>
 * M1 ships the switch + binding point only; no native leaf codec exists yet,
 * so "enabled" today changes no read behaviour (the Java path is always
 * taken). The switch is independent of the LS-5a spine switch
 * ({@code ghidra.db.nativeDataTypeRowCodec.enabled}); enabling one must not
 * imply the other.
 */
public class DataTypeLeafNativeRowSwitchTest extends AbstractGenericTest {

	private static final String PROP = "ghidra.db.nativeDataTypeLeafRowCodec.enabled";
	private static final String SPINE_PROP = "ghidra.db.nativeDataTypeRowCodec.enabled";
	private String saved;
	private String savedSpine;

	@Before
	public void setUp() {
		saved = System.getProperty(PROP);
		savedSpine = System.getProperty(SPINE_PROP);
		System.clearProperty(PROP);
		System.clearProperty(SPINE_PROP);
	}

	@After
	public void tearDown() {
		restore(PROP, saved);
		restore(SPINE_PROP, savedSpine);
	}

	private static void restore(String prop, String value) {
		if (value == null) {
			System.clearProperty(prop);
		}
		else {
			System.setProperty(prop, value);
		}
	}

	@Test
	public void testDefaultsOff() {
		assertFalse("leaf switch must default off (contract §10.4 rollback)",
			DataTypeLeafNativeRowSwitch.isEnabled());
	}

	@Test
	public void testExplicitTrueAndFalse() {
		System.setProperty(PROP, "true");
		assertTrue(DataTypeLeafNativeRowSwitch.isEnabled());

		System.setProperty(PROP, "false");
		assertFalse(DataTypeLeafNativeRowSwitch.isEnabled());
	}

	@Test
	public void testTrimmedAndGarbageValues() {
		System.setProperty(PROP, " TRUE ");
		assertTrue("value must be trimmed before parsing",
			DataTypeLeafNativeRowSwitch.isEnabled());

		System.setProperty(PROP, "yes");
		assertFalse("non-boolean values parse as false",
			DataTypeLeafNativeRowSwitch.isEnabled());
	}

	@Test
	public void testIndependentOfSpineSwitch() {
		System.setProperty(SPINE_PROP, "true");
		assertFalse("spine switch on must not enable the leaf codec",
			DataTypeLeafNativeRowSwitch.isEnabled());

		System.setProperty(PROP, "true");
		assertTrue("leaf switch on must not enable the spine codec",
			DataTypeNativeRowSwitch.isEnabled());
	}
}
