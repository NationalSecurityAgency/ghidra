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
package ghidra.program.database.data;

import static org.junit.Assert.*;

import org.junit.*;

import generic.test.AbstractGenericTest;

/**
 * LS-5a M1 switch skeleton contract (contract §10.3 rollback clause):
 * {@code ghidra.db.nativeDataTypeRowCodec.enabled} defaults OFF; the M1
 * read-only projection binds only when explicitly enabled, and disabling it
 * reproduces the stock Java path byte-for-byte.
 * <p>
 * M1 ships the switch + binding point only; no native row codec exists yet,
 * so "enabled" today changes no read behaviour (the Java path is always
 * taken). The switch is the single seam M2 will wire the kernel codec to.
 */
public class DataTypeNativeRowSwitchTest extends AbstractGenericTest {

	private static final String PROP = "ghidra.db.nativeDataTypeRowCodec.enabled";
	private String saved;

	@Before
	public void setUp() {
		saved = System.getProperty(PROP);
		System.clearProperty(PROP);
	}

	@After
	public void tearDown() {
		if (saved == null) {
			System.clearProperty(PROP);
		}
		else {
			System.setProperty(PROP, saved);
		}
	}

	@Test
	public void testDefaultsOff() {
		assertFalse("switch must default off (contract §10.3 rollback)",
			DataTypeNativeRowSwitch.isEnabled());
	}

	@Test
	public void testExplicitTrueAndFalse() {
		System.setProperty(PROP, "true");
		assertTrue(DataTypeNativeRowSwitch.isEnabled());

		System.setProperty(PROP, "false");
		assertFalse(DataTypeNativeRowSwitch.isEnabled());
	}

	@Test
	public void testTrimmedAndGarbageValues() {
		System.setProperty(PROP, " TRUE ");
		assertTrue("value must be trimmed before parsing",
			DataTypeNativeRowSwitch.isEnabled());

		System.setProperty(PROP, "yes");
		assertFalse("non-boolean values parse as false",
			DataTypeNativeRowSwitch.isEnabled());
	}
}
