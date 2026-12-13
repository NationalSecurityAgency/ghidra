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

/**
 * LS-5b M1 feature switch for the native DataType leaf row codec
 * ({@code ghidra.db.nativeDataTypeLeafRowCodec.enabled}, default off).
 * <p>
 * M1 ships this switch and its binding point only: no native leaf row codec
 * exists yet, so the stock Java read path is always taken regardless of the
 * switch. M2 wires the kernel leaf-table codec to this single seam (contract
 * §10.4 rollback clause: turning the switch off must reproduce the Java path,
 * byte-for-byte, because the slice never changes the file layout). The switch
 * is independent of the LS-5a spine switch
 * ({@link DataTypeNativeRowSwitch}); neither affects the other.
 */
final class DataTypeLeafNativeRowSwitch {

	static final String ENABLED_PROP = "ghidra.db.nativeDataTypeLeafRowCodec.enabled";

	private DataTypeLeafNativeRowSwitch() {
	}

	static boolean isEnabled() {
		return Boolean.parseBoolean(System.getProperty(ENABLED_PROP, "false").trim());
	}
}
