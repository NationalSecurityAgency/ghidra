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
package ghidra.app.util.bin.format.dwarf.expression;

public class DWARFExpressionMissingRegisterInfoException extends DWARFExpressionException {

	public DWARFExpressionMissingRegisterInfoException() {
		// empty
	}

	public DWARFExpressionMissingRegisterInfoException(String message, DWARFExpression expr,
			int instrIndex, Throwable cause) {
		super(message, expr, instrIndex, cause);
	}

	public DWARFExpressionMissingRegisterInfoException(String message, Throwable cause) {
		super(message, cause);
	}

	public DWARFExpressionMissingRegisterInfoException(String message) {
		super(message);
	}

	public DWARFExpressionMissingRegisterInfoException(Throwable cause) {
		super(cause);
	}

}
