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
package ghidra.app.util.opinion;

import java.io.*;

import ghidra.framework.Application;

/** Locates TTD fixtures in the shared TestResources module. */
final class TtdTestResources {
	private static final String TRACE_DIRECTORY = "trace/";

	private TtdTestResources() {
	}

	static File get(String name) {
		try {
			return Application.getModuleDataFile("TestResources", TRACE_DIRECTORY + name)
					.getFile(false);
		}
		catch (FileNotFoundException e) {
			throw new AssertionError("Missing TTD test resource: " + name, e);
		}
	}
}
