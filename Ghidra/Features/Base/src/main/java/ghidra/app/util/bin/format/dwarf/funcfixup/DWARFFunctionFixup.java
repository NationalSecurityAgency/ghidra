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
package ghidra.app.util.bin.format.dwarf.funcfixup;

import java.io.Closeable;
import java.util.List;

import ghidra.app.util.bin.format.dwarf.*;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.classfinder.ExtensionPoint;
import ghidra.util.task.TaskMonitor;

/**
 * Interface for add-in logic to fix/modify/tweak DWARF functions before they are written 
 * to the Ghidra program.
 * <p>
 * Use {@code @ExtensionPointProperties(priority = DWARFFunctionFixup.PRIORITY_*)} to
 * control the order of evaluation (higher numbers are run earlier).
 * <p>
 * Fixups are found using {@link ClassSearcher}, and their class names must end
 * in "DWARFFunctionFixup" (see ExtensionPoint.manifest). 
 * <p>
 * Instance lifetime:
 * <p>
 * New instances are not shared between programs or analysis sessions, but will be re-used to
 * handle the various functions found in a single binary.
 * <p> 
 * If the implementation also implements {@link Closeable}, it will be called when the fixup
 * is no longer needed.
 */
public interface DWARFFunctionFixup extends ExtensionPoint {
	public static final int PRIORITY_NORMAL_EARLY = 4000;
	public static final int PRIORITY_NORMAL = 3000;
	public static final int PRIORITY_NORMAL_LATE = 2000;
	public static final int PRIORITY_LAST = 1000;

	/**
	 * Called after a function fixup instance is created.
	 * 
	 * @param dprog {@link DWARFProgram} instance that will be using this fixup
	 * @param monitor {@link TaskMonitor} to use when initializing
	 */
	default void init(DWARFProgram dprog, TaskMonitor monitor) {
		// override if needed.  base method does nothing
	}

	/**
	 * Called before a {@link DWARFFunction} is used to create a Ghidra Function.
	 * <p>
	 * If processing of the function should terminate (and the function be skipped), throw
	 * a {@link DWARFException}.
	 *  
	 * @param dfunc {@link DWARFFunction} info read from DWARF about the function
	 * @param monitor {@link TaskMonitor} to use when fixing function
	 * @throws DWARFException if error fixing function
	 */
	void fixupDWARFFunction(DWARFFunction dfunc, TaskMonitor monitor) throws DWARFException;

	/**
	 * Return a list of all current {@link DWARFFunctionFixup fixups} found in the classpath
	 * by ClassSearcher.
	 * @param dprog The {@link DWARFProgram} instance that will be using this fixup
	 * @param monitor {@link TaskMonitor} to use during init
	 * 
	 * @return list of all current fixups found in the classpath
	 */
	public static List<DWARFFunctionFixup> findFixups(DWARFProgram dprog, TaskMonitor monitor) {
		List<DWARFFunctionFixup> results = ClassSearcher.getInstances(DWARFFunctionFixup.class);
		results.forEach(dff -> dff.init(dprog, monitor));
		return results;
	}

}
