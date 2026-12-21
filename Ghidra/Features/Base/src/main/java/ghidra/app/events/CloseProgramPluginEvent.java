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
package ghidra.app.events;

import java.lang.ref.WeakReference;

import ghidra.app.services.ProgramManager;
import ghidra.framework.plugintool.PluginEvent;
import ghidra.program.model.listing.Program;

/**
 * Event for telling a tool to close a program
 * @deprecated Clients should not be constructing and firing this event.  Instead clients should
 *             be using {@link ProgramManager#closeProgram(Program, boolean)}.
 */
@Deprecated(since = "12.3")
public class CloseProgramPluginEvent extends PluginEvent {

	@Deprecated(since = "12.3")
	static final String NAME = "Close Program";

	private WeakReference<Program> programRef;
	private boolean ignoreChanges;

	/**
	 * Construct a new plugin event.
	 * @param source name of the plugin that created this event
	 * @param p the program associated with this event
	 * @param ignoreChanges true to ignore changes
	 * @deprecated Clients should not be constructing and firing this event.  Instead clients should
	 *             be using {@link ProgramManager#closeProgram(Program, boolean)}.
	 */
	@Deprecated(since = "12.3")
	public CloseProgramPluginEvent(String source, Program p, boolean ignoreChanges) {
		super(source, NAME);
		this.programRef = new WeakReference<>(p);
		this.ignoreChanges = ignoreChanges;
	}

	/**
	 * Return the program on this event.
	 * @return null if the event if for a program closing.
	 */
	@Deprecated(since = "12.3")
	public Program getProgram() {
		return programRef.get();
	}

	@Deprecated(since = "12.3")
	public boolean ignoreChanges() {
		return ignoreChanges;
	}
}
