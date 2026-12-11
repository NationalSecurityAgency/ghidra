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

import ghidra.framework.plugintool.PluginEvent;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;

/**
 * Event for notifying plugins when the program view changes (what the Code Browser shows in the 
 * listing window).
 */
public final class ViewChangedPluginEvent extends PluginEvent {

	public static final String NAME = "ViewChanged";

	private WeakReference<Program> newProgramRef;
	private String treeName; // name of the tree for where the view is coming from
	private AddressSet viewSet;

	/**
	 * Constructor for ViewChangedPluginEvent.
	 * @param source name of the plugin that created this event
	 * @param program the program associated with this event
	 * @param treeName name of the tree in the program; may be null
	 * @param viewSet set of addresses in the view
	 */
	public ViewChangedPluginEvent(String source, Program program, String treeName,
			AddressSet viewSet) {
		super(source, NAME);
		this.newProgramRef = new WeakReference<Program>(program);
		this.treeName = treeName;
		this.viewSet = viewSet;
	}

	/**
	 * {@return the program associated with this event}
	 */
	public Program getProgram() {
		return newProgramRef.get();
	}

	/**
	 * {@return the name of the tree where the view is from; may be null}
	 */
	public String getTreeName() {
		return treeName;
	}

	/**
	 * {@return the address set in the view}
	 */
	public AddressSet getView() {
		return viewSet;
	}

	@Override
	public String toString() {
		return "Tree Name = " + treeName +
			", AddressSet = " + viewSet;
	}
}
