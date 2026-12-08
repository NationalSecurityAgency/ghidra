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
package ghidra.app.util.viewer.util;

import javax.swing.event.ChangeListener;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.*;
import ghidra.util.task.TaskMonitor;

/**
 * Manages the open/close state of various listing regions. This includes structures, arrays, and
 * function variables.
 */
public class ProgramOpenCloseManager {
	private DataOpenCloseManager dataOpenCloseManager = new DataOpenCloseManager();
	private OpenCloseManager variablesOpenCloseManager;
	private OpenCloseManager functionsOpenCloseManager;

	private ChangeListener listener;

	protected ProgramOpenCloseManager() {
		// for subclasses
	}

	public ProgramOpenCloseManager(Program program, ChangeListener listener) {

		functionsOpenCloseManager = createFunctionsOpenCloseManager(program);

		// open/close variables states are tool based so users can
		// choose whether to see them by default. They can be opened or closed
		// for specific functions in specific program, but this is not persisted for the program.
		variablesOpenCloseManager = new InMemoryOpenCloseManager();

		this.listener = listener;
	}

	/**
	 * Sets whether or not to display function variables at the given address.
	 * @param functionEntry the address of the function
	 * @param open true to display function variables, false to to hide them
	 */
	public void setFunctionVariablesOpen(Address functionEntry, boolean open) {
		if (open) {
			variablesOpenCloseManager.open(functionEntry);
		}
		else {
			variablesOpenCloseManager.close(functionEntry);
		}
		notifyListener();
	}

	/**
	 * Checks if the function variables are being shown at the given function address.
	 * @param functionEntry the address of the function to check
	 * @return true if the variables are being displayed
	 */
	public boolean isFunctionVariablesOpen(Address functionEntry) {
		return variablesOpenCloseManager.isOpen(functionEntry);
	}

	/**
	 * Sets whether or not function variables are being shown by globally. This essentially sets
	 * the default state, but the state can be overridden at specific functions. 
	 * @param open if true, then the function variables are displayed
	 */
	public void setAllFunctionVariablesOpen(boolean open) {
		if (open) {
			variablesOpenCloseManager.openAll();
		}
		else {
			variablesOpenCloseManager.closeAll();
		}
		notifyListener();
	}

	/**
	 * Returns true if the function at the given address is open.
	 * @param functionEntry the function address to test if the function is open
	 * @return true if the function at the given address is open
	 */
	public boolean isFunctionOpen(Address functionEntry) {
		return functionsOpenCloseManager.isOpen(functionEntry);
	}

	/**
	 * Sets the function at the given address to be open or closed.
	 * @param functionEntry the address of the function to open or close
	 * @param open true to open the function, false to close it
	 */
	public void setFunctionOpen(Address functionEntry, boolean open) {
		if (open) {
			functionsOpenCloseManager.open(functionEntry);
		}
		else {
			functionsOpenCloseManager.close(functionEntry);
		}
		notifyListener();
	}

	/**
	 * Sets all functions to be open or closed.
	 * @param open true to open all functions, false to close them
	 */
	public void setAllFunctionsOpen(boolean open) {
		if (open) {
			functionsOpenCloseManager.openAll();
		}
		else {
			functionsOpenCloseManager.closeAll();
		}
		notifyListener();
	}

	/**
	 * Marks the given data as open.  This method notifies listeners of changes.
	 * @param data The data to open.
	 */
	public void openData(Data data) {
		dataOpenCloseManager.openData(data);
		notifyListener();
	}

	/**
	 * Marks the given data as open.  This method notifies listeners of changes.
	 * @param data The data to open.
	 */
	public void closeData(Data data) {
		dataOpenCloseManager.closeData(data);
		notifyListener();
	}

	/**
	 * Tests if the data at the given address is open
	 * @param address the address to test if open
	 * @return true if the data at the address is open.
	 */
	public boolean isDataOpen(Address address) {
		return dataOpenCloseManager.isDataOpen(address, null);
	}

	public boolean isDataOpen(Data data) {
		return dataOpenCloseManager.isDataOpen(data);
	}

	/**
	 * Returns the index of the component that is open at the given address.
	 * @param data the data to get the index for
	 * @return the index of the component that is open for the given data
	 */
	public int getOpenDataIndex(Data data) {
		return dataOpenCloseManager.getOpenDataIndex(data.getMinAddress(), data.getComponentPath());
	}

	public void toggleDataOpen(Data data) {
		dataOpenCloseManager.toggleOpen(data);
		notifyListener();
	}

	public void openAllData(Program program, AddressSetView addresses, TaskMonitor monitor) {
		dataOpenCloseManager.openAllData(program, addresses, monitor);
		notifyListener();
	}

	public void closeAllData(Program program, AddressSetView addresses, TaskMonitor monitor) {
		dataOpenCloseManager.closeAllData(program, addresses, monitor);
		notifyListener();
	}

	public void openDataRecursively(Data data, TaskMonitor monitor) {
		dataOpenCloseManager.toggleDataRecursively(data, true, monitor);
		notifyListener();
	}

	public void closeDataRecursively(Data data, TaskMonitor monitor) {
		dataOpenCloseManager.toggleDataRecursively(data, false, monitor);
		notifyListener();
	}

	private void notifyListener() {
		if (listener != null) {
			listener.stateChanged(null);
		}
	}

	private OpenCloseManager createFunctionsOpenCloseManager(Program program) {
		// We prefer to use a persistent open close manager, but that requires ProgramUserData.
		// Currently not all implementations of Program support ProgramUserData, so if not, just
		// use the in-memory OpenCloseManager which isn't persistent.
		ProgramUserData programUserData = program.getProgramUserData();
		if (programUserData != null) {
			return new PersistentOpenCloseManager(programUserData, getClass().getSimpleName(),
				"Function Open State");
		}
		return new InMemoryOpenCloseManager();
	}

}
