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
package ghidra.app.plugin.core.codebrowser;

import java.math.BigInteger;
import java.util.Iterator;

import org.jdom2.Element;

import docking.widgets.fieldpanel.FieldPanel;
import docking.widgets.fieldpanel.support.FieldSelection;
import docking.widgets.fieldpanel.support.ViewerPosition;
import ghidra.app.CorePluginPackage;
import ghidra.app.context.*;
import ghidra.app.events.*;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.core.codebrowser.CodeBrowserPlugin.CodeBrowserTransientState;
import ghidra.app.services.*;
import ghidra.app.util.viewer.format.FormatManager;
import ghidra.app.util.viewer.listingpanel.ListingPanel;
import ghidra.app.util.viewer.util.AddressIndexMap;
import ghidra.framework.model.DomainFile;
import ghidra.framework.options.SaveState;
import ghidra.framework.plugintool.*;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;
import ghidra.util.Msg;

//@formatter:off
@PluginInfo(
	status = PluginStatus.RELEASED,
	packageName = CorePluginPackage.NAME,
	category = PluginCategoryNames.CODE_VIEWER,
	shortDescription = "Code Viewer",
	description = "This plugin provides the main program listing display window. " +
		"It also includes the header component which allows the various " +
		"program fields to be arranged as desired.  In addition, this plugin " +
		"provides the \"CodeViewerService\" which allows other plugins to extend " +
		"the basic functionality to include such features as flow arrows, " +
		"margin markers and difference " +
		"tracking.  The listing component created by this plugin generates " +
		"ProgramLocation events and ProgramSelection events as the user moves " +
		"the cursor and makes selections respectively.",
	servicesRequired = { ProgramManager.class, GoToService.class,
		ClipboardService.class /*, TableService.class */ },
	servicesProvided = { CodeViewerService.class, CodeFormatService.class,
		FieldMouseHandlerService.class },
	eventsConsumed = { ProgramSelectionPluginEvent.class, ProgramActivatedPluginEvent.class,
		ProgramClosedPluginEvent.class, ProgramLocationPluginEvent.class,
		ViewChangedPluginEvent.class, ProgramHighlightPluginEvent.class },
	eventsProduced = { ProgramLocationPluginEvent.class, ProgramSelectionPluginEvent.class })
//@formatter:on
public class CodeBrowserPlugin extends AbstractCodeBrowserPlugin<CodeViewerProvider>
		implements PluginWithTransientState<CodeBrowserTransientState> {

	public CodeBrowserPlugin(PluginTool tool) {
		super(tool);

		registerServiceProvided(FieldMouseHandlerService.class,
			connectedProvider.getFieldNavigator());

		// sets the primary code viewer window as the default component to get focus
		tool.setDefaultComponent(connectedProvider);

		// sets the primary code viewer window as the default context provider for actions 
		// that use the specified context types. 
		tool.registerDefaultContextProvider(ProgramActionContext.class, connectedProvider);
		tool.registerDefaultContextProvider(NavigatableActionContext.class, connectedProvider);
		tool.registerDefaultContextProvider(CodeViewerActionContext.class, connectedProvider);
		tool.registerDefaultContextProvider(ListingActionContext.class, connectedProvider);
	}

	@Override
	protected void dispose() {
		tool.unregisterDefaultContextProvider(ProgramActionContext.class, connectedProvider);
		tool.unregisterDefaultContextProvider(NavigatableActionContext.class, connectedProvider);
		tool.unregisterDefaultContextProvider(CodeViewerActionContext.class, connectedProvider);
		tool.unregisterDefaultContextProvider(ListingActionContext.class, connectedProvider);
		super.dispose();
	}

	@Override
	protected CodeViewerProvider createProvider(FormatManager formatManager, boolean isConnected) {
		return new CodeViewerProvider(this, formatManager, isConnected);
	}

	@Override
	public void broadcastHighlightChanged(CodeViewerProvider provider, ProgramSelection highlight) {
		if (provider == connectedProvider) {
			tool.firePluginEvent(new ProgramHighlightPluginEvent(getName(), highlight,
				connectedProvider.getProgram()));
		}
	}

	@Override
	public void broadcastLocationChanged(CodeViewerProvider provider, ProgramLocation location) {
		if (provider == connectedProvider) {
			tool.firePluginEvent(new ProgramLocationPluginEvent(getName(), location,
				connectedProvider.getProgram()));
		}
	}

	@Override
	public void processEvent(PluginEvent event) {

		if (event instanceof ProgramClosedPluginEvent) {
			Program program = ((ProgramClosedPluginEvent) event).getProgram();
			programClosed(program);
			return;
		}
		if (event instanceof ProgramActivatedPluginEvent) {

			if (currentProgram != null) {
				currentProgram.removeListener(this);
			}
			ProgramActivatedPluginEvent evt = (ProgramActivatedPluginEvent) event;
			connectedProvider.clearMarkers(currentProgram); // do this before changing the program

			currentProgram = evt.getActiveProgram();

			if (currentProgram != null) {
				currentProgram.addListener(this);
				currentView = currentProgram.getMemory();
			}
			else {
				currentView = new AddressSet();
			}

			connectedProvider.doSetProgram(currentProgram);

			connectedProvider.updateHighlightProvider();
			updateBackgroundColorModel(connectedProvider);
			setConnectedProviderHighlight(new FieldSelection());
			setConnectedProviderSelection(new ProgramSelection());
		}
		else if (event instanceof ProgramLocationPluginEvent) {
			ProgramLocationPluginEvent evt = (ProgramLocationPluginEvent) event;
			ProgramLocation location = evt.getLocation();
			if (!connectedProvider.setLocation(location)) {
				if (viewManager != null) {
					AddressSetView updatedView = viewManager.addToView(location);
					setView(updatedView);
					ListingPanel lp = connectedProvider.getListingPanel();
					lp.goTo(location, true);
				}
			}
		}
		else if (event instanceof ProgramSelectionPluginEvent) {
			ProgramSelectionPluginEvent evt = (ProgramSelectionPluginEvent) event;
			if (evt.getProgram() == currentProgram) {
				setConnectedProviderSelection(evt.getSelection());
			}
		}
		else if (event instanceof ProgramHighlightPluginEvent) {
			ProgramHighlightPluginEvent evt = (ProgramHighlightPluginEvent) event;
			if (evt.getProgram() == currentProgram) {
				connectedProvider.setHighlight(evt.getHighlight());
			}
		}
		else if (event instanceof ViewChangedPluginEvent viewEvent) {

			Program viewProgram = viewEvent.getProgram();
			if (currentProgram != viewProgram) {
				return; // should not happen
			}

			AddressSet view = viewEvent.getView();
			setView(view);
		}
	}

	protected void programClosed(Program closedProgram) {
		Iterator<CodeViewerProvider> iterator = disconnectedProviders.iterator();
		while (iterator.hasNext()) {
			CodeViewerProvider provider = iterator.next();
			if (provider.getProgram() == closedProgram) {
				iterator.remove();
				removeProvider(provider);
			}
		}
	}

	record CodeBrowserTransientState(Address topAddr, ViewerPosition position,
			ProgramLocation location, ProgramSelection highlight, ProgramSelection selection,
			AddressSetView view) {}

	@Override
	public CodeBrowserTransientState getTransientState() {
		FieldPanel fieldPanel = connectedProvider.getListingPanel().getFieldPanel();
		ViewerPosition vp = fieldPanel.getViewerPosition();
		Address topAddr = getAddressTopOfScreen();
		ProgramLocation loc = connectedProvider.getLocation();
		ProgramSelection hl = connectedProvider.getHighlight();
		ProgramSelection sel = connectedProvider.getSelection();
		return new CodeBrowserTransientState(topAddr, vp, loc, hl, sel, currentView);
	}

	@Override
	public void restoreTransientState(CodeBrowserTransientState state) {

		if (currentProgram != state.location.getProgram()) {
			// this should not happen
			Msg.warn(this, "Transient state is not for the current program. Ignoring.");
			return;
		}

		setView(state.view);
		if (state.location != null) {
			connectedProvider.setLocation(state.location);
		}
		connectedProvider.setHighlight(state.highlight);
		if (state.selection != null) {
			connectedProvider.setSelection(state.selection);
		}

		ViewerPosition vp = state.position;
		if (vp == null) {
			return;
		}

		// Note: we cannot rely on the ViewPoistion's index, as the index may have changed since it
		// was last saved. The indexes change as functions and data are open/closed.
		AddressIndexMap indexMap = getAddressIndexMap();
		BigInteger updatedIndex = indexMap.getIndex(state.topAddr);
		if (updatedIndex == null) {
			return;
		}

		FieldPanel fieldPanel = connectedProvider.getListingPanel().getFieldPanel();
		int x = vp.getXOffset();
		int y = vp.getYOffset();
		fieldPanel.setViewerPosition(updatedIndex, x, y);
	}

	@Override
	public void writeDataState(SaveState saveState) {
		if (connectedProvider != null) {
			connectedProvider.writeDataState(saveState);
		}
		saveState.putInt("Num Disconnected", disconnectedProviders.size());
		int i = 0;
		for (CodeViewerProvider provider : disconnectedProviders) {
			SaveState providerSaveState = new SaveState();
			DomainFile df = provider.getProgram().getDomainFile();
			if (df.getParent() == null) {
				continue; // not contained within project
			}
			String programPathname = df.getPathname();
			providerSaveState.putString("Program Path", programPathname);
			provider.writeDataState(providerSaveState);
			String elementName = "Provider" + i;
			saveState.putXmlElement(elementName, providerSaveState.saveToXml());
			i++;
		}
		FieldSelection highlight =
			connectedProvider.getListingPanel().getFieldPanel().getHighlight();
		highlight.save(saveState);
	}

	@Override
	public void readDataState(SaveState saveState) {
		ProgramManager programManagerService = tool.getService(ProgramManager.class);

		if (connectedProvider != null) {
			connectedProvider.readDataState(saveState);
		}
		int numDisconnected = saveState.getInt("Num Disconnected", 0);
		for (int i = 0; i < numDisconnected; i++) {
			Element xmlElement = saveState.getXmlElement("Provider" + i);
			SaveState providerSaveState = new SaveState(xmlElement);
			String programPath = providerSaveState.getString("Program Path", "");
			DomainFile file = tool.getProject().getProjectData().getFile(programPath);
			if (file == null) {
				continue;
			}
			Program program = programManagerService.openProgram(file);
			if (program != null) {
				CodeViewerProvider provider = createNewDisconnectedProvider();
				provider.doSetProgram(program);
				provider.readDataState(providerSaveState);
			}
		}

		FieldSelection highlight = new FieldSelection();
		highlight.load(saveState);
		if (!highlight.isEmpty()) {
			setConnectedProviderHighlight(highlight);
		}
	}

	@Override
	public void writeConfigState(SaveState saveState) {
		super.writeConfigState(saveState);
		formatMgr.saveState(saveState);
		connectedProvider.saveState(saveState);
	}

	@Override
	public void readConfigState(SaveState saveState) {
		super.readConfigState(saveState);
		formatMgr.readState(saveState);
		connectedProvider.readState(saveState);
	}

	@Override
	public ViewManagerService getViewManager(CodeViewerProvider codeViewerProvider) {
		if (codeViewerProvider == connectedProvider) {
			return viewManager;
		}
		return null;
	}
}
