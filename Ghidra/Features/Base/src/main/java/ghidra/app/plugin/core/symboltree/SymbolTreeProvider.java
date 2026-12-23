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
package ghidra.app.plugin.core.symboltree;

import static ghidra.framework.model.DomainObjectEvent.*;
import static ghidra.program.util.ProgramEvent.*;

import java.awt.BorderLayout;
import java.awt.Point;
import java.awt.datatransfer.Clipboard;
import java.awt.datatransfer.ClipboardOwner;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.*;

import javax.swing.*;
import javax.swing.event.TreeExpansionEvent;
import javax.swing.event.TreeExpansionListener;
import javax.swing.tree.TreePath;

import docking.ActionContext;
import docking.DockingWindowManager;
import docking.action.DockingAction;
import docking.action.builder.ActionBuilder;
import docking.widgets.tree.*;
import docking.widgets.tree.support.GTreeNodeTransferable;
import docking.widgets.tree.support.GTreeSelectionEvent.EventOrigin;
import docking.widgets.tree.tasks.GTreeBulkTask;
import generic.theme.GIcon;
import ghidra.app.plugin.core.symboltree.actions.*;
import ghidra.app.plugin.core.symboltree.nodes.*;
import ghidra.framework.model.*;
import ghidra.framework.options.SaveState;
import ghidra.framework.plugintool.ComponentProviderAdapter;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.database.symbol.MemorySymbol;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.util.*;
import ghidra.util.*;
import ghidra.util.datastruct.Counter;
import ghidra.util.exception.*;
import ghidra.util.task.*;
import resources.Icons;

public class SymbolTreeProvider extends ComponentProviderAdapter {

	private static final String NAVIGATE_OUTGOING = "NAVIGATE_OUTGOING";
	private static final String NAVIGATE_INCOMING = "NAVIGATE_INCOMING";

	private static final Icon ICON = new GIcon("icon.plugin.symboltree.provider");
	private static final String NAME = "Symbol Tree";

	private ClipboardOwner clipboardOwner;
	private Clipboard localClipboard;// temporary clipboard used for the "cut" operation

	protected DomainObjectListener domainObjectListener;
	protected Program program;

	protected SymbolTreePlugin plugin;
	protected SymbolGTree tree;
	protected JComponent component;

	protected NavigateOnIncomingAction navigateIncomingAction;
	protected NavigateOnOutgoingActon navigateOutgoingAction;
	protected SymbolTreeFilterState filterState = new SymbolTreeFilterState();

	/**
	 * A list into which tasks to be run will accumulated until we put them into the GTree's
	 * task system.  We do this because the tasks run so fast that we can get too much thread
	 * creation from the GTree's worker.  By buffering these behind a SwingUpdateManager, we will
	 * prevent to much work from happening too fast.  Also, we perform the work in a bulk task
	 * so that the tree can benefit from optimizations made by the bulk task.
	 */
	private List<AbstractSymbolUpdateTask> bufferedTasks = new ArrayList<>();
	private Map<Program, GTreeState> treeStateMap = new HashMap<>();
	private SwingUpdateManager domainChangeUpdateManager = new SwingUpdateManager(1000,
		AbstractSwingUpdateManager.DEFAULT_MAX_DELAY, "Symbol Tree Provider - Bulk Update", () -> {

			if (bufferedTasks.isEmpty()) {
				return;
			}

			List<AbstractSymbolUpdateTask> copiedTasks = new ArrayList<>(bufferedTasks);
			bufferedTasks.clear();
			tree.runTask(new BulkWorkTask(tree, copiedTasks));
		});

	// Track the tree state from before undo/redo operations so we can put the user's view back. We
	// buffer this so the user can perform multiple rapid operations without responding to each one.
	private GTreeState preRestoreTreeState;
	private SwingUpdateManager restoredUpdateManager = new SwingUpdateManager(750,
		AbstractSwingUpdateManager.DEFAULT_MAX_DELAY, "Symbol Tree Provider - Restore", () -> {

			// trigger a delayed refilter to happen after we restore the tree state
			tree.refilterLater();
			if (preRestoreTreeState == null) {
				return;
			}

			tree.restoreTreeState(preRestoreTreeState);
			preRestoreTreeState = null;
		});

	public SymbolTreeProvider(PluginTool tool, SymbolTreePlugin plugin) {
		super(tool, NAME, plugin.getName());
		this.plugin = plugin;

		setWindowMenuGroup(NAME);

		setIcon(ICON);
		addToToolbar();

		domainObjectListener = createDomainObjectListener();

		localClipboard = new Clipboard(NAME);

		component = buildProvider();
		plugin.getTool().addComponentProvider(this, false);

		createActions();

		setHelpLocation(new HelpLocation("SymbolTreePlugin", "Symbol_Tree"));
	}

//==================================================================================================
// Setup Methods
//==================================================================================================

	protected JPanel createMainPanel(JComponent contentComponent) {
		JPanel panel = new JPanel(new BorderLayout());
		panel.add(contentComponent, BorderLayout.CENTER);
		return panel;
	}

	protected SymbolTreeRootNode createRootNode() {
		Program rootNodeProgram = isVisible() ? program : null;
		return new SymbolTreeRootNode(rootNodeProgram, getNodeGroupThreshold(), filterState);
	}

	private JComponent buildProvider() {

		tree = createTree(createRootNode());

		// There's no reason to see the root node in this window. The name (GLOBAL) is
		// unimportant and the tree is never collapsed at this level.
		tree.setRootVisible(false);

		return createMainPanel(tree);
	}

	private SymbolGTree createTree(SymbolTreeRootNode rootNode) {
		if (tree != null) {
			tree.setRootNode(rootNode);
			return tree;
		}

		SymbolGTree newTree = new SymbolGTree(rootNode, plugin);

		newTree.addGTreeSelectionListener(e -> {

			if (!navigateOutgoingAction.isSelected()) {
				return;
			}

			EventOrigin origin = e.getEventOrigin();
			if (origin != EventOrigin.USER_GENERATED) {
				contextChanged();
				return;
			}

			SymbolNode symbolNode = getSelectedSymbolNode();
			maybeGoToSymbol(symbolNode);
			contextChanged();
		});

		newTree.addMouseListener(new MouseAdapter() {
			@Override
			public void mouseClicked(MouseEvent e) {

				if (!navigateOutgoingAction.isSelected()) {
					return;
				}

				// This code serves to perform navigation in the case that the selection handler
				// above does not, as is the case when the clicked node is already selected.  This
				// code will get called on the mouse clicked, whereas the selection handler gets 
				// called on the mouse pressed.
				// For now, just attempt to perform the goto.  It may get called twice, but this
				// should have no real impact on performance.
				Point p = e.getPoint();
				GTreeNode clickedNode = newTree.getNodeForLocation(p.x, p.y);
				if (clickedNode == null) {
					return;
				}

				SymbolNode symbolNode = getSelectedSymbolNode();
				if (!clickedNode.equals(symbolNode)) {
					return;
				}

				maybeGoToSymbol(symbolNode);
			}
		});

		newTree.addTreeExpansionListener(new TreeExpansionListener() {

			@Override
			public void treeExpanded(TreeExpansionEvent event) {
				// nothing
			}

			@Override
			public void treeCollapsed(TreeExpansionEvent event) {
				treeNodeCollapsed(event.getPath());
			}
		});

		newTree.setEditable(true);

		return newTree;
	}

	protected void treeNodeCollapsed(TreePath path) {
		Object lastPathComponent = path.getLastPathComponent();
		if (lastPathComponent instanceof SymbolCategoryNode && !tree.hasFilterText()) {
			tree.runTask(m -> ((SymbolCategoryNode) lastPathComponent).unloadChildren());
		}
	}

	private SymbolNode getSelectedSymbolNode() {
		TreePath[] paths = tree.getSelectionPaths();
		if (paths == null || paths.length != 1) {
			return null;
		}

		Object object = paths[0].getLastPathComponent();
		if (object instanceof SymbolNode symbolNode) {
			return symbolNode;
		}

		return null;
	}

	private void maybeGoToSymbol(SymbolNode node) {
		if (node == null) {
			return;
		}
		Symbol symbol = node.getSymbol();
		SymbolType type = symbol.getSymbolType();
		if (!type.isNamespace() || type == SymbolType.FUNCTION) {
			plugin.goTo(symbol);
		}
	}

	private void createActions() {
		DockingAction createImportAction = new CreateLibraryAction(plugin);
		DockingAction setExternalProgramAction = new SetExternalProgramAction(plugin, this);
		DockingAction createExternalLocationAction = new CreateExternalLocationAction(plugin);
		DockingAction editExternalLocationAction = new EditExternalLocationAction(plugin);

		String createGroup = "0Create";
		int createGroupIndex = 0;
		DockingAction createNamespaceAction =
			new CreateNamespaceAction(plugin, createGroup, Integer.toString(createGroupIndex++));
		DockingAction createClassAction =
			new CreateClassAction(plugin, createGroup, Integer.toString(createGroupIndex++));
		DockingAction convertToClassAction =
			new ConvertToClassAction(plugin, createGroup, Integer.toString(createGroupIndex++));

		DockingAction renameAction = new RenameAction(plugin);
		DockingAction cutAction = new CutAction(plugin, this);
		DockingAction pasteAction = new PasteAction(plugin, this);
		DockingAction deleteAction = new DeleteAction(plugin);
		deleteAction.setEnabled(false);

		DockingAction referencesAction =
			new ShowSymbolReferencesAction(plugin.getTool(), plugin.getName());

		DockingAction selectionAction = new SelectionAction(plugin);
		selectionAction.setEnabled(false);

		navigateIncomingAction = new NavigateOnIncomingAction(plugin);
		navigateOutgoingAction = new NavigateOnOutgoingActon(plugin);

		DockingAction goToExternalAction = new GoToExternalLocationAction(plugin);
		goToExternalAction.setEnabled(false);

		CloneSymbolTreeAction cloneAction = new CloneSymbolTreeAction(plugin, this);
		CreateSymbolTableAction tableAction = new CreateSymbolTableAction(plugin.getTool());
		SetSymbolPrimaryAction primaryAction = new SetSymbolPrimaryAction();

		tool.addLocalAction(this, createImportAction);
		tool.addLocalAction(this, setExternalProgramAction);
		tool.addLocalAction(this, createExternalLocationAction);
		tool.addLocalAction(this, editExternalLocationAction);
		tool.addLocalAction(this, createClassAction);
		tool.addLocalAction(this, createNamespaceAction);
		tool.addLocalAction(this, convertToClassAction);
		tool.addLocalAction(this, renameAction);
		tool.addLocalAction(this, cutAction);
		tool.addLocalAction(this, pasteAction);
		tool.addLocalAction(this, deleteAction);
		tool.addLocalAction(this, referencesAction);
		tool.addLocalAction(this, navigateIncomingAction);
		tool.addLocalAction(this, navigateOutgoingAction);
		tool.addLocalAction(this, selectionAction);
		tool.addLocalAction(this, goToExternalAction);
		tool.addLocalAction(this, cloneAction);
		tool.addLocalAction(this, tableAction);
		tool.addLocalAction(this, primaryAction);

		new ActionBuilder("Collapse All", plugin.getName())
				.toolBarIcon(Icons.COLLAPSE_ALL_ICON)
				.description("Collapse all categories")
				.helpLocation(new HelpLocation("SymbolTreePlugin", "Collapse_All"))
				.onAction(c -> collapseAllCategories())
				.buildAndInstallLocal(this);

		new ActionBuilder("Filter", plugin.getName())
				.toolBarIcon(Icons.CONFIGURE_FILTER_ICON)
				.description("Displays the Symbol Tree Filter dialog")
				.helpLocation(new HelpLocation("SymbolTreePlugin", "Symbol_Tree_Filter"))
				.onAction(c -> configureFilter())
				.buildAndInstallLocal(this);

	}

	private void collapseAllCategories() {
		GTreeNode rootNode = tree.getViewRoot();
		List<GTreeNode> children = rootNode.getChildren();
		for (GTreeNode childNode : children) {
			tree.collapseAll(childNode);
		}
	}

	SymbolTreeFilterState getSymbolTreeFilterState() {
		return filterState;
	}

	private void configureFilter() {
		SymbolTreeFilterDialog dialog = new SymbolTreeFilterDialog(this, filterState);
		tool.showDialog(dialog);
	}

//==================================================================================================
// ComponentProvider Methods
//==================================================================================================

	@Override
	public JComponent getComponent() {
		return component;
	}

	@Override
	public ActionContext getActionContext(MouseEvent event) {
		if (program == null) {
			return null;
		}
		return new SymbolTreeActionContext(this, program, tree, tree.getSelectionPaths());
	}

//==================================================================================================
// Class Methods
//==================================================================================================

	protected int getNodeGroupThreshold() {
		return plugin.getNodeGroupThreshold();
	}

	GTree getTree() {
		return tree;
	}

	public void cloneWindow() {

		DisconnectedSymbolTreeProvider newProvider = plugin.createNewDisconnectedProvider(program);

		// Update the tree settings when the provider is visible so things like view position will
		// get set correctly.
		JComponent newComponent = newProvider.getComponent();
		DockingWindowManager.registerComponentLoadedListener(newComponent, (dwm, provider) -> {
			transferSettings(newProvider);
		});
	}

	/**
	 * Called to have this symbol tree provider copy settings into the given provider.
	 * @param newProvider the new provider
	 */
	protected void transferSettings(DisconnectedSymbolTreeProvider newProvider) {
		//
		// Unusual Code: We want to copy the current tree state to the new tree.  Since we are 
		// also applying the filter state below, the tree will use the 'filter restore state'
		// after the filter has been applied.  Thus, we need to set the filter restore state
		// instead of using the GTree's restoreTreeState() method.
		// 
		GTreeState treeState = tree.getTreeState();
		newProvider.tree.setFilterRestoreState(treeState);

		GTreeFilterProvider filterProvider = tree.getFilterProvider();
		GTreeFilterProvider newFilterProvider = filterProvider.copy(newProvider.tree);
		newProvider.tree.setFilterProvider(newFilterProvider);
	}

	public Program getProgram() {
		return program;
	}

	void programActivated(Program activatedProgram) {
		this.program = activatedProgram;
		contextChanged();
		program.addListener(domainObjectListener);
		initializeTree();
	}

	void programDeactivated(Program deactivatedProgram) {
		program.removeListener(domainObjectListener);
		unitializeTree();
		this.program = null;
	}

	private void initializeTree() {
		rebuildTree();
		if (program != null && isVisible()) {
			// restore any state that may be saved
			GTreeState treeState = treeStateMap.get(program);
			if (treeState != null) {
				tree.restoreTreeState(treeState);
			}
		}
	}

	private void unitializeTree() {
		tree.cancelWork();

		if (program != null && isVisible()) {
			// see if the user has a tree state (opened/selected nodes) and save it
			GTreeState treeState = tree.getTreeState();
			treeStateMap.put(program, treeState);
		}
		clearTree();
	}

	@Override
	public void componentShown() {
		initializeTree();
	}

	@Override
	public void componentHidden() {
		unitializeTree();
	}

	protected void rebuildTree() {
		component.remove(tree);
		tree = createTree(createRootNode());
		component.add(tree, BorderLayout.CENTER);
		component.repaint();
	}

	private void clearTree() {
		component.remove(tree);
		SymbolTreeRootNode root =
			new SymbolTreeRootNode(null, getNodeGroupThreshold(), filterState);
		tree = createTree(root);
		component.add(tree, BorderLayout.CENTER);
		component.repaint();
	}

	void programClosed(Program closedProgram) {
		tree.cancelWork();
		treeStateMap.remove(closedProgram);
	}

	public void setClipboardContents(GTreeNodeTransferable symbolTreeNodeTransferable) {
		localClipboard.setContents(symbolTreeNodeTransferable, clipboardOwner);
	}

	public Clipboard getClipboard() {
		return localClipboard;
	}

	public void editNode(GTreeNode parent, String childName) {

		// Force all events to go out. Events that arrive after we start the edit may stop/cancel
		// the in-progress edit.
		program.flushEvents();
		domainChangeUpdateManager.updateNow();
		tree.startEditing(parent, childName);
	}

	public void setLibrary(Library library, List<MemorySymbol> symbols) {
		program.withTransaction("Set Library", () -> {
			for (MemorySymbol memorySymbol : symbols) {
				memorySymbol.setLibrary(library);
			}
		});
	}

	public int reparentSymbols(Namespace namespace, List<Symbol> symbolList) {
		Counter counter = new Counter();
		StringBuffer sb = new StringBuffer();

		program.withTransaction("Change Parent Namespaces", () -> {
			for (Symbol symbol : symbolList) {

				if (!canReparentSymbol(symbol) || !canMoveSymbol(namespace, symbol)) {
					continue;
				}

				try {
					symbol.setNamespace(namespace);
					counter.increment();
				}
				catch (DuplicateNameException e) {
					sb.append("Parent namespace " + namespace.getName() +
						" contains namespace named " + symbol.getName() + "\n");
				}
				catch (InvalidInputException | CircularDependencyException e) {
					sb.append("Could not change parent namespace for " + symbol.getName() + ": " +
						e.getMessage() + "\n");
				}
			}
		});

		if (sb.length() > 0) {
			Msg.showInfo(getClass(), null, "Change Parent Namespace Failed", sb.toString());
		}
		return counter.count();
	}

	private boolean canMoveSymbol(Namespace destinationNamespace, Symbol symbol) {
		SymbolTable symbolTable = program.getSymbolTable();

		if (symbol.isDescendant(destinationNamespace)) {
			return false;
		}
		if (!symbol.isValidParent(destinationNamespace)) {
			return false;
		}
		SymbolType symbolType = symbol.getSymbolType();
		if (symbolType.allowsDuplicates()) {
			return true;
		}
		// the symbol to move does not allow dups, so make sure all existing symbols do allow dups.
		List<Symbol> symbols = symbolTable.getSymbols(symbol.getName(), destinationNamespace);
		for (Symbol s : symbols) {
			if (!s.getSymbolType().allowsDuplicates()) {
				return false;
			}
		}
		return true;
	}

	private boolean canReparentSymbol(Symbol symbol) {
		SymbolType symbolType = symbol.getSymbolType();
		return (symbolType == SymbolType.LABEL) || (symbolType == SymbolType.FUNCTION) ||
			(symbolType == SymbolType.NAMESPACE) || (symbolType == SymbolType.CLASS);
	}

	private void reloadTree() {

		// If we do not cancel the edit here, then an open edits will instead be committed.  It
		// seems safer to cancel an edit rather than to commit it without asking.
		tree.cancelEditing();

		// preserve the original state to handle multiple undo/redo requests
		if (preRestoreTreeState == null) {
			preRestoreTreeState = tree.getTreeState();
		}

		restoredUpdateManager.updateLater();

		SymbolTreeRootNode node = (SymbolTreeRootNode) tree.getModelRoot();
		node.setChildren(null);
	}

	private void symbolChanged(Symbol symbol) {
		symbolChanged(symbol, symbol.getName());
	}

	private void symbolChanged(Symbol symbol, String oldName) {
		addTask(new SymbolChangedTask(tree, symbol, oldName));
	}

	private void symbolAdded(Symbol symbol) {
		if (isFilteredType(symbol)) {
			return;
		}
		addTask(new SymbolAddedTask(tree, symbol));
	}

	private void symbolRemoved(Symbol symbol) {
		if (isFilteredType(symbol)) {
			return;
		}
		addTask(new SymbolRemovedTask(tree, symbol));
	}

	private boolean isFilteredType(Symbol symbol) {
		SymbolType symbolType = symbol.getSymbolType();
		if (symbolType == SymbolType.FUNCTION && !filterState.includeFunctions()) {
			return true;
		}
		if (symbolType == SymbolType.LABEL && !filterState.includeLabels()) {
			return true;
		}
		return false;
	}

	private void addTask(AbstractSymbolUpdateTask task) {
		// Note: if we want to call this method from off the Swing thread, then we have to
		//       synchronize on the list that we are adding to here.
		Swing.assertSwingThread("Adding tasks must be done on the Swing thread," +
			"since they are put into a list that is processed on the Swing thread. ");

		bufferedTasks.add(task);
		domainChangeUpdateManager.update();
	}

	// incoming tool location changes
	public void locationChanged(ProgramLocation loc) {
		if (!navigateIncomingAction.isSelected()) {
			return;
		}

		if (program != loc.getProgram()) {
			return;
		}

		if (!isVisible()) {
			return;
		}

		Symbol symbol = null;
		Address addr = loc.getAddress();
		if (loc instanceof VariableLocation) {
			Variable var = ((VariableLocation) loc).getVariable();
			if (var == null) {
				return;
			}
			symbol = var.getSymbol();
		}
		else if ((loc instanceof FunctionSignatureFieldLocation) ||
			(loc instanceof FunctionReturnTypeFieldLocation)) {
			Function function = program.getFunctionManager().getFunctionContaining(addr);
			if (function == null) {
				return;
			}
			symbol = function.getSymbol();
		}
		else if (loc instanceof OperandFieldLocation) {
			// look for local variable in the operand field
			int opIndex = ((OperandFieldLocation) loc).getOperandIndex();
			CodeUnit cu = program.getListing().getCodeUnitContaining(addr);
			Reference[] refs = cu.getOperandReferences(opIndex);
			for (Reference element : refs) {
				symbol = program.getSymbolTable().getSymbol(element);
				if (symbol != null) {
					break;
				}
			}
		}
		else if (loc instanceof LabelFieldLocation) {
			LabelFieldLocation lfLoc = (LabelFieldLocation) loc;
			symbol = lfLoc.getSymbol();
		}
		else {
			symbol = program.getSymbolTable().getPrimarySymbol(loc.getAddress());
		}

		if (symbol == null || symbol.isDynamic()) {
			return;
		}

		selectSymbol(symbol);
	}

	public void selectSymbol(Symbol symbol) {
		if (isFilteredType(symbol)) {
			return;
		}
		SymbolTreeRootNode rootNode = (SymbolTreeRootNode) tree.getViewRoot();
		tree.runTask(new SearchTask(tree, rootNode, symbol));
	}

	void readConfigState(SaveState saveState) {
		navigateIncomingAction.setSelected(saveState.getBoolean(NAVIGATE_INCOMING, false));
		navigateOutgoingAction.setSelected(saveState.getBoolean(NAVIGATE_OUTGOING, true));
		filterState = SymbolTreeFilterState.restore(saveState);
	}

	void writeConfigState(SaveState saveState) {
		saveState.putBoolean(NAVIGATE_INCOMING, navigateIncomingAction.isSelected());
		saveState.putBoolean(NAVIGATE_OUTGOING, navigateOutgoingAction.isSelected());
		filterState.save(saveState);
	}

	void dispose() {

		restoredUpdateManager.dispose();
		domainChangeUpdateManager.dispose();
		bufferedTasks.clear();
		tree.dispose();

		treeStateMap.clear();
		tree = null;

		component.removeAll();

		if (program != null) {
			program.removeListener(domainObjectListener);
			program = null;
		}
	}

//==================================================================================================
// EventHandling
//==================================================================================================
	private DomainObjectListener createDomainObjectListener() {
	// @formatter:off
		return new DomainObjectListenerBuilder(this)
			.ignoreWhen(this::ignoreEvents)
			.any(RESTORED).terminate(this::reloadTree)			
			.with(ProgramChangeRecord.class)
				.each(SYMBOL_RENAMED).call(this::processSymbolRenamed)
				.each(SYMBOL_DATA_CHANGED, SYMBOL_SCOPE_CHANGED, SYMBOL_LIBRARY_CHANGED).call(this::processSymbolChanged)
				.each(SYMBOL_ADDED).call(this::processSymbolAdded)
				.each(SYMBOL_REMOVED).call(this::processSymbolRemoved)
				.each(EXTERNAL_ENTRY_ADDED, EXTERNAL_ENTRY_REMOVED)
					.call(this::processExternalEntryChanged)
				.any(EXTERNAL_NAME_ADDED, EXTERNAL_NAME_REMOVED, EXTERNAL_NAME_CHANGED)
						// Rather than try to find each affected symbol, it is easier to just reload
						// the tree.  This is infrequent enough that it should not be disruptive.
						.call(this::reloadTree) 
					
				// handle function changes specially so that we can perform coalesce changes
				.any(FUNCTION_CHANGED).call(this::processAllFunction)
			.build();
		// @formatter:on
	}

	private void processSymbolAdded(ProgramChangeRecord pcr) {
		symbolAdded((Symbol) pcr.getNewValue());
	}

	private void processSymbolRemoved(ProgramChangeRecord pcr) {
		symbolRemoved((Symbol) pcr.getObject());
	}

	private void processAllFunction(DomainObjectChangedEvent e) {

		// grab all function records and remove duplicates so that we can make 1 task for all 
		// changes to a given function
		Set<Symbol> symbols = new HashSet<>();
		int n = e.numRecords();
		for (int i = 0; i < n; i++) {
			DomainObjectChangeRecord r = e.getChangeRecord(i);
			if (r instanceof FunctionChangeRecord fcr) {
				Function f = fcr.getFunction();
				Symbol s = f.getSymbol();
				symbols.add(s);
			}
		}

		for (Symbol s : symbols) {
			symbolChanged(s);
		}
	}

	private void processSymbolChanged(ProgramChangeRecord pcr) {
		Symbol symbol = (Symbol) pcr.getObject();
		Object oldValue = pcr.getOldValue();
		if (oldValue instanceof Namespace oldNs) {
			addTask(new SymbolScopeChangedTask(tree, symbol, oldNs));
			return;
		}
		symbolChanged(symbol);
	}

	private void processSymbolRenamed(ProgramChangeRecord pcr) {
		Symbol symbol = (Symbol) pcr.getObject();
		String oldName = (String) pcr.getOldValue();
		symbolChanged(symbol, oldName);
	}

	private void processExternalEntryChanged(ProgramChangeRecord pcr) {
		Address address = pcr.getStart();
		SymbolTable symbolTable = program.getSymbolTable();
		Symbol[] symbols = symbolTable.getSymbols(address);
		for (Symbol symbol : symbols) {
			symbolChanged(symbol, symbol.getName());
		}
	}

	private boolean ignoreEvents() {
		if (!isVisible()) {
			return true;
		}
		return treeIsCollapsed();
	}

	private boolean treeIsCollapsed() {
		// note: the root's children are visible by default
		GTreeNode root = tree.getViewRoot();
		if (!root.isExpanded()) {
			return true;
		}
		List<GTreeNode> children = root.getChildren();
		for (GTreeNode node : children) {
			if (node.isExpanded()) {
				return false;
			}
		}
		return true;
	}

	void setSymbolTreeSettings(SymbolTreeFilterState filterState) {
		GTreeState state = tree.getTreeState();
		this.filterState = filterState;
		SymbolTreeRootNode root = (SymbolTreeRootNode) tree.getModelRoot();
		root.setSymbolTreeFilterState(filterState);

		GTreeRestoreTreeStateTask task = new GTreeRestoreTreeStateTask(tree, state);
		tree.runTask(task);
	}

//==================================================================================================
// Inner Classes
//==================================================================================================

	private class SearchTask extends GTreeTask {

		private SymbolTreeRootNode rootNode;
		private Symbol searchSymbol;

		private SearchTask(GTree tree, SymbolTreeRootNode rootNode, Symbol searchSymbol) {
			super(tree);
			this.rootNode = rootNode;
			this.searchSymbol = searchSymbol;
		}

		@Override
		public void run(TaskMonitor monitor) throws CancelledException {
			try {
				monitor.setMessage("Searching for " + searchSymbol.getName());
				GTreeNode node = rootNode.findSymbolNode(searchSymbol, true, monitor);
				if (node != null) {
					tree.setSelectedNode(node);
				}
			}
			catch (DomainObjectException doe) {
				// We have seen this happen if this task is searching for symbols and the program is
				// closed.   The code has been updated to cancel the tree work as the program is 
				// being closed.  We are keeping this here to guard against another unseen path into
				// this type of exception.
				Throwable cause = doe.getCause();
				if (!(cause instanceof ClosedException)) {
					throw doe;
				}
			}
		}
	}

	private abstract class AbstractSymbolUpdateTask extends GTreeTask {

		protected final Symbol symbol;

		AbstractSymbolUpdateTask(GTree tree, Symbol symbol) {
			super(tree);
			this.symbol = symbol;
		}

		abstract void doRun(TaskMonitor monitor) throws CancelledException;

		@Override
		public void run(TaskMonitor monitor) throws CancelledException {
			doRun(monitor);
		}

		@Override
		public String toString() {
			return getClass().getSimpleName() + " " + symbol;
		}
	}

	private class SymbolAddedTask extends AbstractSymbolUpdateTask {

		SymbolAddedTask(GTree tree, Symbol symbol) {
			super(tree, symbol);
		}

		@Override
		void doRun(TaskMonitor monitor) throws CancelledException {

			SymbolTreeRootNode rootNode = (SymbolTreeRootNode) tree.getModelRoot();

			// the symbol may have been deleted while we are processing bulk changes
			if (!symbol.isDeleted()) {
				GTreeNode newNode = rootNode.symbolAdded(symbol, monitor);
				tree.refilterLater(newNode);
			}
		}
	}

	private class SymbolChangedTask extends AbstractSymbolUpdateTask {

		private String oldName;

		SymbolChangedTask(GTree tree, Symbol symbol, String oldName) {
			super(tree, symbol);
			this.oldName = oldName;
		}

		@Override
		void doRun(TaskMonitor monitor) throws CancelledException {

			SymbolTreeRootNode root = (SymbolTreeRootNode) tree.getModelRoot();
			root.symbolRemoved(symbol, oldName, monitor);

			// the symbol may have been deleted while we are processing bulk changes
			if (!symbol.isDeleted()) {
				SymbolNode newNode = root.symbolAdded(symbol, monitor);
				tree.refilterLater(newNode);
			}
		}
	}

	private class SymbolScopeChangedTask extends AbstractSymbolUpdateTask {

		private Namespace oldNamespace;

		SymbolScopeChangedTask(GTree tree, Symbol symbol, Namespace oldNamespace) {
			super(tree, symbol);
			this.oldNamespace = oldNamespace;
		}

		@Override
		void doRun(TaskMonitor monitor) throws CancelledException {

			SymbolTreeRootNode root = (SymbolTreeRootNode) tree.getModelRoot();
			root.symbolRemoved(symbol, oldNamespace, monitor);

			// the symbol may have been deleted while we are processing bulk changes
			if (!symbol.isDeleted()) {
				SymbolNode newNode = root.symbolAdded(symbol, monitor);
				tree.refilterLater(newNode);
			}
		}
	}

	private class SymbolRemovedTask extends AbstractSymbolUpdateTask {

		SymbolRemovedTask(GTree tree, Symbol symbol) {
			super(tree, symbol);
		}

		@Override
		void doRun(TaskMonitor monitor) throws CancelledException {
			SymbolTreeRootNode root = (SymbolTreeRootNode) tree.getModelRoot();
			root.symbolRemoved(symbol, symbol.getName(), monitor);

			// Note: turned this off; less tree flashing seems worth having a parent node still in
			// the tree that doesn't belong
			// tree.refilterLater();
		}
	}

	private class BulkWorkTask extends GTreeBulkTask {

		// somewhat arbitrary limit to individual tasks... too many, then reload the tree
		private static final int MAX_TASK_COUNT = 1000;

		private List<AbstractSymbolUpdateTask> tasks;

		BulkWorkTask(GTree gTree, List<AbstractSymbolUpdateTask> tasks) {
			super(gTree);
			this.tasks = tasks;
		}

		@Override
		public void runBulk(TaskMonitor monitor) throws CancelledException {

			if (tasks.size() > MAX_TASK_COUNT) {
				Swing.runLater(() -> reloadTree());
				return;
			}

			GTreeState state = tree.getTreeState();
			for (AbstractSymbolUpdateTask task : tasks) {
				monitor.checkCancelled();
				task.run(monitor);
			}

			GTreeRestoreTreeStateTask task = new GTreeRestoreTreeStateTask(tree, state);
			task.run(monitor);
		}
	}

}
