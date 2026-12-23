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
package ghidra.app.decompiler.component;

import static ghidra.framework.model.DomainObjectEvent.*;
import static ghidra.program.util.ProgramEvent.*;

import java.util.HashSet;
import java.util.Set;

import ghidra.framework.model.*;
import ghidra.program.database.SpecExtension;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.util.*;
import ghidra.program.util.FunctionChangeRecord.FunctionChangeType;
import ghidra.util.UndefinedFunction;
import ghidra.util.task.SwingUpdateManager;

/**
 * Listener of {@link Program} events for decompiler panels. Program events are buffered using 
 * a {@link SwingUpdateManager} before triggering a new decompile process.
 */
public class DecompilerProgramListener implements DomainObjectListener {

	private static final Set<EventType> IGNORED_EVENTS = Set.of(SAVED, FILE_CHANGED, RENAMED,
		CLOSED, BOOKMARK_TYPE_ADDED, BOOKMARK_TYPE_REMOVED, BOOKMARK_ADDED, BOOKMARK_REMOVED,
		BOOKMARK_CHANGED, PROGRAM_TREE_CREATED, PROGRAM_TREE_REMOVED, PROGRAM_TREE_RENAMED,
		GROUP_ADDED, GROUP_REMOVED, GROUP_RENAMED, GROUP_COMMENT_CHANGED, GROUP_ALIAS_CHANGED,
		GROUP_REPARENTED, MODULE_REORDERED, FRAGMENT_MOVED, FRAGMENT_CHANGED,
		FUNCTION_TAG_CREATED, FUNCTION_TAG_CHANGED, FUNCTION_TAG_DELETED, FUNCTION_TAG_APPLIED,
		FUNCTION_TAG_UNAPPLIED, EXTERNAL_ENTRY_ADDED, EXTERNAL_ENTRY_REMOVED, SOURCE_FILE_ADDED,
		SOURCE_FILE_REMOVED, SOURCE_MAP_CHANGED, DATA_TYPE_CATEGORY_ADDED,
		DATA_TYPE_CATEGORY_REMOVED, DATA_TYPE_CATEGORY_RENAMED, DATA_TYPE_CATEGORY_MOVED,
		DATA_TYPE_ADDED, SOURCE_ARCHIVE_ADDED, SOURCE_ARCHIVE_CHANGED);

	private static final Set<EventType> SYMBOL_EVENTS = Set.of(SYMBOL_ADDED, SYMBOL_REMOVED,
		SYMBOL_RENAMED, SYMBOL_DATA_CHANGED, SYMBOL_ADDRESS_CHANGED, SYMBOL_SOURCE_CHANGED,
		SYMBOL_PRIMARY_STATE_CHANGED, SYMBOL_ANCHOR_FLAG_CHANGED);

	private DecompilerController controller;
	private SwingUpdateManager updater;

	/**
	 * Construct a listener with a callback to be called when a decompile should occur. Program
	 * events are buffered using SwingUpdateManager before the callback is called.
	 * @param controller the DecompilerController
	 * @param callback the callback for when the decompile should be refreshed.
	 */
	public DecompilerProgramListener(DecompilerController controller, Runnable callback) {
		this(controller, new SwingUpdateManager(500, 5000, callback));
	}

	/**
	 * Construct a listener with a SwingUpdateManger that should be kicked for every
	 * program change.
	 * @param controller the DecompilerController
	 * @param updater A SwingUpdateManger to be kicked as program events are received which will
	 * eventually trigger a decompile refresh.
	 */
	public DecompilerProgramListener(DecompilerController controller, SwingUpdateManager updater) {
		this.controller = controller;
		this.updater = updater;
	}

	@Override
	public void domainObjectChanged(DomainObjectChangedEvent ev) {
		if (needsDecompilerReset(ev)) {
			controller.resetDecompiler();
		}

		if (!(ev.getSource() instanceof Program program)) {
			controller.clearCache();
			updater.update();
			return;
		}

		Set<Function> localFunctions = collectAffectedLocalFunctions(ev, program);
		if (localFunctions == null) {
			controller.clearCacheForProgram(program);
			updater.update();
			return;
		}

		if (localFunctions.isEmpty()) {
			return;
		}

		for (Function function : localFunctions) {
			controller.clearCacheForFunction(function);
		}
		if (controller.isDecompiling() || localFunctions.contains(controller.getFunction())) {
			updater.update();
		}
	}

	private boolean needsDecompilerReset(DomainObjectChangedEvent ev) {
		if (ev.contains(MEMORY_BLOCK_ADDED, MEMORY_BLOCK_REMOVED, RESTORED)) {
			return true;
		}
		if (!ev.contains(DomainObjectEvent.PROPERTY_CHANGED)) {
			return false;
		}
		for (DomainObjectChangeRecord record : ev) {
			if (record.getEventType() == DomainObjectEvent.PROPERTY_CHANGED &&
				record.getOldValue() instanceof String value &&
				value.startsWith(SpecExtension.SPEC_EXTENSION)) {
				return true;
			}
		}
		return false;
	}

	private Set<Function> collectAffectedLocalFunctions(DomainObjectChangedEvent ev,
			Program program) {
		Set<Function> affected = new HashSet<>();
		Set<Function> localVarFunctions = new HashSet<>();
		Set<Function> unspecifiedFunctions = new HashSet<>();
		boolean hasDeletedLocalVar = false;

		for (DomainObjectChangeRecord record : ev) {
			EventType type = record.getEventType();
			if (IGNORED_EVENTS.contains(type)) {
				continue;
			}
			if (type == COMMENT_CHANGED) {
				if (!(record instanceof CommentChangeRecord ccr) || ccr.getStart() == null) {
					return null;
				}
				if (ccr.getCommentType() != CommentType.REPEATABLE) {
					Function function = getFunctionContaining(program, ccr.getStart());
					if (function != null) {
						affected.add(function);
					}
				}
				continue;
			}
			if (SYMBOL_EVENTS.contains(type)) {
				Symbol symbol = getLocalVarSymbol(record, type);
				if (symbol == null) {
					return null;
				}
				if (symbol.getParentNamespace() instanceof Function function) {
					localVarFunctions.add(function);
					affected.add(function);
				}
				else if (type == SYMBOL_REMOVED) {
					hasDeletedLocalVar = true;
				}
				else {
					return null;
				}
				continue;
			}
			if (type == FUNCTION_CHANGED) {
				Function function = getUnspecifiedChangedFunction(record);
				if (function == null) {
					return null;
				}
				unspecifiedFunctions.add(function);
				continue;
			}
			if (type == REFERENCE_ADDED || type == REFERENCE_REMOVED) {
				Function function = getLocalReferenceFunction(record, program);
				if (function == null) {
					return null;
				}
				affected.add(function);
				continue;
			}
			return null;
		}

		if (!reconcileUnspecifiedChanges(affected, localVarFunctions, unspecifiedFunctions,
			hasDeletedLocalVar)) {
			return null;
		}
		return affected;
	}

	private boolean reconcileUnspecifiedChanges(Set<Function> affected,
			Set<Function> localVarFunctions, Set<Function> unspecifiedFunctions,
			boolean hasDeletedLocalVar) {
		if (unspecifiedFunctions.isEmpty()) {
			return !hasDeletedLocalVar;
		}
		if (hasDeletedLocalVar) {
			if (unspecifiedFunctions.size() != 1) {
				return false;
			}
		}
		else if (!localVarFunctions.containsAll(unspecifiedFunctions)) {
			return false;
		}
		affected.addAll(unspecifiedFunctions);
		return true;
	}

	private Function getUnspecifiedChangedFunction(DomainObjectChangeRecord record) {
		if (record instanceof FunctionChangeRecord fcr &&
			fcr.getSpecificChangeType() == FunctionChangeType.UNSPECIFIED) {
			return fcr.getFunction();
		}
		return null;
	}

	private Function getLocalReferenceFunction(DomainObjectChangeRecord record, Program program) {
		if (!(record instanceof ProgramChangeRecord pcr) || pcr.getStart() == null) {
			return null;
		}
		if (!(pcr.getObject() instanceof Reference ref) ||
			(!ref.isRegisterReference() && !ref.isStackReference())) {
			return null;
		}
		return getFunctionContaining(program, pcr.getStart());
	}

	private Function getFunctionContaining(Program program, Address address) {
		Function function = program.getFunctionManager().getFunctionContaining(address);
		if (function != null) {
			return function;
		}
		Function current = controller.getFunction();
		if (current instanceof UndefinedFunction && current.getProgram() == program &&
			current.getBody().contains(address)) {
			return current;
		}
		return null;
	}

	private Symbol getLocalVarSymbol(DomainObjectChangeRecord record, EventType type) {
		Symbol symbol = null;
		if (type == SYMBOL_ADDED && record.getNewValue() instanceof Symbol s) {
			symbol = s;
		}
		else if (record instanceof ProgramChangeRecord pcr && pcr.getObject() instanceof Symbol s) {
			symbol = s;
		}
		return symbol != null && symbol.getSymbolType() == SymbolType.LOCAL_VAR ? symbol : null;
	}

	public void dispose() {
		updater.dispose();
	}
}
