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
package ghidra.app.util.bin.format.dwarf;

import static ghidra.app.util.bin.format.dwarf.DWARFTag.*;
import static ghidra.app.util.bin.format.dwarf.attribs.DWARFAttributeId.*;

import java.io.IOException;
import java.util.*;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

import ghidra.app.cmd.label.SetLabelPrimaryCmd;
import ghidra.app.util.bin.format.dwarf.expression.DWARFExpressionEvaluator;
import ghidra.app.util.bin.format.dwarf.expression.DWARFExpressionException;
import ghidra.app.util.bin.format.dwarf.funcfixup.DWARFFunctionFixup;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.symbol.*;
import ghidra.util.Msg;
import ghidra.util.exception.*;
import ghidra.util.task.TaskMonitor;

/**
 * Represents a function that was read from DWARF information.
 */
public class DWARFFunction {
	public enum CommitMode { SKIP, FORMAL, STORAGE, NO_PARAMS }

	public DIEAggregate diea;
	public DWARFName name;
	public Namespace namespace;
	private DWARFRangeList dwarfBody;
	public Address address;
	public Function function;	// ghidra function

	public DWARFLocation funcEntryFrameBaseLoc;
	private DWARFStackValueReader wildcardStackValues;
	private final Map<Long, DWARFStackValueReader> stackValues = new HashMap<>();

	public String callingConventionName;

	public DWARFVariable retval;
	public List<DWARFVariable> params = new ArrayList<>();
	public boolean varArg;
	public List<DWARFVariable> localVars = new ArrayList<>();
	// We keep track of local var errors here because local variables aren't added
	// to the local's list if they are problematic
	public boolean localVarErrors;
	public CommitMode signatureCommitMode = CommitMode.STORAGE;

	public boolean noReturn;
	public DWARFSourceInfo sourceInfo;
	public boolean isExternal;

	/**
	 * Create a function instance from the information found in the specified DIEA.
	 * 
	 * @param diea DW_TAG_subprogram {@link DIEAggregate}
	 * @return new {@link DWARFFunction}, or null if invalid DWARF information 
	 * @throws IOException if error accessing attribute values
	 */
	public static DWARFFunction read(DIEAggregate diea) throws IOException {
		if (diea.isDanglingDeclaration()) {
			return null;
		}
		DWARFRangeList bodyRanges = getFuncBodyRanges(diea);
		if (bodyRanges.isEmpty()) {
			return null;
		}

		DWARFProgram prog = diea.getProgram();
		DWARFDataTypeManager dwarfDTM = prog.getDwarfDTM();

		DWARFFunction dfunc = new DWARFFunction(diea, prog.getName(diea), bodyRanges);

		dfunc.namespace = dfunc.name.getParentNamespace(prog.getGhidraProgram());
		dfunc.sourceInfo = DWARFSourceInfo.create(diea);

		// Check if the function is an external function
		dfunc.isExternal = diea.getBool(DW_AT_external, false);
		dfunc.noReturn = diea.getBool(DW_AT_noreturn, false);

		// Retrieve the frame base if it exists
		DWARFRegisterMappings regMappings = prog.getRegisterMappings();
		if (regMappings.isValid() &&
			diea.getLocationList(DW_AT_frame_base) instanceof DWARFLocationList frameBaseLocs &&
			!frameBaseLocs.isEmpty()) {

			DWARFLocation frameLoc = frameBaseLocs.getLocationContaining(dfunc.getEntryPc());

			// get the framebase register, find where the frame is finally setup.
			if (frameLoc != null) {
				try {
					DWARFExpressionEvaluator evaluator =
						new DWARFExpressionEvaluator(diea.getCompilationUnit());
					if (prog.getImportOptions().isUseStaticStackFrameRegisterValue() &&
						regMappings.isValid()) {
						evaluator.setValReader(evaluator.withStaticStackRegisterValues(null,
							regMappings.getStackFrameRegisterOffset()));
					}
					evaluator.evaluate(frameLoc.getExpr());
					frameLoc.setResolvedValue(evaluator.popVarnode());
					dfunc.funcEntryFrameBaseLoc = frameLoc;
				}
				catch (DWARFExpressionException e) {
					// ignore, any location expressions that use DW_OP_fbreg will fail
					prog.getImportSummary().addProblematicDWARFExpression(e.getExpression());
				}
			}
		}

		dfunc.retval =
			DWARFVariable.fromDataType(dfunc, dwarfDTM.getDataTypeForVariable(diea.getTypeRef()));

		int paramOrdinal = 0;
		for (DIEAggregate paramDIEA : diea.getFunctionParamList()) {
			DWARFVariable param =
				DWARFVariable.readParameter(paramDIEA, dfunc, paramOrdinal++, true);
			dfunc.params.add(param);
		}
		dfunc.varArg = !diea.getChildren(DW_TAG_unspecified_parameters).isEmpty();

		return dfunc;
	}

	/**
	 * Create a prototype-only function instance from the information found in the specified DIEA.
	 * 
	 * @param diea DW_TAG_subprogram {@link DIEAggregate}
	 * @return new {@link DWARFFunction} 
	 */
	public static DWARFFunction readPrototype(DIEAggregate diea) {
		DWARFProgram prog = diea.getProgram();
		DWARFDataTypeManager dwarfDTM = prog.getDwarfDTM();

		DWARFFunction dfunc = new DWARFFunction(diea, prog.getName(diea), DWARFRangeList.EMTPY);

		dfunc.namespace = dfunc.name.getParentNamespace(prog.getGhidraProgram());
		dfunc.sourceInfo = DWARFSourceInfo.create(diea);

		// Check if the function is an external function
		dfunc.isExternal = diea.getBool(DW_AT_external, false);
		dfunc.noReturn = diea.getBool(DW_AT_noreturn, false);

		dfunc.retval =
			DWARFVariable.fromDataType(dfunc, dwarfDTM.getDataTypeForVariable(diea.getTypeRef()));

		int paramOrdinal = 0;
		for (DIEAggregate paramDIEA : diea.getFunctionParamList()) {
			DWARFVariable param =
				DWARFVariable.readParameter(paramDIEA, dfunc, paramOrdinal++, false);
			dfunc.params.add(param);
		}
		dfunc.varArg = !diea.getChildren(DW_TAG_unspecified_parameters).isEmpty();

		return dfunc;
	}

	private DWARFFunction(DIEAggregate diea, DWARFName dni, DWARFRangeList dwarfBody) {
		this.diea = diea;
		this.name = dni;
		this.dwarfBody = dwarfBody;
		this.address = !dwarfBody.isEmpty()
				? diea.getProgram().getCodeAddress(dwarfBody.getFirstAddress())
				: null;
	}

	public DWARFProgram getProgram() {
		return diea.getProgram();
	}

	DWARFStackValueReader getStackValueReader(long lexicalOffset, boolean wildcard) {
		if (wildcard) {
			if (wildcardStackValues == null) {
				wildcardStackValues = new DWARFStackValueReader(this, 0, true);
			}
			return wildcardStackValues;
		}
		return stackValues.computeIfAbsent(lexicalOffset,
			offset -> new DWARFStackValueReader(this, offset, false));
	}

	public String getDescriptiveName() {
		return "%s@%s".formatted(name.getName(), address);
	}

	public DWARFRangeList getRangeList() {
		return dwarfBody;
	}

	public String getCallingConventionName() {
		return callingConventionName;
	}

	public AddressSetView getBody() {
		DWARFProgram dprog = getProgram();
		AddressSet result = new AddressSet();
		for (DWARFRange drange : dwarfBody.ranges()) {
			if (drange.isEmpty()) {
				continue;
			}
			Address start = dprog.getCodeAddress(drange.getFrom());
			Address end = dprog.getCodeAddress(drange.getTo() - 1);
			result.add(new AddressRangeImpl(start, end));
		}
		return result;
	}

	public long getEntryPc() {
		return dwarfBody.getFirstAddress();
	}

	/**
	 * Returns the DWARFVariable that starts at the specified stack offset.
	 * 
	 * @param offset stack offset
	 * @return local variable that starts at offset, or null if not present
	 */
	public DWARFVariable getLocalVarByOffset(long offset) {
		for (DWARFVariable localVar : localVars) {
			if (localVar.isStackStorage() && localVar.getStackOffset() == offset) {
				return localVar;
			}
		}
		return null;
	}

	/**
	 * Returns true if the specified stack offset is within the function's local variable
	 * storage area.
	 * 
	 * @param offset stack offset to test
	 * @return true if stack offset is within this function's local variable area
	 */
	public boolean isInLocalVarStorageArea(long offset) {
		boolean paramsHavePositiveOffset = diea.getProgram().stackGrowsNegative();
		return (paramsHavePositiveOffset && offset < 0) ||
			(!paramsHavePositiveOffset && offset >= 0);
	}

	public boolean hasConflictWithParamStorage(DWARFVariable dvar) throws InvalidInputException {
		if (dvar.lexicalOffset != 0) {
			return false;
		}
		VariableStorage storage = dvar.getVariableStorage();
		for (DWARFVariable param : params) {
			VariableStorage paramStorage = param.getVariableStorage();
			if (paramStorage.intersects(storage)) {
				return true;
			}
		}
		return false;
	}

	public boolean hasConflictWithExistingLocalVariableStorage(DWARFVariable dvar)
			throws InvalidInputException {
		VariableStorage newVarStorage = dvar.getVariableStorage();
		for (Variable existingVar : function.getAllVariables()) {
			if (existingVar.getFirstUseOffset() == dvar.lexicalOffset &&
				existingVar.getVariableStorage().intersects(newVarStorage)) {
				if ((existingVar instanceof LocalVariable) &&
					Undefined.isUndefined(existingVar.getDataType())) {
					continue;
				}
				return true;
			}
		}
		return false;
	}

	public List<String> getAllParamNames() {
		return params.stream()
				.filter(dvar -> !dvar.name.isAnon())
				.map(dvar -> dvar.name.getName())
				.collect(Collectors.toList());
	}

	public List<String> getAllLocalVariableNames() {
		return localVars.stream()
				.filter(dvar -> !dvar.name.isAnon())
				.map(dvar -> dvar.name.getName())
				.collect(Collectors.toList());
	}

	public List<String> getExistingLocalVariableNames() {
		return Arrays.stream(function.getLocalVariables())
				.filter(var -> var.getName() != null && !Undefined.isUndefined(var.getDataType()))
				.map(var -> var.getName())
				.collect(Collectors.toList());
	}

	public List<String> getNonParamSymbolNames() {
		SymbolIterator symbols = function.getProgram().getSymbolTable().getSymbols(function);
		return StreamSupport.stream(symbols.spliterator(), false)
				.filter(symbol -> symbol.getSymbolType() != SymbolType.PARAMETER)
				.map(Symbol::getName)
				.collect(Collectors.toList());
	}

	/**
	 * Returns this function's parameters as a list of {@link Parameter} instances.
	 * 
	 * @param includeStorageDetail boolean flag, if true storage information will be included, if
	 * false, VariableStorage.UNASSIGNED_STORAGE will be used
	 * @return list of Parameters
	 * @throws InvalidInputException if bad information in param storage
	 */
	public List<Parameter> getParameters(boolean includeStorageDetail)
			throws InvalidInputException {
		List<Parameter> result = new ArrayList<>();
		for (DWARFVariable dvar : params) {
			result.add(dvar.asParameter(includeStorageDetail));
		}
		return result;
	}

	/**
	 * Returns the parameters of this function as {@link ParameterDefinition}s.
	 * 
	 * @return array of {@link ParameterDefinition}s
	 */
	public ParameterDefinition[] getParameterDefinitions() {
		return params.stream()
				.map(dvar -> new ParameterDefinitionImpl(dvar.name.getName(), dvar.type, null))
				.toArray(ParameterDefinition[]::new);
	}

	public void commitLocalVariable(DWARFVariable dvar) {

		VariableStorage varStorage = null;
		try {
			varStorage = dvar.getVariableStorage();
			if (hasConflictWithParamStorage(dvar)) {
				getProgram().logWarningAt(function.getEntryPoint(), function.getName(),
					"Local variable %s[%s] conflicts with parameter, skipped."
							.formatted(dvar.getDeclInfoString(), varStorage));
				return;
			}

			if (hasConflictWithExistingLocalVariableStorage(dvar)) {
				getProgram().logWarningAt(function.getEntryPoint().add(dvar.lexicalOffset),
					function.getName(), "Local omitted variable %s[%s] scope starts here"
							.formatted(dvar.getDeclInfoString(), varStorage));
				return;
			}

			NameDeduper nameDeduper = new NameDeduper();
			nameDeduper.addReservedNames(getAllLocalVariableNames());
			nameDeduper.addUsedNames(getAllParamNames());
			nameDeduper.addUsedNames(getExistingLocalVariableNames());

			Variable var = dvar.asLocalVariable();
			String origName = var.getName();
			String newName = nameDeduper.getUniqueName(origName);
			if (newName != null) {
				try {
					var.setName(newName, null);
				}
				catch (DuplicateNameException | InvalidInputException e) {
					// can't happen
				}
				var.setComment("Original name: " + origName);
			}

			VariableUtilities.checkVariableConflict(function, var, varStorage, true);
			function.addLocalVariable(var, SourceType.IMPORTED);
		}
		catch (InvalidInputException | DuplicateNameException | IllegalArgumentException e) {
			getProgram()
					.logWarningAt(function.getEntryPoint().add(dvar.lexicalOffset),
						function.getName(),
				"Local omitted variable %s[%s] scope starts here".formatted(
					dvar.getDeclInfoString(),
							varStorage != null ? varStorage.toString() : "UNKNOWN"));
		}
	}

	public boolean syncWithExistingGhidraFunction(boolean createIfMissing) {
		try {
			Program currentProgram = getProgram().getGhidraProgram();
			if (!currentProgram.getMemory().getExecuteSet().contains(address)) {
				// NOTE: if func's DIE specifies a lowpc == 0, the calculated address will be
				// the program's imagebase.  This typically can only be valid in .o files.
				// If this binary is not a .o, and doesn't have executable segment at '0'
				// (or where ever the binary was imported at), then the addr = 0 is probably
				// just bad data that the toolchain put into the dwarf info.
				return false; // dwarf function address info is probably bogus   
			}
			function = currentProgram.getListing().getFunctionAt(address);
			if (function != null) {
				if (function.hasNoReturn() && !noReturn) {
					// preserve the noReturn flag if set by earlier analyzer
					noReturn = true;
				}
			}

			if (!createIfMissing && function == null) {
				return false;
			}

			// create a new symbol if one does not exist (symbol table will figure this out)
			SymbolTable symbolTable = currentProgram.getSymbolTable();
			symbolTable.createLabel(address, name.getName(), namespace, SourceType.IMPORTED);

			// force new label to become primary (if already a function it will become function name)
			SetLabelPrimaryCmd cmd = new SetLabelPrimaryCmd(address, name.getName(), namespace);
			cmd.applyTo(currentProgram);

			if (isExternal) {
				currentProgram.getSymbolTable().addExternalEntryPoint(address);
			}
			else {
				currentProgram.getSymbolTable().removeExternalEntryPoint(address);
			}

			function = currentProgram.getListing().getFunctionAt(address);
			if (function == null) {

				// TODO: If not contained within program memory should they be considered external?
				if (!currentProgram.getMemory()
						.getLoadedAndInitializedAddressSet()
						.contains(address)) {
					Msg.warn(this,
						"DWARF: unable to create function not contained within loaded memory: %s@%s"
								.formatted(name, address));
					return false;
				}

				if (currentProgram.getListing().getDefinedDataAt(address) != null) {
					getProgram().logWarningAt(address, name.getName(),
						"DWARF: unable to create function at location that is marked as data: %s"
								.formatted(name.getName()));
					return false;
				}

				// create 1-byte function if one does not exist - primary label will become function names
				function = currentProgram.getFunctionManager()
						.createFunction(null, address, new AddressSet(address),
							SourceType.IMPORTED);
			}

			return true;
		}
		catch (OverlappingFunctionException e) {
			throw new AssertException(e);
		}
		catch (InvalidInputException e) {
			Msg.error(this, "Failed to create function " + namespace + "/" + name.getName() + ": " +
				e.getMessage());
		}
		return false;
	}

	public void runFixups(TaskMonitor monitor) {
		// Run all the DWARFFunctionFixup instances
		for (DWARFFunctionFixup fixup : getProgram().getFunctionFixups(monitor)) {
			try {
				fixup.fixupDWARFFunction(this, monitor);
			}
			catch (DWARFException e) {
				signatureCommitMode = CommitMode.SKIP;
			}
			if (signatureCommitMode == CommitMode.SKIP) {
				break;
			}
		}
	}

	public void updateFunctionSignature() {
		try {
			if (signatureCommitMode != CommitMode.NO_PARAMS) {
				boolean includeStorageDetail = signatureCommitMode == CommitMode.STORAGE;
				FunctionUpdateType functionUpdateType = includeStorageDetail
						? FunctionUpdateType.CUSTOM_STORAGE
						: FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS;

				Parameter returnVar = retval.asReturnParameter(includeStorageDetail);
				List<Parameter> parameters = getParameters(includeStorageDetail);

				if (includeStorageDetail && !retval.isZeroByte() && retval.isMissingStorage()) {
					// TODO: this logic is faulty and borks the auto _return_storage_ptr_ when present
					// Update return value in a separate step as its storage isn't typically specified
					// in dwarf info.
					// This will allow automagical storage assignment for return value by ghidra.
					function.updateFunction(callingConventionName, returnVar, List.of(),
						FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.IMPORTED);
					returnVar = null; // don't update it in the second call to updateFunction()
				}

				function.updateFunction(callingConventionName, returnVar, parameters,
					functionUpdateType, true, SourceType.IMPORTED);
				function.setVarArgs(varArg);
			}
			else {
				// omit setting SourceType to allow other analyzers to provide param info
				function.setCallingConvention(callingConventionName);
			}
			function.setNoReturn(noReturn);
		}
		catch (InvalidInputException | IllegalArgumentException | DuplicateNameException e) {
			Msg.error(this, "Error updating function %s@%s with params: %s".formatted(
				function.getName(), function.getEntryPoint().toString(), e.getMessage()));
			Msg.error(this, "DIE info: " + diea.toString());
		}
	}

	/**
	 * Returns a {@link FunctionDefinition} that reflects this function's information.
	 *  
	 * @param includeCC boolean flag, if true the returned funcdef will include calling convention 
	 * @return {@link FunctionDefinition} that reflects this function's information
	 */
	public FunctionDefinition asFunctionDefinition(boolean includeCC) {
		ProgramBasedDataTypeManager dtm = getProgram().getGhidraProgram().getDataTypeManager();

		FunctionDefinitionDataType funcDef =
			new FunctionDefinitionDataType(name.getParentCP(), name.getName(), dtm);
		funcDef.setReturnType(retval.type);
		funcDef.setNoReturn(noReturn);
		funcDef.setArguments(getParameterDefinitions());
		if (varArg) {
			funcDef.setVarArgs(true);
		}
		if (getProgram().getImportOptions().isOutputSourceLocationInfo() && sourceInfo != null) {
			funcDef.setComment(sourceInfo.getDescriptionStr());
		}
		if (includeCC && callingConventionName != null) {
			try {
				funcDef.setCallingConvention(callingConventionName);
			}
			catch (InvalidInputException e) {
				Msg.warn(this, "Unable to set calling convention name to %s for function def: %s"
						.formatted(callingConventionName, funcDef));
			}
		}

		return funcDef;
	}

	/**
	 * Modify this instance using information from the other prototype function definition.
	 * 
	 * @param protoFunc function information found in a prototype decl
	 */
	public void setInfoFromPrototypeFunc(DWARFFunction protoFunc) {
		isExternal = protoFunc.isExternal;
		noReturn = protoFunc.noReturn;
		retval = protoFunc.retval;
		params = List.copyOf(protoFunc.params);
		varArg = protoFunc.varArg;
	}

	/**
	 * {@return boolean true if this function's signature lacks param and return info, false if
	 * it has some info.  This is slightly different than #hasNoSignatureInformation(DIEAggregate)}
	 */
	public boolean isBlankSignature() {
		return params.isEmpty() && !varArg && retval.isVoidType();
	}

	@Override
	public String toString() {
		return String.format(
			"DWARFFunction [name=%s, address=%s, sourceInfo=%s, retval=%s, params=%s, function=%s, diea=%s, signatureCommitMode=%s]",
			name, address, sourceInfo, retval, params, function, diea, signatureCommitMode);
	}

	//---------------------------------------------------------------------------------------------

	/**
	 * {@return true if the specified DIE is a prototype func definition, otherwise false}
	 * 
	 * @param diea {@link DIEAggregate} for a subprogram (ie. function)
	 */
	public static boolean isPrototypeFuncdecl(DIEAggregate diea) {
		return diea.getTag() == DW_TAG_subprogram && diea.isDanglingDeclaration();
	}

	/**
	 * Detects when the raw DIE info indicate that no signature information is present: 
	 * no formal parameters, no DW_AT_prototyped flag, and a DW_TAG_unspecified_type return type
	 * (or no return type at all).
	 * <p>
	 * Assemblers emit this shape for functions defined in assembly source (e.g. gas
	 * with --gdwarf only records name, address range and an unspecified return type),
	 * where the parameters and return value are genuinely unknown rather than absent.
	 * 
	 * @param diea {@link DIEAggregate} of a func 
	 * @return true if the DIE asserts nothing about the function's signature
	 */
	public static boolean hasNoSignatureInformation(DIEAggregate diea) {
		DIEAggregate typeRef = diea.getTypeRef();
		return diea.getFunctionParamList().isEmpty() // no params
			&& diea.getChildren(DW_TAG_unspecified_parameters).isEmpty() // not varargs
			&& !diea.getBool(DW_AT_prototyped, false) // not prototyped
			&& (typeRef == null // completely missing a return type value 
				|| typeRef.getTag() == DW_TAG_unspecified_type); // or an unspecified type
	}

	public static AddressRange getFuncBody(DIEAggregate diea, boolean flattenDisjoint)
			throws IOException {
		// TODO: dw_at_entry_pc is also sometimes available, typically in things like inlined_subroutines
		DWARFProgram dprog = diea.getProgram();
		DWARFRangeList bodyRangeList = getFuncBodyRanges(diea);
		if (bodyRangeList.isEmpty()) {
			return null;
		}
		DWARFRange bodyRange =
			flattenDisjoint ? bodyRangeList.getFlattenedRange() : bodyRangeList.getFirst();
		return dprog.getAddressRange(bodyRange, true);
	}

	public static DWARFRangeList getFuncBodyRanges(DIEAggregate diea) throws IOException {
		DWARFRange body = diea.getPCRange();
		if (!body.isEmpty()) {
			return new DWARFRangeList(body);
		}
		if (diea.hasAttribute(DW_AT_ranges)) {
			return diea.getRangeList(DW_AT_ranges);
		}
		return DWARFRangeList.EMTPY;
	}

}
