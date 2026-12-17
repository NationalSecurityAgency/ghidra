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
package ghidra.program.database.function;

import java.util.*;

import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Lock;
import ghidra.util.Lock.Closeable;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;

/**
 * Function stack frame.
 * <p>
 * Program stack frame may contain compound variables which have a stack component
 */
class FunctionStackFrame implements StackFrame {

	private Lock lock;

	private FunctionDB function;
	private boolean stackGrowsNegative;

	// Note: These fields are used by read locks and are initialized lazily. This requires the use 
	// of volatile to ensure thread visibility.
	private volatile Variable[] variables;
	private volatile boolean invalid = true;

	/**
	 * Construct a function stack frame.
	 * @param function the function
	 */
	FunctionStackFrame(FunctionDB function) {
		this.function = function;
		stackGrowsNegative = function.getProgram().getCompilerSpec().stackGrowsNegative();
		lock = function.getFunctionManager().lock;
	}

	private boolean checkIsValid() {
		if (function.isDeleted()) {
			return false;
		}

		if (invalid) {
			Variable[] newVariables =
				function.getVariables(VariableFilter.COMPOUND_STACK_VARIABLE_FILTER);
			Arrays.sort(newVariables, StackVariableComparator.get());
			variables = newVariables;
			invalid = false;
		}
		return true;
	}

	private void checkDeleted() {
		if (!checkIsValid()) {
			throw new ConcurrentModificationException("Object has been deleted.");
		}
	}

	void setInvalid() {
		invalid = true;
	}

	@Override
	public Function getFunction() {
		return function;
	}

	@Override
	public Variable createVariable(String name, int offset, DataType dataType, SourceType source)
			throws DuplicateNameException, InvalidInputException {

		// WARNING! Stack parameters will be created even if calling convention
		// does not specify stack inputs

		try (Closeable _ = lock.write()) {
			checkDeleted();
			if (dataType != null) {
				dataType = dataType.clone(function.getProgram().getDataTypeManager());
			}
			Variable var = new LocalVariableImpl(name, dataType, offset, function.getProgram());
			if (isParameterOffset(offset)) {

				// Determine ordinal insertion point
				int ordinal = function.getParameterCount();
				Parameter[] params = getParameters();
				if (stackGrowsNegative) {
					for (int i = params.length - 1; i >= 0; i--) {
						if (offset <= params[i].getLastStorageVarnode().getOffset()) {
							ordinal = params[i].getOrdinal();
						}
					}
				}
				else {
					for (Parameter param : params) {
						if (offset >= param.getLastStorageVarnode().getOffset()) {
							ordinal = param.getOrdinal();
						}
					}
				}
				var = function.insertParameter(ordinal, var, source);
			}
			else {
				var = function.addLocalVariable(var, source);
			}

			if ((var instanceof Parameter) && !function.hasCustomVariableStorage() &&
				(!var.isStackVariable() || var.getStackOffset() != offset)) {
				// Note: setting custom storage here may lock in bad stack offsets created when 
				//   FunctionDB dynamically re-shuffles storage to satisfy the insertParameter call 
				//   above. the setDataType method below only fixes 1 variable
				function.setCustomVariableStorage(true);
				VariableStorage storage =
					new VariableStorage(function.getProgram(), offset, var.getLength());
				var.setDataType(var.getDataType(), storage, true, source);
			}

			return var;
		}
	}

	@Override
	public Variable[] getStackVariables() {
		try (Closeable _ = lock.read()) {
			checkIsValid();
			Variable[] temp = new Variable[variables.length];
			System.arraycopy(variables, 0, temp, 0, variables.length);
			return temp;
		}
	}

	@Override
	public Variable[] getLocals() {
		try (Closeable _ = lock.read()) {
			checkIsValid();
			ArrayList<Variable> list = new ArrayList<Variable>();
			for (Variable variable : variables) {
				if (!(variable instanceof Parameter)) {
					list.add(variable);
				}
			}
			Variable[] vars = new Variable[list.size()];
			return list.toArray(vars);
		}
	}

	@Override
	public Parameter[] getParameters() {
		try (Closeable _ = lock.read()) {
			checkIsValid();
			ArrayList<Parameter> list = new ArrayList<Parameter>();
			for (Variable variable : variables) {
				if (variable instanceof Parameter) {
					list.add((Parameter) variable);
				}
			}
			Parameter[] vars = new Parameter[list.size()];
			return list.toArray(vars);
		}
	}

	@Override
	public int getFrameSize() {
		try (Closeable _ = lock.read()) {
			return getParameterSize() + getLocalSize();
		}
	}

	@Override
	public int getLocalSize() {
		try (Closeable _ = lock.read()) {
			checkIsValid();

			int baseOffset = 0;
			Integer base = VariableUtilities.getBaseStackParamOffset(function);
			if (base != null) {
				baseOffset = (int) base.longValue();
			}

			// Negative growth
			if (stackGrowsNegative) {
				if (variables.length != 0 && !(variables[0] instanceof Parameter)) {
					int offset = (int) variables[0].getLastStorageVarnode().getOffset();
					if (offset > 0) {
						offset = 0;
					}
					return baseOffset - offset;
				}
				return baseOffset;
			}

			// Positive growth
			int index = variables.length - 1;
			if (index < 0) {
				return -baseOffset;
			}
			if (!(variables[index] instanceof Parameter)) {
				Varnode stackVarnode = variables[index].getLastStorageVarnode();
				int len = stackVarnode.getSize();
				int offset = (int) stackVarnode.getOffset();
				if (offset < 0) {
					offset = 0;
				}
				return offset - baseOffset + len;
			}
			return -baseOffset;
		}
	}

	@Override
	public boolean growsNegative() {
		return stackGrowsNegative;
	}

	@Override
	public void setLocalSize(int size) {
		// Note: jas no real affect
		function.setLocalSize(size);
	}

	@Override
	public int getParameterSize() {
		try (Closeable _ = lock.read()) {
			checkIsValid();

			// NOTE: This logic is sensitive to the existence of Local variables at the incorrect
			// stack offset placed before parameters.  This can occur when adjustments are made to
			// the prototype model's stack pentry specification.  Unfortunately, the distinction
			// between a parameter and a local is locked-in at the time of creation due to the
			// use of distinct symbol types.

			int baseOffset = 0;
			Integer base = VariableUtilities.getBaseStackParamOffset(function);
			if (base != null) {
				baseOffset = (int) base.longValue();
			}

			// Negative growth
			if (stackGrowsNegative) {
				int index = variables.length - 1;
				if (index < 0) {
					return 0;
				}
				if (variables[index] instanceof Parameter) {
					Varnode stackVarnode = variables[index].getLastStorageVarnode();
					int len = stackVarnode.getSize();
					int stackOffset = (int) stackVarnode.getOffset();
					return stackOffset - baseOffset + len;
				}
				return 0;
			}

			// Positive growth
			if (variables.length != 0 && (variables[0] instanceof Parameter)) {
				int stackOffset = (int) variables[0].getLastStorageVarnode().getOffset();
				return baseOffset - stackOffset;
			}
			return 0;
		}
	}

	/**
	 * @return the number of parameters which occupy stack storage
	 */
	int getParameterCount() {
		try (Closeable _ = lock.read()) {
			checkIsValid();
			int cnt = 0;
			for (Variable variable : variables) {
				if (variable instanceof Parameter) {
					++cnt;
				}
			}
			return cnt;
		}
	}

	@Override
	public void clearVariable(int offset) {

		// WARNING! removing Stack parameters from the stack frame will enable custom storage

		try (Closeable _ = lock.write()) {
			checkDeleted();
			Variable var = getVariableContaining(offset);
			if (var != null) {
				if (!function.hasCustomVariableStorage()) {
					function.setCustomVariableStorage(true);
				}
				function.removeVariable(var);
			}
		}
	}

	@Override
	public int getParameterOffset() {
		Integer baseOffset = VariableUtilities.getBaseStackParamOffset(function);
		return baseOffset != null ? (int) baseOffset.longValue() : UNKNOWN_PARAM_OFFSET;
	}

	@Override
	public int getReturnAddressOffset() {
		return function.getReturnAddressOffset();
	}

	@Override
	public void setReturnAddressOffset(int offset) {
		function.setReturnAddressOffset(offset);
	}

	@Override
	public Variable getVariableContaining(int offset) {
		try (Closeable _ = lock.read()) {
			checkIsValid();
			Object key = Integer.valueOf(offset);
			int index = Arrays.binarySearch(variables, key, StackVariableComparator.get());
			if (index >= 0) {
				return variables[index];
			}
			index = -index - 1;
			index = index - 1;
			if (index < 0) {
				return null;
			}
			Variable var = variables[index];
			Varnode stackVarnode = var.getLastStorageVarnode();
			int stackOffset = (int) stackVarnode.getOffset();
			if ((stackOffset + stackVarnode.getSize()) > offset) {
				return var;
			}
			return null;
		}
	}

	@Override
	public boolean isParameterOffset(int offset) {
		// If we have conventions, try to figure out where the parameters do start
		//   if no conventions or stack parameter defs, assume 0
		//
		Integer baseOffset = VariableUtilities.getBaseStackParamOffset(function);

		// if there is no offset, then input is not passed on the stack
		if (baseOffset == null) {
			return false;
		}
		return (stackGrowsNegative && offset >= baseOffset) ||
			(!stackGrowsNegative && offset < baseOffset);
	}

	/**
	 * Returns whether some other stack frame is "equivalent to" this one.
	 * The stack frame is considered equal to another even if they are each
	 * part of a different function.
	 */
	@Override
	public boolean equals(Object obj) {
		checkIsValid();

		if (obj == null) {
			return false;
		}
		if (obj == this) {
			return true;
		}
		if (getClass() != obj.getClass()) {
			return false;
		}

		FunctionStackFrame other = (FunctionStackFrame) obj;
		if ((this.variables.length != other.variables.length) ||
			(this.getLocalSize() != other.getLocalSize()) ||
			(this.getParameterOffset() != other.getParameterOffset()) ||
			(this.getReturnAddressOffset() != other.getReturnAddressOffset())) {
			return false;
		}

		for (int i = 0; i < variables.length; i++) {
			if (!variables[i].equals(other.variables[i])) {
				return false;
			}
		}
		return true;
	}

	@Override
	public int hashCode() {
		throw new UnsupportedOperationException(
			"Unstable equals() implemention; hashing unsupported");
	}
}
