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
package ghidra.program.database.symbol;

import db.DBRecord;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.Lock.Closeable;

/**
 * Symbol class for namespaces.
 */
public class NamespaceSymbol extends SymbolDB {

	// Note: this field is used by read locks and is initialized lazily. This requires the use of
	// volatile to ensure thread visibility.
	private volatile NamespaceDB namespace;

	/**
	 * Construct a new namespace symbol
	 * @param mgr the symbol manager.
	 * @param record the record for this symbol.
	 */
	NamespaceSymbol(SymbolManager mgr, DBRecord record) {
		super(mgr, Address.NO_ADDRESS, record, record.getKey());
	}

	@Override
	public boolean isPrimary() {
		return true;
	}

	@Override
	public boolean isExternal() {
		return false;
	}

	@Override
	public SymbolType getSymbolType() {
		return SymbolType.NAMESPACE;
	}

	@Override
	public Namespace getObject() {
		try (Closeable _ = lock.read()) {
			if (!refreshIfNeeded()) {
				return null;
			}
			if (namespace == null) {
				namespace = new NamespaceDB(this, symbolMgr.getProgram().getNamespaceManager());
			}
			return namespace;
		}
	}

	@Override
	public boolean isValidParent(Namespace parent) {
		// TODO: Not sure what other constraints should be placed on namespace movement
		return super.isValidParent(parent) && SymbolType.NAMESPACE
				.isValidParent(symbolMgr.getProgram(), parent, address);
	}
}
