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
package ghidra.program.model.symbol;

import static org.junit.Assert.*;

import org.junit.*;

import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;

/**
 * Pins what a rolled-back transaction must leave behind in the symbol table.
 * <p>
 * A headless script that created a symbol and then called
 * {@code program.endTransaction(id, false)} could still see the symbol when it read back. These
 * tests drive the same sequence through the Program API to decide whether that is a product
 * defect: the single-transaction case proves rollback works at all, and the nested case proves
 * the abort is deferred until the outermost transaction ends. A script's read-back happens inside
 * that outermost transaction, which is why it sees the not-yet-rolled-back state; a second script
 * run afterwards sees the symbol gone.
 */
public class SymbolTransactionRollbackTest extends AbstractGenericTest {

	private static final String LABEL_NAME = "ROLLBACK_MARKER";
	private static final String COMMITTED_NAME = "SIBLING_COMMITTED_MARKER";

	private ProgramBuilder builder;
	private ProgramDB program;

	@Before
	public void setUp() throws Exception {
		builder = new ProgramBuilder("rollback", ProgramBuilder._TOY);
		builder.createMemory("test", "0x0", 0x100);
		program = builder.getProgram();
	}

	@After
	public void tearDown() {
		builder.dispose();
	}

	@Test
	public void testLabelCreatedInRolledBackTransactionIsGone() throws Exception {
		Address addr = builder.addr(0x10);
		SymbolTable symbols = program.getSymbolTable();
		int symbolsBefore = symbols.getNumSymbols();

		assertEquals("precondition: the label must not exist before the transaction", 0,
			symbols.getGlobalSymbols(LABEL_NAME).size());

		int txID = program.startTransaction("create a label and roll it back");
		try {
			symbols.createLabel(addr, LABEL_NAME, SourceType.USER_DEFINED);
			assertEquals("the label must be visible inside its own transaction", 1,
				symbols.getGlobalSymbols(LABEL_NAME).size());
		}
		finally {
			program.endTransaction(txID, false);
		}

		assertEquals("a rolled-back label must not survive in the symbol table", 0,
			symbols.getGlobalSymbols(LABEL_NAME).size());
		assertEquals("a rolled-back label must not survive at its address", 0,
			countSymbolsNamed(symbols.getSymbols(addr), LABEL_NAME));
		assertEquals("a rolled-back label must not change the symbol count", symbolsBefore,
			symbols.getNumSymbols());
	}

	/**
	 * Reproduces the shape a headless script produces: the script harness opens an outer
	 * transaction for the whole script, and the script itself opens an inner transaction that it
	 * rolls back. The aborted sub-transaction must still poison the enclosing transaction, so the
	 * label must be gone after the outer transaction commits.
	 */
	@Test
	public void testLabelCreatedInRolledBackSubTransactionIsGone() throws Exception {
		Address addr = builder.addr(0x10);
		SymbolTable symbols = program.getSymbolTable();
		int symbolsBefore = symbols.getNumSymbols();

		int outer = program.startTransaction("script body");
		try {
			int committed = program.startTransaction("a sibling that commits");
			try {
				symbols.createLabel(addr.add(0x10), COMMITTED_NAME, SourceType.USER_DEFINED);
			}
			finally {
				program.endTransaction(committed, true);
			}

			int inner = program.startTransaction("create a label and roll it back");
			try {
				symbols.createLabel(addr, LABEL_NAME, SourceType.USER_DEFINED);
				assertEquals("the label must be visible inside its own sub-transaction", 1,
					symbols.getGlobalSymbols(LABEL_NAME).size());
			}
			finally {
				assertFalse("an aborted sub-transaction must not report a commit",
					program.endTransaction(inner, false));
			}

			// This is what a headless script sees when it reads back before its own outer
			// transaction ends: the abort is recorded, but the DB rollback is deferred until the
			// last transaction ends (see DomainObject.endTransaction).
			assertEquals("rollback is deferred while the enclosing transaction is still open", 1,
				symbols.getGlobalSymbols(LABEL_NAME).size());
		}
		finally {
			assertFalse("a transaction containing an aborted sub-transaction must not commit",
				program.endTransaction(outer, true));
		}

		assertEquals("a rolled-back label must not survive in the symbol table", 0,
			symbols.getGlobalSymbols(LABEL_NAME).size());
		assertEquals("an aborted sub-transaction poisons its siblings, so the committed one goes too",
			0, symbols.getGlobalSymbols(COMMITTED_NAME).size());
		assertEquals("a rolled-back label must not survive at its address", 0,
			countSymbolsNamed(symbols.getSymbols(addr), LABEL_NAME));
		assertEquals("a rolled-back label must not change the symbol count", symbolsBefore,
			symbols.getNumSymbols());
	}

	private static int countSymbolsNamed(Symbol[] symbols, String name) {
		int count = 0;
		for (Symbol symbol : symbols) {
			if (name.equals(symbol.getName())) {
				count++;
			}
		}
		return count;
	}
}
