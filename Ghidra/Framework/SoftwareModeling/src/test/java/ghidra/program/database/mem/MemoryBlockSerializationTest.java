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
package ghidra.program.database.mem;

import static org.junit.Assert.*;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.NotSerializableException;
import java.io.ObjectOutputStream;

import org.junit.*;

import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageNotFoundException;
import ghidra.program.model.lang.LanguageService;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;

/**
 * Characterization test for the boundary of {@link MemoryBlock}'s {@code Serializable} claim.
 *
 * <p>{@code MemoryBlock} extends {@link java.io.Serializable}, but a real {@link MemoryBlockDB}
 * cannot be written: its block state lives in {@link MemoryMapDB} and {@code db.DBRecord}, and
 * neither is serializable. Writing a mapped block therefore fails on the {@code memMap} field
 * before any Base-class concern can arise.
 *
 * <p>This test pins that observed behaviour. If block serialization is ever implemented, this
 * test is expected to fail and should be replaced by a real round-trip test.
 */
public class MemoryBlockSerializationTest extends AbstractGenericTest {

	private ProgramDB program;
	private int txId;

	@Before
	public void setUp() throws Exception {
		Language language = getLanguage("Toy:BE:64:default");
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		program = new ProgramDB("Test", language, compilerSpec, this);
		txId = program.startTransaction("test");
	}

	@After
	public void tearDown() {
		program.endTransaction(txId, true);
		program.release(this);
	}

	@Test
	public void testWritingABlockFailsOnTheMemoryMap() throws Exception {
		Memory memory = program.getMemory();
		Address source = address(0x1000);
		memory.createInitializedBlock("source", source, 16, (byte) 0x5a, TaskMonitor.DUMMY,
			false);

		Address start = address(0x2000);
		MemoryBlock block = memory.createBitMappedBlock("mapped", start, source, 16, false);
		assertTrue(block.isMapped());

		NotSerializableException e =
			assertThrows(NotSerializableException.class, () -> serialize(block));
		assertEquals("ghidra.program.database.mem.MemoryMapDB", e.getMessage());
	}

	private static Language getLanguage(String languageName) throws LanguageNotFoundException {
		LanguageService languageService = DefaultLanguageService.getLanguageService();
		return languageService.getLanguage(new ghidra.program.model.lang.LanguageID(
			languageName));
	}

	private Address address(long offset) {
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	private static byte[] serialize(Object value) throws IOException {
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
			out.writeObject(value);
		}
		return bytes.toByteArray();
	}
}
