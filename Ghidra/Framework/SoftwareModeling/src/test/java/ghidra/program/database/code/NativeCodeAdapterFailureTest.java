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
package ghidra.program.database.code;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.List;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import db.NativeCodeView;
import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.code.NativeCodeAdapter.Cursor;
import ghidra.program.database.code.NativeCodeAdapter.MergePageSource;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.util.DefaultLanguageService;

/** Regression tests for native projection iteration and merge failures. */
public class NativeCodeAdapterFailureTest extends AbstractGenericTest {

	private static final String ENABLED_PROP = "ghidra.db.nativeCode.enabled";
	private static final long[] RANGES = { Long.MIN_VALUE, Long.MAX_VALUE };

	private String previousEnabled;
	private QuietProgramDB program;
	private CodeManager codeMgr;
	private Language language;
	private int txId;

	@Before
	public void setUp() throws Exception {
		previousEnabled = System.getProperty(ENABLED_PROP);
		System.setProperty(ENABLED_PROP, "true");
		language = getLanguage("Toy:BE:64:default");
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		program = new QuietProgramDB("Test", language, compilerSpec, this);
		codeMgr = program.getCodeManager();
		txId = program.startTransaction("native failure test");
	}

	@After
	public void tearDown() {
		if (program != null) {
			if (txId >= 0) {
				program.endTransaction(txId, false);
			}
			program.release(this);
		}
		if (previousEnabled == null) {
			System.clearProperty(ENABLED_PROP);
		}
		else {
			System.setProperty(ENABLED_PROP, previousEnabled);
		}
	}

	@Test
	public void testInstructionIterationFailureThrowsUncheckedAndClosesCursor() throws Exception {
		FailingCursor<NativeCodeView.Inst> cursor =
			new FailingCursor<>(new IOException("instruction read failed"));
		NativeCodeAdapter adapter = new NativeCodeAdapter(codeMgr, ranges -> cursor,
			ranges -> new NoopCursor<NativeCodeView.DataRow>(), (bm, lo, hi, resume, rank, gen,
				batch) -> new NativeCodeView.MergePage(List.of(), false, 0, 0));
		InstructionIterator iterator = adapter.iterateInstructionsForTest(RANGES);
		int fallbackBefore = codeMgr.getFallbackWarnings();

		try {
			iterator.hasNext();
			fail("expected UncheckedIOException");
		}
		catch (UncheckedIOException e) {
			assertEquals("instruction read failed", e.getCause().getMessage());
		}
		assertEquals(1, cursor.closeCount);
		assertEquals(fallbackBefore + 1, codeMgr.getFallbackWarnings());
	}

	@Test
	public void testDataIterationFailureThrowsUncheckedAndClosesCursor() throws Exception {
		FailingCursor<NativeCodeView.DataRow> cursor = new FailingCursor<>(
			new IllegalStateException("data cursor broken"));
		NativeCodeAdapter adapter = new NativeCodeAdapter(codeMgr,
			ranges -> new NoopCursor<NativeCodeView.Inst>(), ranges -> cursor,
			(bm, lo, hi, resume, rank, gen, batch) -> new NativeCodeView.MergePage(List.of(), false,
				0, 0));

		DataIterator iterator = adapter.iterateDataForTest(RANGES);
		int fallbackBefore = codeMgr.getFallbackWarnings();

		try {
			iterator.next();
			fail("expected UncheckedIOException");
		}
		catch (UncheckedIOException e) {
			assertTrue(e.getCause() instanceof IOException);
			assertTrue(e.getCause().getCause() instanceof IllegalStateException);
			assertEquals("data cursor broken", e.getCause().getCause().getMessage());
		}
		assertEquals(1, cursor.closeCount);
		assertEquals(fallbackBefore + 1, codeMgr.getFallbackWarnings());
	}

	@Test
	public void testMergedUnitRowsFailureCountsFallbackButNoRows() throws Exception {
		NativeCodeView.MergePage good = new NativeCodeView.MergePage(
			List.of(new NativeCodeView.UnitRow(1, 0, NativeCodeAdapter.MERGE_KIND_INST, 0)), true,
			2, NativeCodeAdapter.MERGE_KIND_INST);
		NativeCodeAdapter adapter = new NativeCodeAdapter(codeMgr,
			ranges -> new NoopCursor<NativeCodeView.Inst>(),
			ranges -> new NoopCursor<NativeCodeView.DataRow>(), new MergePageSource() {
				private int calls;

				@Override
				public NativeCodeView.MergePage page(long bm, long lo, long hi, long resumeKey,
					int resumeRank, long expectedGen, int batch) throws IOException {
					if (calls++ == 0) {
						return good;
					}
					throw new IOException("merge page failed");
				}
			});

		int fallbackBefore = codeMgr.getFallbackWarnings();
		assertNull(adapter.mergedUnitRows(0, 0, 0));
		assertEquals(fallbackBefore + 1, codeMgr.getFallbackWarnings());
		assertEquals(0, adapter.nativeIterationBatches());
		assertEquals(0, adapter.nativeIterationRows());
	}

	@Test
	public void testMultiRangeAddressSetCountsFallback() throws Exception {
		Address address = language.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000);
		AddressSet set = new AddressSet(address, address.add(0x10));
		set.addRange(address.add(0x100), address.add(0x110));
		NativeCodeAdapter adapter = new NativeCodeAdapter(codeMgr,
			ranges -> new NoopCursor<NativeCodeView.Inst>(),
			ranges -> new NoopCursor<NativeCodeView.DataRow>(),
			(bm, lo, hi, resume, rank, gen, batch) -> new NativeCodeView.MergePage(List.of(), false,
				0, 0));
		Object original = getField(codeMgr, "nativeCodeAdapter");
		setField(codeMgr, "nativeCodeAdapter", adapter);
		int fallbackBefore = codeMgr.getFallbackWarnings();

		AddressSetView view = set;
		try {
			java.lang.reflect.Method method =
				CodeManager.class.getDeclaredMethod("tryMergedCodeUnits", AddressSetView.class);
			method.setAccessible(true);
			assertNull(method.invoke(codeMgr, view));
			assertEquals(fallbackBefore + 1, codeMgr.getFallbackWarnings());
			assertEquals(0, adapter.nativeIterationBatches());
			assertEquals(0, adapter.nativeIterationRows());
		}
		finally {
			setField(codeMgr, "nativeCodeAdapter", original);
		}
	}

	private static Object getField(Object target, String name) throws Exception {
		java.lang.reflect.Field field = target.getClass().getDeclaredField(name);
		field.setAccessible(true);
		return field.get(target);
	}

	private static void setField(Object target, String name, Object value) throws Exception {
		java.lang.reflect.Field field = target.getClass().getDeclaredField(name);
		field.setAccessible(true);
		field.set(target, value);
	}

	private static Language getLanguage(String languageName) throws Exception {
		return DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(languageName));
	}

	/** Keeps a simulated native failure from marking the whole test program fatal. */
	private static class QuietProgramDB extends ProgramDB {
		QuietProgramDB(String name, Language language, CompilerSpec compilerSpec, Object consumer)
			throws IOException {
			super(name, language, compilerSpec, consumer);
		}

		@Override
		public void dbError(IOException e) {
			// Recorded by the adapter; no fatal domain-object escalation in tests.
		}
	}

	private static class NoopCursor<R> implements Cursor<R> {
		@Override
		public R[] next(int max) throws IOException {
			throw new AssertionError("unexpected cursor read");
		}

		@Override
		public boolean hasMore() {
			return false;
		}

		@Override
		public void close() {
			// no resource
		}
	}

	private static class FailingCursor<R> implements Cursor<R> {
		private final Exception failure;
		int closeCount;

		FailingCursor(Exception failure) {
			this.failure = failure;
		}

		@SuppressWarnings("unchecked")
		@Override
		public R[] next(int max) throws IOException {
			if (failure instanceof IOException ioe) {
				throw ioe;
			}
			throw (RuntimeException) failure;
		}

		@Override
		public boolean hasMore() {
			return true;
		}

		@Override
		public void close() {
			closeCount++;
		}
	}
}
