/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package db;

import static org.junit.Assert.*;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import javax.tools.ToolProvider;

import org.junit.Assume;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/**
 * Real release-DLL cross-open gates. Every phase is a fresh JVM because native
 * loader and facade selection are process-wide. The fixed gate writes 10,000
 * records per fixed schema, native mutates/saves, and Java verifies; the reverse
 * direction then writes native, mutates Java, and verifies native. The variable
 * gate repeats both directions with sparse string/binary fields and bodies on
 * either side of the direct/indirect boundary.
 */
public class NativeTablePersistenceTest {

	private static final String CLASSPATH = "l1.btree.driverClasspath";

	@Rule
	public TemporaryFolder temporary = new TemporaryFolder();

	@Test
	public void javaAndNativeExchangePersistedFixedTables() throws Exception {
		String driver = System.getProperty("l1.btree.driver");
		String classpath = System.getProperty(CLASSPATH);
		Assume.assumeTrue("real-mode runner supplies driver/classpath", driver != null && classpath != null);
		Path classes = temporary.newFolder("driver-classes").toPath();
		int compile = ToolProvider.getSystemJavaCompiler().run(null, null, null,
			"-nowarn", "-cp", classpath, "-d", classes.toString(), driver);
		assertEquals("driver compilation failed", 0, compile);

		Path store = temporary.newFolder("stores").toPath();
		Path javaFirst = Files.createDirectory(store.resolve("java-first"));
		runPhase(classes, classpath, javaFirst.toFile(), "java-write", false);
		runPhase(classes, classpath, javaFirst.toFile(), "native-mutate", true);
		runPhase(classes, classpath, javaFirst.toFile(), "java-verify", false);

		Path nativeFirst = Files.createDirectory(store.resolve("native-first"));
		runPhase(classes, classpath, nativeFirst.toFile(), "native-write", true);
		runPhase(classes, classpath, nativeFirst.toFile(), "java-mutate", false);
		runPhase(classes, classpath, nativeFirst.toFile(), "native-verify", true);

		try (var paths = Files.list(javaFirst)) {
			assertTrue("Java-first cross-open must persist .bf files", paths.anyMatch(p -> p.toString().endsWith(".bf")));
		}
		try (var paths = Files.list(nativeFirst)) {
			assertTrue("native-first cross-open must persist .bf files", paths.anyMatch(p -> p.toString().endsWith(".bf")));
		}
	}

	@Test
	public void javaAndNativeExchangePersistedVariableSparseTables() throws Exception {
		String driver = System.getProperty("l1.btree.driver");
		String classpath = System.getProperty(CLASSPATH);
		Assume.assumeTrue("real-mode runner supplies driver/classpath", driver != null && classpath != null);
		Path classes = temporary.newFolder("variable-driver-classes").toPath();
		int compile = ToolProvider.getSystemJavaCompiler().run(null, null, null,
			"-nowarn", "-cp", classpath, "-d", classes.toString(), driver);
		assertEquals("driver compilation failed", 0, compile);

		Path store = temporary.newFolder("variable-stores").toPath();
		Path javaFirst = Files.createDirectory(store.resolve("java-first"));
		runPhase(classes, classpath, javaFirst.toFile(), "java-write", false, "variable");
		runPhase(classes, classpath, javaFirst.toFile(), "native-mutate", true, "variable");
		runPhase(classes, classpath, javaFirst.toFile(), "java-verify", false, "variable");

		Path nativeFirst = Files.createDirectory(store.resolve("native-first"));
		runPhase(classes, classpath, nativeFirst.toFile(), "native-write", true, "variable");
		runPhase(classes, classpath, nativeFirst.toFile(), "java-mutate", false, "variable");
		runPhase(classes, classpath, nativeFirst.toFile(), "native-verify", true, "variable");

		try (var paths = Files.list(javaFirst)) {
			assertTrue("variable Java-first cross-open must persist .bf files",
				paths.anyMatch(p -> p.toString().endsWith(".bf")));
		}
		try (var paths = Files.list(nativeFirst)) {
			assertTrue("variable native-first cross-open must persist .bf files",
				paths.anyMatch(p -> p.toString().endsWith(".bf")));
		}
	}

	private static void runPhase(Path classes, String classpath, File store, String phase,
			boolean nativeMode) throws Exception {
		runPhase(classes, classpath, store, phase, nativeMode, "fixed");
	}

	private static void runPhase(Path classes, String classpath, File store, String phase,
			boolean nativeMode, String dataset) throws Exception {
		List<String> command = new ArrayList<>();
		command.add(Path.of(System.getProperty("java.home"), "bin", "java.exe").toString());
		command.add("--enable-native-access=ALL-UNNAMED");
		for (String property : List.of("ghidra.db.nativeBufferMgr.dll", "ghidra.db.nativeTable.dll")) {
			String value = System.getProperty(property);
			if (value != null) {
				command.add("-D" + property + "=" + value);
			}
		}
		command.add("-cp");
		command.add(classes + File.pathSeparator + classpath);
		command.add("db.BTreeCrossOpenDriver");
		command.add(store.getAbsolutePath());
		command.add(phase);
		command.add(Boolean.toString(nativeMode));
		command.add(dataset);
		Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
		if (!process.waitFor(180, TimeUnit.SECONDS)) {
			process.destroyForcibly();
			fail("phase timed out: " + phase);
		}
		String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
		System.out.println(output);
		assertEquals(phase + " failed:\n" + output, 0, process.exitValue());
		assertTrue(phase + " missing success marker:\n" + output,
			output.contains("BTREE_PHASE PASS phase=" + phase + " impl=" +
				(nativeMode ? "NATIVE" : "JAVA") + " dataset=" + dataset));
		if ("variable".equals(dataset) && phase.endsWith("write")) {
			assertTrue(phase + " missing codec-derived boundary marker:\n" + output,
				output.contains("BTREE_VARIABLE BOUNDARY PASS table=VariableSparse " +
					"directBody=238 indirectBody=239 directLimit=238 " +
					"codec=DBRecordCodec sparseColumns=2,3"));
		}
	}
}
