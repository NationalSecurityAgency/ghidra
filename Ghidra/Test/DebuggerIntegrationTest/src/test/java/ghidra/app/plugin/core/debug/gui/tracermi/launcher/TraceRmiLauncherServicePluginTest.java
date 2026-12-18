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
package ghidra.app.plugin.core.debug.gui.tracermi.launcher;

import static org.junit.Assert.*;
import static org.junit.Assume.*;

import java.net.URL;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

import org.junit.Before;
import org.junit.Test;

import db.Transaction;
import ghidra.app.plugin.core.analysis.AnalysisBackgroundCommand;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.debug.gui.AbstractGhidraHeadedDebuggerTest;
import ghidra.app.services.TraceRmiLauncherService;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.opinion.LoadResults;
import ghidra.debug.api.ValStr;
import ghidra.debug.api.tracermi.TraceRmiLaunchOffer;
import ghidra.debug.api.tracermi.TraceRmiLaunchOffer.*;
import ghidra.framework.OperatingSystem;
import ghidra.framework.cmd.Command;
import ghidra.framework.model.DomainFile;
import ghidra.framework.options.SaveState;
import ghidra.framework.plugintool.AutoConfigState.PathIsFile;
import ghidra.program.model.listing.Program;
import ghidra.util.task.ConsoleTaskMonitor;

public class TraceRmiLauncherServicePluginTest extends AbstractGhidraHeadedDebuggerTest {
	TraceRmiLauncherService launcherService;

	@Before
	public void setupRmiLauncherTest() throws Exception {
		launcherService = addPlugin(tool, TraceRmiLauncherServicePlugin.class);
	}

	protected TraceRmiLaunchOffer findByTitle(Collection<TraceRmiLaunchOffer> offers,
			String title) {
		return offers.stream().filter(o -> o.getTitle().equals(title)).findFirst().get();
	}

	@Test
	public void testGetOffers() throws Exception {
		createProgram(getSLEIGH_X86_64_LANGUAGE());

		assertFalse(launcherService.getOffers(program).isEmpty());
	}

	protected LaunchConfigurator gdbFileOnly(String file) {
		return new LaunchConfigurator() {
			@Override
			public Map<String, ValStr<?>> configureLauncher(TraceRmiLaunchOffer offer,
					Map<String, ValStr<?>> arguments, RelPrompt relPrompt) {
				Map<String, ValStr<?>> args = new HashMap<>(arguments);
				args.put("arg:1", new ValStr<>(new PathIsFile(Paths.get(file)), file));
				args.put("env:OPT_START_CMD", ValStr.str("starti"));
				return args;
			}
		};
	}

	@Test
	public void testProgramLaunchConfigAfterExplicitSave() throws Exception {
		createProgram();
		intoProject(program);
		DomainFile file = program.getDomainFile();
		programManager.openProgram(program);
		assertFalse(program.isChanged());
		assertTrue(program.canSave());

		TraceRmiLauncherServicePlugin plugin = (TraceRmiLauncherServicePlugin) launcherService;
		String configName = "explicit-save-launcher";
		String argument = "launcher argument survives explicit save before close";
		SaveState state = new SaveState();
		state.putString("param_string", "initial saved launcher argument");
		plugin.writeProgramLaunchConfig(program, configName, state);
		assertFalse(program.isChanged());

		// Exercise the save path used for edited programs without launching a debugger backend.
		try (Transaction tx = program.openTransaction("Set Executable Path")) {
			program.setExecutablePath("explicit-save-program");
		}
		assertTrue(program.isChanged());
		program.save("save", monitor);
		assertFalse(program.isChanged());

		state.putString("param_string", argument);
		plugin.writeProgramLaunchConfig(program, configName, state);
		assertEquals(argument, plugin.readProgramLaunchConfig(program, configName, false)
				.getString("param_string", null));
		assertFalse(program.isChanged());
		try (Transaction tx = program.openTransaction("Update Executable Path")) {
			program.setExecutablePath("updated-explicit-save-program");
		}
		assertTrue(program.isChanged());
		program.save("save updated launcher argument", monitor);
		assertFalse(program.isChanged());

		Program oldProgram = program;
		runSwing(() -> programManager.closeProgram(oldProgram, true));
		oldProgram.release(this);
		program = null;
		assertTrue(oldProgram.isClosed());

		program = (Program) file.getDomainObject(this, false, false, monitor);
		assertNotSame(oldProgram, program);
		SaveState restored = plugin.readProgramLaunchConfig(program, configName, false);
		assertEquals(argument, restored.getString("param_string", null));
	}

	public static class HelloWorld {
		public static void main(String[] args) {
			System.out.println("Hello, World!");
		}
	}

	@Test
	public void testGetClassName() throws Exception {
		Path classPath = null;
		try {
			Class<?> clazz = HelloWorld.class;
			String resourceName = clazz.getName().replace('.', '/') + ".class";
			URL classURL = clazz.getClassLoader().getResource(resourceName);
			classPath = Path.of(classURL.toURI());
		}
		catch (Exception e) {
			fail();
		}
		try (LoadResults<Program> results = ProgramLoader.builder()
				.source(classPath.toString())
				.project(env.getProject())
				.monitor(monitor)
				.load()) {
			program = results.getPrimaryDomainObject(this);
		}
		AutoAnalysisManager analyzer = AutoAnalysisManager.getAnalysisManager(program);
		analyzer.reAnalyzeAll(null);
		Command<Program> cmd = new AnalysisBackgroundCommand(analyzer, false);
		tool.execute(cmd, program);
		waitForBusyTool(tool);
		String className = TraceRmiLauncherServicePlugin.tryProgramJvmClass(program);
		assertTrue(className.endsWith("HelloWorld"));
	}

	// @Test // This is currently hanging the test machine. The gdb process is left running
	public void testLaunchLocalGdb() throws Exception {
		assumeTrue(OperatingSystem.CURRENT_OPERATING_SYSTEM == OperatingSystem.LINUX);

		createProgram(getSLEIGH_X86_64_LANGUAGE());
		try (Transaction tx = program.openTransaction("Rename")) {
			program.setName("bash");
		}
		programManager.openProgram(program);

		TraceRmiLaunchOffer offer = findByTitle(launcherService.getOffers(program), "gdb");

		try (LaunchResult result =
			offer.launchProgram(new ConsoleTaskMonitor(), gdbFileOnly("/usr/bin/bash"))) {
			if (result.exception() != null) {
				throw new AssertionError(result.exception());
			}

			assertEquals("bash", result.trace().getName());
			assertEquals(getSLEIGH_X86_64_LANGUAGE(), result.trace().getBaseLanguage());
		}
	}

	protected LaunchConfigurator dbgengFileOnly(String file) {
		return new LaunchConfigurator() {
			@Override
			public Map<String, ValStr<?>> configureLauncher(TraceRmiLaunchOffer offer,
					Map<String, ValStr<?>> arguments, RelPrompt relPrompt) {
				Map<String, ValStr<?>> args = new HashMap<>(arguments);
				args.put("env:OPT_TARGET_IMG", new ValStr<>(new PathIsFile(Paths.get(file)), file));
				return args;
			}
		};
	}

	@Test
	public void testLaunchLocalDbgeng() throws Exception {
		assumeTrue(OperatingSystem.CURRENT_OPERATING_SYSTEM == OperatingSystem.WINDOWS);

		createProgram(getSLEIGH_X86_64_LANGUAGE());
		try (Transaction tx = program.openTransaction("Rename")) {
			program.setName("notepad.exe");
		}
		programManager.openProgram(program);

		TraceRmiLaunchOffer offer = findByTitle(launcherService.getOffers(program), "dbgeng");

		try (LaunchResult result =
			offer.launchProgram(new ConsoleTaskMonitor(), dbgengFileOnly("notepad.exe"))) {
			if (result.exception() != null) {
				throw new AssertionError(result.exception());
			}

			assertEquals("notepad.exe", result.trace().getName());
			assertEquals(getSLEIGH_X86_64_LANGUAGE(), result.trace().getBaseLanguage());
		}
	}
}
