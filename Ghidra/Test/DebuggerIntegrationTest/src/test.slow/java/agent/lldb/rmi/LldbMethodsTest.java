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
package agent.lldb.rmi;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.*;
import static org.junit.Assert.*;
import static org.junit.Assume.*;

import java.nio.ByteBuffer;
import java.util.*;

import org.hamcrest.Matchers;
import org.junit.Test;
import org.junit.experimental.categories.Category;

import generic.Unique;
import generic.test.category.NightlyCategory;
import ghidra.app.plugin.core.debug.utils.ManagedDomainObject;
import ghidra.debug.api.tracermi.RemoteMethod;
import ghidra.framework.OperatingSystem;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.RegisterValue;
import ghidra.pty.testutil.DummyProc;
import ghidra.trace.database.ToyDBTraceBuilder;
import ghidra.trace.model.Lifespan;
import ghidra.trace.model.Trace;
import ghidra.trace.model.breakpoint.TraceBreakpointKind.CommonSet;
import ghidra.trace.model.memory.TraceMemoryRegion;
import ghidra.trace.model.memory.TraceMemorySpace;
import ghidra.trace.model.memory.TraceMemoryState;
import ghidra.trace.model.modules.TraceModule;
import ghidra.trace.model.target.TraceObject;
import ghidra.trace.model.target.TraceObjectValue;
import ghidra.trace.model.target.path.PathFilter;
import ghidra.trace.model.target.path.PathPattern;
import ghidra.util.Msg;

@Category(NightlyCategory.class) // this may actually be an @PortSensitive test
public class LldbMethodsTest extends AbstractLldbTraceRmiTest {

	@Test
	public void testExecuteCapture() throws Exception {
		// NB: print returns no value on Windows
		assumeTrue(OperatingSystem.CURRENT_OPERATING_SYSTEM == OperatingSystem.LINUX);
		try (LldbAndConnection conn = startAndConnectLldb()) {
			RemoteMethod execute = conn.getMethod("execute");
			assertEquals(false, execute.parameters().get("to_string").getDefaultValue());
			String result =
				(String) execute.invoke(Map.of("cmd", "script print('test')", "to_string", true));
			assertEquals("test\n", result.replace("\r\n", "\n"));
			conn.success();
		}
	}

	@Test
	public void testExecute() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			conn.execute("kill");
			conn.success();
		}
		try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
			// Just confirm it's present
		}
	}

	@Test
	public void testRefreshAvailable() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			conn.execute("ghidra trace start");
			txCreate(conn, "Available");

			RemoteMethod refreshAvailable = conn.getMethod("refresh_available");
			try (ManagedDomainObject<Trace> mdo = openTrace("/New Traces/lldb/noname")) {
				tb = new ToyDBTraceBuilder(mdo.get());
				TraceObject available = Objects.requireNonNull(tb.objAny0("Available"));

				refreshAvailable.invoke(Map.of("node", available));

				// Would be nice to control / validate the specifics
				List<TraceObject> list = tb.trace.getObjectManager()
						.getValuePaths(Lifespan.at(0), PathFilter.parse("Available[]"))
						.map(p -> p.getDestination(null))
						.toList();
				assertThat(list.size(), greaterThan(2));
			}
			conn.success();
		}
	}

	@Test
	public void testRefreshProcBreakpoints() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");
			txPut(conn, "breakpoints");

			RemoteMethod refreshProcBreakpoints = conn.getMethod("refresh_proc_breakpoints");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);

				TraceObject locations =
					Objects.requireNonNull(tb.objAny0("Processes[].Breakpoints"));
				conn.execute("breakpoint set --name main");
				conn.execute("breakpoint set -H --name main");
				refreshProcBreakpoints.invoke(Map.of("node", locations));

				List<TraceObjectValue> procBreakLocVals = tb.trace.getObjectManager()
						.getValuePaths(Lifespan.at(0),
							PathFilter.parse("Processes[].Breakpoints[][]"))
						.map(p -> p.getLastEntry())
						.sorted(Comparator.comparing(TraceObjectValue::getCanonicalPath))
						.toList();
				assertEquals(2, procBreakLocVals.size());
				AddressRange rangeMain =
					procBreakLocVals.get(0).getChild().getValue(0, "_range").castValue();
				Address main = rangeMain.getMinAddress();

				assertBreakLoc(procBreakLocVals.get(0), "[1]", main, 1,
					CommonSet.SWX.kinds(), "main");
				assertBreakLoc(procBreakLocVals.get(1), "[1]", main, 1,
					CommonSet.HWX.kinds(), "main");
			}
			conn.success();
		}
	}

	@Test
	public void testRefreshProcWatchpoints() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "all");

			RemoteMethod refreshProcWatchpoints = conn.getMethod("refresh_proc_watchpoints");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);

				TraceObject locations =
					Objects.requireNonNull(tb.objAny0("Processes[].Watchpoints"));
				conn.execute("watchpoint set expression -s 1 -- `(void(*)())main`");
				conn.execute("watchpoint set expression -s 1 -w read -- `(void(*)())main`+-0x20");
				conn.execute(
					"watchpoint set expression -s 1 -w read_write -- `(void(*)())main`+0x30");
				refreshProcWatchpoints.invoke(Map.of("node", locations));

				List<TraceObjectValue> procWatchLocVals = tb.trace.getObjectManager()
						.getValuePaths(Lifespan.at(0),
							PathFilter.parse("Processes[].Watchpoints[]"))
						.map(p -> p.getLastEntry())
						.sorted(Comparator.comparing(TraceObjectValue::getEntryKey))
						.toList();
				assertEquals(3, procWatchLocVals.size());
				AddressRange rangeMain0 =
					procWatchLocVals.get(0).getChild().getValue(0, "_range").castValue();
				Address main0 = rangeMain0.getMinAddress();
				AddressRange rangeMain1 =
					procWatchLocVals.get(1).getChild().getValue(0, "_range").castValue();
				Address main1 = rangeMain1.getMinAddress();
				AddressRange rangeMain2 =
					procWatchLocVals.get(2).getChild().getValue(0, "_range").castValue();
				Address main2 = rangeMain2.getMinAddress();

				assertWatchLoc(procWatchLocVals.get(0), "[1]", main0, (int) rangeMain0.getLength(),
					CommonSet.WRITE.kinds(), "main");
				assertWatchLoc(procWatchLocVals.get(1), "[2]", main1, (int) rangeMain1.getLength(),
					CommonSet.READ.kinds(), "main+0x20");
				assertWatchLoc(procWatchLocVals.get(2), "[3]", main2, (int) rangeMain1.getLength(),
					CommonSet.ACCESS.kinds(), "main+0x30");
			}
			conn.success();
		}
	}

	@Test
	public void testRefreshProcesses() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			conn.execute("ghidra trace start");
			txCreate(conn, "Processes");
			txCreate(conn, "Processes[1]");

			RemoteMethod refreshProcesses = conn.getMethod("refresh_processes");
			try (ManagedDomainObject<Trace> mdo = openTrace("/New Traces/lldb/noname")) {
				tb = new ToyDBTraceBuilder(mdo.get());
				TraceObject processes = Objects.requireNonNull(tb.objAny0("Processes"));

				refreshProcesses.invoke(Map.of("node", processes));

				// Would be nice to control / validate the specifics
				List<TraceObject> list = tb.trace.getObjectManager()
						.getValuePaths(Lifespan.at(0), PathFilter.parse("Processes[]"))
						.map(p -> p.getDestination(null))
						.toList();
				assertEquals(1, list.size());
			}
			conn.success();
		}
	}

	@Test
	public void testRefreshEnvironment() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			String path = "Processes[].Environment";
			start(conn, getSpecimenPrint());
			txPut(conn, "all");

			RemoteMethod refreshEnvironment = conn.getMethod("refresh_environment");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				TraceObject env = Objects.requireNonNull(tb.objAny0(path));

				refreshEnvironment.invoke(Map.of("node", env));

				assertEquals("lldb", env.getValue(0, "_debugger").getValue());
				assertEquals(PLAT.name(), env.getValue(0, "_arch").getValue());
				assertLocalOs(env.getValue(0, "_os").castValue());
				assertEquals(PLAT.endian(), env.getValue(0, "_endian").getValue());
			}
			conn.success();
		}
	}

	@Test
	public void testRefreshThreads() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			String path = "Processes[].Threads";
			start(conn, getSpecimenPrint());
			txCreate(conn, path);

			RemoteMethod refreshThreads = conn.getMethod("refresh_threads");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				TraceObject threads = Objects.requireNonNull(tb.objAny0(path));

				refreshThreads.invoke(Map.of("node", threads));

				// Would be nice to control / validate the specifics
				Unique.assertOne(tb.trace.getThreadManager().getAllThreads());
			}
			conn.success();
		}
	}

	@Test
	public void testRefreshStack() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			String path = "Processes[].Threads[].Stack";
			conn.execute("file " + getSpecimenPrint());
			conn.execute("ghidra trace start");
			txPut(conn, "processes");
			breakAt(conn, "wrapputs");

			RemoteMethod refreshStack = conn.getMethod("refresh_stack");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);
				waitTxDone();

				txPut(conn, "frames");
				TraceObject stack = Objects.requireNonNull(tb.objAny0(path));
				refreshStack.invoke(Map.of("node", stack));

				// Would be nice to control / validate the specifics
				List<TraceObject> list = tb.trace.getObjectManager()
						.getValuePaths(Lifespan.at(0),
							PathFilter.parse("Processes[].Threads[].Stack[]"))
						.map(p -> p.getDestination(null))
						.toList();
				assertTrue(list.size() > 1);
			}
			conn.success();
		}
	}

	@Test
	public void testRefreshRegisters() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			String path = "Processes[].Threads[].Stack[].Registers";
			start(conn, getSpecimenPrint());
			conn.execute("ghidra trace tx-start 'Tx'");
			conn.execute("ghidra trace putreg");
			conn.execute("ghidra trace tx-commit");

			RemoteMethod refreshRegisters = conn.getMethod("refresh_registers");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());

				conn.execute("expr $%s = 0xdeadbeef".formatted(PLAT.intReg()));

				TraceObject registers = Objects.requireNonNull(tb.objAny(path, Lifespan.at(0)));
				refreshRegisters.invoke(Map.of("node", registers));

				long snap = 0;
				AddressSpace t1f0 = tb.trace.getBaseAddressFactory()
						.getAddressSpace(registers.getCanonicalPath().toString());
				TraceMemorySpace regs = tb.trace.getMemoryManager().getMemorySpace(t1f0, false);
				RegisterValue intRegVal = regs.getValue(snap, tb.reg(PLAT.intReg()));
				// LLDB treats registers in arch's endian
				assertEquals("deadbeef", intRegVal.getUnsignedValue().toString(16));
			}
			conn.success();
		}
	}

	@Test
	public void testRefreshMappings() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			String path = "Processes[].Memory";
			start(conn, getSpecimenPrint());
			txCreate(conn, path);

			RemoteMethod refreshMappings = conn.getMethod("refresh_mappings");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				TraceObject memory = Objects.requireNonNull(tb.objAny0(path));

				refreshMappings.invoke(Map.of("node", memory));

				// Would be nice to control / validate the specifics
				Collection<? extends TraceMemoryRegion> all =
					tb.trace.getMemoryManager().getAllRegions();
				assertThat(all.size(), greaterThan(2));
			}
			conn.success();
		}
	}

	@Test
	public void testRefreshModules() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			String path = "Processes[].Modules";
			start(conn, getSpecimenPrint());
			txCreate(conn, path);

			RemoteMethod refreshModules = conn.getMethod("refresh_modules");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				TraceObject modules = Objects.requireNonNull(tb.objAny0(path));

				refreshModules.invoke(Map.of("node", modules));

				// Would be nice to control / validate the specifics
				Collection<? extends TraceModule> all = tb.trace.getModuleManager().getAllModules();
				TraceModule modExpPrint = Unique.assertOne(
					all.stream().filter(m -> m.getName(SNAP).contains("expPrint")));
				assertNotEquals(tb.addr(0), Objects.requireNonNull(modExpPrint.getBase(SNAP)));
			}
			conn.success();
		}
	}

	@Test
	public void testActivateThread() throws Exception {
		// This test crashes lldb-1500.0.404.7 on macOS arm64
		OperatingSystem os = OperatingSystem.CURRENT_OPERATING_SYSTEM;
		assumeTrue(os == OperatingSystem.LINUX || os == OperatingSystem.WINDOWS);
		try (LldbAndConnection conn = startAndConnectLldb()) {
			// TODO:  need to find this file (same issue in LldbHookTests
			conn.execute("file " + getSpecimenNewThreadAndExit());
			conn.execute("ghidra trace start");
			txPut(conn, "processes");
			breakAt(conn, "work");

			RemoteMethod activateThread = conn.getMethod("activate_thread");
			try (ManagedDomainObject<Trace> mdo = openTrace(
				IS_WINDOWS ? projectName("expCreateThreadExit") : projectName("expCloneExit"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);
				waitTxDone();

				txPut(conn, "threads");

				PathPattern pattern =
					PathFilter.parse("Processes[].Threads[]").getSingletonPattern();
				List<TraceObject> list = tb.trace.getObjectManager()
						.getValuePaths(Lifespan.at(0), pattern)
						.map(p -> p.getDestination(null))
						.toList();
				assertTrue(list.size() > getSleepThreadCount());

				for (TraceObject t : list) {
					activateThread.invoke(Map.of("thread", t));
					String out = conn.executeCapture("thread info");
					List<String> indices = pattern.matchKeys(t.getCanonicalPath(), true);
					long index = Long.decode(indices.get(1));
					assertThat(out, Matchers
							.either(containsString("tid = %s".formatted(index)))
							.or(containsString("tid = 0x%x".formatted(index)))
							.or(containsString("tid = 0x0%x".formatted(index))));
				}
			}
			conn.success();
		}
	}

	@Test
	public void testActivateFrame() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			conn.execute("file " + getSpecimenPrint());
			conn.execute("ghidra trace start");
			txPut(conn, "processes");
			breakAt(conn, "wrapputs");

			RemoteMethod activateFrame = conn.getMethod("activate_frame");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);
				waitTxDone();

				txPut(conn, "frames");

				List<TraceObject> list = tb.trace.getObjectManager()
						.getValuePaths(Lifespan.at(0),
							PathFilter.parse("Processes[].Threads[].Stack[]"))
						.map(p -> p.getDestination(null))
						.toList();
				//assertThat(list.size(), greaterThan(2));

				for (TraceObject f : list) {
					activateFrame.invoke(Map.of("frame", f));
					String out = conn.executeCapture("frame info");
					String level = f.getCanonicalPath().index();
					assertThat(out, containsString("#%s".formatted(level)));
				}
			}
			conn.success();
		}
	}

	@Test
	public void testRemoveProcess() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod removeProcess = conn.getMethod("remove_process");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());

				TraceObject proc2 = Objects.requireNonNull(tb.objAny0("Processes[]"));
				removeProcess.invoke(Map.of("process", proc2));

				String out = conn.executeCapture("target list");
				assertThat(out, containsString("No targets"));
			}
			conn.success();
		}
	}

	@Test
	public void testAttach() throws Exception {
		// Missing specimen for macOS
		assumeTrue(OperatingSystem.CURRENT_OPERATING_SYSTEM == OperatingSystem.LINUX);
		String sleep = DummyProc.which("expTraceableSleep");
		try (DummyProc dproc = DummyProc.run(sleep)) {
			try (LldbAndConnection conn = startAndConnectLldb()) {
				conn.execute("ghidra trace start");
				txPut(conn, "available");
				txPut(conn, "processes");

				RemoteMethod attachObj = conn.getMethod("attach");
				try (ManagedDomainObject<Trace> mdo = openTrace("/New Traces/lldb/noname")) {
					tb = new ToyDBTraceBuilder(mdo.get());
					TraceObject target =
						Objects.requireNonNull(tb.obj("Available[%d]".formatted(dproc.pid)));
					attachObj.invoke(Map.of("target", target));

					String out = conn.executeCapture("target list");
					assertThat(out, containsString("pid=%d".formatted(dproc.pid)));
				}
				conn.success();
			}
		}
	}

	@Test
	public void testAttachPid() throws Exception {
		// Missing specimen for macOS
		assumeTrue(OperatingSystem.CURRENT_OPERATING_SYSTEM == OperatingSystem.LINUX);
		String sleep = DummyProc.which("expTraceableSleep");
		try (DummyProc dproc = DummyProc.run(sleep)) {
			try (LldbAndConnection conn = startAndConnectLldb()) {
				conn.execute("ghidra trace start");
				txPut(conn, "processes");

				RemoteMethod attachPid = conn.getMethod("attach_pid");
				try (ManagedDomainObject<Trace> mdo = openTrace("/New Traces/lldb/noname")) {
					tb = new ToyDBTraceBuilder(mdo.get());
					TraceObject proc =
						Objects.requireNonNull(tb.objAny("Processes[]", Lifespan.at(0)));
					attachPid.invoke(Map.of("process", proc, "pid", dproc.pid));

					String out = conn.executeCapture("target list");
					assertThat(out, containsString("pid=%d".formatted(dproc.pid)));
				}
				conn.success();
			}
		}
	}

	@Test
	public void testDetach() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");
			//conn.execute("process attach -p %d".formatted(dproc.pid));

			RemoteMethod detach = conn.getMethod("detach");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());

				TraceObject proc = Objects.requireNonNull(tb.objAny0("Processes[]"));
				detach.invoke(Map.of("process", proc));

				String out = conn.executeCapture("target list");
				//assertThat(out, containsString("pid=%d".formatted(dproc.pid)));
				assertThat(out, containsString("detached"));
			}
			conn.success();
		}
	}

	@Test
	public void testLaunchEntry() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			conn.execute("ghidra trace start");
			txPut(conn, "processes");

			RemoteMethod launch = conn.getMethod("launch_loader");
			try (ManagedDomainObject<Trace> mdo = openTrace("/New Traces/lldb/noname")) {
				tb = new ToyDBTraceBuilder(mdo.get());

				TraceObject proc = Objects.requireNonNull(tb.objAny0("Processes[]"));
				launch.invoke(Map.ofEntries(
					Map.entry("process", proc),
					Map.entry("file", getSpecimenPrint())));
				waitStopped(conn);

				String out = conn.executeCapture("target list");
				assertThat(out, containsString(DummyProc.which("expPrint")));
			}
			conn.success();
		}
	}

	@Test //Not clear how to send interrupt
	public void testLaunch() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			conn.execute("ghidra trace start");
			txPut(conn, "processes");

			RemoteMethod launch = conn.getMethod("launch");
			try (ManagedDomainObject<Trace> mdo = openTrace("/New Traces/lldb/noname")) {
				tb = new ToyDBTraceBuilder(mdo.get());

				TraceObject proc = Objects.requireNonNull(tb.objAny0("Processes[]"));
				launch.invoke(Map.ofEntries(
					Map.entry("process", proc),
					Map.entry("file", getSpecimenSpin())));

				txPut(conn, "processes");

				waitRunning(conn);

				conn.execute("process interrupt");
				txPut(conn, "processes");

				waitStopped(conn);

				String out = conn.executeCapture("bt");
				assertThat(out, containsString("stop"));
			}
			conn.success();
		}
	}

	@Test
	public void testKill() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod kill = conn.getMethod("kill");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);

				TraceObject proc = Objects.requireNonNull(tb.objAny0("Processes[]"));
				kill.invoke(Map.of("process", proc));

				String out = conn.executeCapture("target list");
				assertThat(out, containsString("exited"));
			}
			conn.success();
		}
	}

	protected void stepToCall(LldbAndConnection conn, RemoteMethod step, TraceObject thread)
			throws InterruptedException {
		while (true) {
			String dis = conn.executeCapture("dis -c1 -s '$pc'");
			if (dis.contains(PLAT.callMne())) {
				return;
			}
			step.invoke(Map.of("thread", thread));
		}
	}

	record FoundHex(int idx, long value) {
		static FoundHex findHex(List<String> tokens, int start) {
			for (int i = start; i < tokens.size(); i++) {
				String tok = tokens.get(i);
				if (tok.startsWith("0x")) {
					return new FoundHex(i, Long.decode(tok));
				}
			}
			throw new AssertionError("Could not find 0x");
		}
	}

	record CallInstr(long next, long target) {
		static CallInstr parse(String dis2) {
			List<String> tokens = List.of(dis2.split("\\s+"));
			int mneIndex = tokens.indexOf(PLAT.callMne());
			assertNotEquals("Could not find " + PLAT.callMne(), -1, mneIndex);
			FoundHex target = FoundHex.findHex(tokens, mneIndex + 1);
			FoundHex next = FoundHex.findHex(tokens, target.idx + 1);
			return new CallInstr(next.value, target.value);
		}
	}

	@Test
	public void testStepInto() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod step_into = conn.getMethod("step_into");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);
				waitTxDone();

				txPut(conn, "threads");
				conn.execute("script lldb.debugger.SetAsync(False)");

				TraceObject thread = Objects.requireNonNull(tb.objAny0("Processes[].Threads[]"));
				stepToCall(conn, step_into, thread);

				String dis2 = conn.executeCapture("dis -c2 -s '$pc'");
				CallInstr instr = CallInstr.parse(dis2);

				step_into.invoke(Map.of("thread", thread));
				String disAt = conn.executeCapture("dis -c1 -s '$pc'");
				FoundHex pc = FoundHex.findHex(List.of(disAt.split("\\s+")), 0);
				assertEquals(instr.target, pc.value);
			}
			conn.success();
		}
	}

	//@Test // Debug information required (at least on macOS arm64)
	public void testStepOver() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod step_over = conn.getMethod("step_over");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);
				txPut(conn, "threads");
				conn.execute("script lldb.debugger.SetAsync(False)");

				TraceObject thread = Objects.requireNonNull(tb.objAny0("Processes[].Threads[]"));
				stepToCall(conn, step_over, thread);

				String dis2 = conn.executeCapture("dis -c2 -s '$pc'");
				Msg.info(this, dis2);
				CallInstr instr = CallInstr.parse(dis2);

				// This winds up a step_into if lldb can't place its breakpoint
				step_over.invoke(Map.of("thread", thread));
				String disAt = conn.executeCapture("dis -c1 -s '$pc'");
				FoundHex pc = FoundHex.findHex(List.of(disAt.split("\\s+")), 0);
				assertEquals(instr.next, pc.value);
			}
			conn.success();
		}
	}

	//@Test // Debug information required
	public void testStepAdvance() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod step_advance = conn.getMethod("step_advance");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);
				txPut(conn, "threads");
				conn.execute("script lldb.debugger.SetAsync(False)");

				TraceObject thread = Objects.requireNonNull(tb.objAny0("Processes[].Threads[]"));
				String dis3 = conn.executeCapture("disassemble -c3 -s '$pc'");
				// TODO: Examine for control transfer?
				List<String> lines = List.of(dis3.split("\n"));
				String last = lines.get(lines.size() - 1);
				FoundHex addr = FoundHex.findHex(List.of(last.split("\\s+")), 0);

				step_advance.invoke(Map.of("thread", thread, "address", tb.addr(addr.value)));

				String disAt = conn.executeCapture("disassemble -c1 -s '$pc'");
				FoundHex pc = FoundHex.findHex(List.of(disAt.split("\\s+")), 0);
				assertEquals(addr.value, pc);
			}
			conn.success();
		}
	}

	@Test
	public void testFinish() throws Exception {
		// NB: Currently has a timing issue on Windows
		assumeTrue(OperatingSystem.CURRENT_OPERATING_SYSTEM == OperatingSystem.LINUX);
		try (LldbAndConnection conn = startAndConnectLldb()) {
			conn.execute("file " + getSpecimenPrint());
			conn.execute("ghidra trace start");
			txPut(conn, "processes");
			breakAt(conn, "wrapputs");

			RemoteMethod activate = conn.getMethod("activate_thread");
			RemoteMethod step_out = conn.getMethod("step_out");
			try (ManagedDomainObject<Trace> mdo =
				openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);
				waitTxDone();

				txPut(conn, "threads");

				TraceObject thread = Objects.requireNonNull(tb.objAny0("Processes[].Threads[]"));
				activate.invoke(Map.of("thread", thread));

				int initDepth = getDepth(conn);

				step_out.invoke(Map.of("thread", thread));
				waitStopped(conn);

				int finalDepth = getDepth(conn);
				assertEquals(initDepth - 1, finalDepth);
			}
			conn.success();
		}
	}

	@Test
	public void testStepReturn() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			conn.execute("file " + getSpecimenPrint());
			conn.execute("ghidra trace start");
			txPut(conn, "processes");
			breakAt(conn, "wrapputs");

			RemoteMethod activate = conn.getMethod("activate_thread");
			RemoteMethod ret = conn.getMethod("step_return");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);
				waitTxDone();

				txPut(conn, "threads");

				TraceObject thread = Objects.requireNonNull(tb.objAny0("Processes[].Threads[]"));
				activate.invoke(Map.of("thread", thread));

				int initDepth = getDepth(conn);

				ret.invoke(Map.of("thread", thread));

				int finalDepth = getDepth(conn);
				assertEquals(initDepth - 1, finalDepth);
			}
			conn.success();
		}
	}

	@Test
	public void testBreakAddress() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod breakAddress = conn.getMethod("break_address");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());

				TraceObject proc = Objects.requireNonNull(tb.objAny0("Processes[]"));
				long address = Long.decode(conn.executeCapture("dis -c1 -n main").split("\\s+")[1]);
				breakAddress.invoke(Map.of("process", proc, "address", tb.addr(address)));

				String out = conn.executeCapture("breakpoint list");
				assertThat(out, containsString("main"));
				assertThat(out, containsString(Long.toHexString(address)));
			}
			conn.success();
		}
	}

	@Test
	public void testBreakExpression() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod breakExpression = conn.getMethod("break_expression");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);

				breakExpression.invoke(Map.of("expression", "main"));

				String out = conn.executeCapture("breakpoint list");
				assertThat(out, containsString("main"));
			}
			conn.success();
		}
	}

	//@Test  stderr getting populated with warning about exhausted hardware breakpoints
	//   Are hardware breakpoints available on our VMs?
	public void testBreakHardwareAddress() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod breakAddress = conn.getMethod("break_hw_address");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);

				TraceObject proc = Objects.requireNonNull(tb.objAny0("Processes[]"));
				long address = Long.decode(conn.executeCapture("dis -c1 -n main").split("\\s+")[1]);
				breakAddress.invoke(Map.of("process", proc, "address", tb.addr(address)));

				String out = conn.executeCapture("breakpoint list");
				assertThat(out, containsString(Long.toHexString(address)));
			}
			conn.success();
		}
	}

	//@Test There appear to be issues with hardware register availability in our virtual environments
	public void testBreakHardwareExpression() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod breakExpression = conn.getMethod("break_hw_expression");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);

				breakExpression.invoke(Map.of("expression", "`(void(*)())main`"));

				String out = conn.executeCapture("breakpoint list");
				long address = Long.decode(conn.executeCapture("dis -c1 -n main").split("\\s+")[1]);
				//NB: a little odd that this isn't in hex
				assertThat(out, containsString(Long.toString(address)));
			}
			conn.success();
		}
	}

	@Test
	public void testBreakReadRange() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod breakRange = conn.getMethod("break_read_range");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);

				TraceObject proc = Objects.requireNonNull(tb.objAny0("Processes[]"));
				long address = Long.decode(conn.executeCapture("dis -c1 -n main").split("\\s+")[1]);
				AddressRange range = tb.range(address, address + 0); // length 1
				breakRange.invoke(Map.of("process", proc, "range", range));

				String out = conn.executeCapture("watchpoint list");
				assertThat(out, anyOf(
					containsString("0x%x".formatted(address)),
					containsString("0x%08x".formatted(address))));
				assertThat(out, containsString("size = 1"));
				assertThat(out, containsString("type = r"));
			}
			conn.success();
		}
	}

	@Test
	public void testBreakReadExpression() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod breakExpression = conn.getMethod("break_read_expression");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());

				breakExpression.invoke(Map.of(
					"expression", "`(void(*)())main`",
					"size", "1"));
				long address = Long.decode(conn.executeCapture("dis -c1 -n main").split("\\s+")[1]);

				String out = conn.executeCapture("watchpoint list");
				assertThat(out, containsString(Long.toHexString(address)));
				assertThat(out, containsString("type = r"));
			}
			conn.success();
		}
	}

	@Test
	public void testBreakWriteRange() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod breakRange = conn.getMethod("break_write_range");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);

				TraceObject proc = Objects.requireNonNull(tb.objAny0("Processes[]"));
				long address = Long.decode(conn.executeCapture("dis -c1 -n main").split("\\s+")[1]);
				AddressRange range = tb.range(address, address + 0); // length 1
				breakRange.invoke(Map.of("process", proc, "range", range));

				String out = conn.executeCapture("watchpoint list");
				assertThat(out, anyOf(
					containsString("0x%x".formatted(address)),
					containsString("0x%08x".formatted(address))));
				assertThat(out, containsString("size = 1"));
				assertThat(out, anyOf(
					containsString("type = w"),
					containsString("type = m")));
			}
			conn.success();
		}
	}

	@Test
	public void testBreakWriteExpression() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod breakExpression = conn.getMethod("break_write_expression");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());

				breakExpression.invoke(Map.of(
					"expression", "`(void(*)())main`",
					"size", "1"));
				long address = Long.decode(conn.executeCapture("dis -c1 -n main").split("\\s+")[1]);

				String out = conn.executeCapture("watchpoint list");
				assertThat(out, containsString(Long.toHexString(address)));
				assertThat(out, anyOf(
					containsString("type = w"),
					containsString("type = m")));
			}
			conn.success();
		}
	}

	@Test
	public void testBreakAccessRange() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod breakRange = conn.getMethod("break_access_range");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);

				TraceObject proc = Objects.requireNonNull(tb.objAny0("Processes[]"));
				long address = Long.decode(conn.executeCapture("dis -c1 -n main").split("\\s+")[1]);
				AddressRange range = tb.range(address, address + 0); // length 1
				breakRange.invoke(Map.of("process", proc, "range", range));

				String out = conn.executeCapture("watchpoint list");
				assertThat(out, anyOf(
					containsString("0x%x".formatted(address)),
					containsString("0x%08x".formatted(address))));
				assertThat(out, containsString("size = 1"));
				assertThat(out, containsString("type = rw"));
			}
			conn.success();
		}
	}

	@Test
	public void testBreakAccessExpression() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod breakExpression = conn.getMethod("break_access_expression");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());

				breakExpression.invoke(Map.of(
					"expression", "`(void(*)())main`",
					"size", "1"));
				long address = Long.decode(conn.executeCapture("dis -c1 -n main").split("\\s+")[1]);

				String out = conn.executeCapture("watchpoint list");
				assertThat(out, containsString(Long.toHexString(address)));
				assertThat(out, containsString("type = rw"));
			}
			conn.success();
		}
	}

	// NB: not really equivalent to gdb's "catch" but...
	@Test
	public void testBreakException() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod breakExc = conn.getMethod("break_exception");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());

				breakExc.invoke(Map.of("lang", "C++"));

				String out = conn.executeCapture("breakpoint list");
				assertThat(out, containsString("Exception"));
				assertThat(out, containsString("__cxa_throw"));
			}
			conn.success();
		}
	}

	@Test
	public void testToggleBreakpoint() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod toggleBreakpoint = conn.getMethod("toggle_breakpoint");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);

				conn.execute("breakpoint set -n main");
				txPut(conn, "breakpoints");
				TraceObject bpt = Objects.requireNonNull(tb.objAny0("Processes[].Breakpoints[]"));

				toggleBreakpoint.invoke(Map.of("breakpoint", bpt, "enabled", false));

				String out = conn.executeCapture("breakpoint list");
				assertThat(out, containsString("disabled"));
			}
			conn.success();
		}
	}

	@Test
	public void testToggleBreakpointLocation() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod toggleBreakpointLocation = conn.getMethod("toggle_breakpoint_location");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);

				conn.execute("breakpoint set -n main");
				txPut(conn, "breakpoints");

				TraceObject loc = Objects.requireNonNull(tb.objAny0("Processes[].Breakpoints[][]"));

				toggleBreakpointLocation.invoke(Map.of("location", loc, "enabled", false));

				String out = conn.executeCapture("breakpoint list");
				assertThat(out, containsString("disabled"));
			}
			conn.success();
		}
	}

	@Test
	public void testDeleteBreakpoint() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod deleteBreakpoint = conn.getMethod("delete_breakpoint");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);

				conn.execute("breakpoint set -n main");
				txPut(conn, "breakpoints");
				TraceObject bpt = Objects.requireNonNull(tb.objAny0("Processes[].Breakpoints[]"));

				deleteBreakpoint.invoke(Map.of("breakpoint", bpt));

				String out = conn.executeCapture("breakpoint list");
				assertThat(out, containsString("No breakpoints"));
			}
			conn.success();
		}
	}

	@Test
	public void testDeleteWatchpoint() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");

			RemoteMethod breakExpression = conn.getMethod("break_read_expression");
			RemoteMethod deleteWatchpoint = conn.getMethod("delete_watchpoint");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());

				breakExpression.invoke(Map.of(
					"expression", "`(void(*)())main`",
					"size", "1"));
				long address = Long.decode(conn.executeCapture("dis -c1 -n main").split("\\s+")[1]);

				String out = conn.executeCapture("watchpoint list");
				assertThat(out, containsString(Long.toHexString(address)));

				txPut(conn, "watchpoints");
				TraceObject wpt = Objects.requireNonNull(tb.objAny0("Processes[].Watchpoints[]"));

				deleteWatchpoint.invoke(Map.of("watchpoint", wpt));

				out = conn.executeCapture("watchpoint list");
				assertThat(out, containsString("No watchpoints"));
			}
			conn.success();
		}
	}

	@Test
	public void testWriteMemUpdatesTrace() throws Exception {
		try (LldbAndConnection conn = startAndConnectLldb()) {
			start(conn, getSpecimenPrint());
			txPut(conn, "processes");
			try (ManagedDomainObject<Trace> mdo = openTrace(projectName("expPrint"))) {
				tb = new ToyDBTraceBuilder(mdo.get());
				waitStopped(conn);
				waitTxDone();
				long offset = ((Number) conn.pyeval(
					"util.get_target().FindSymbols('overwrite').GetContextAtIndex(0)" +
						".GetSymbol().GetStartAddress().GetLoadAddress(util.get_target())"))
								.longValue();
				Address address = tb.addr(offset);
				byte[] data = { 1, 2, 3, 4 };
				AddressRange range = new AddressRangeImpl(address, data.length);
				TraceObject process = Objects.requireNonNull(tb.objAny0("Processes[]"));
				long snap = ((Number) conn.pyeval("commands.STATE.require_trace().snap()"))
						.longValue();
				// Record the original target bytes so we can verify write_mem replaces them in the trace.
				conn.getMethod("read_mem").invoke(Map.of("process", process, "range", range));
				ByteBuffer buffer = ByteBuffer.allocate(data.length);
				tb.trace.getMemoryManager().getBytes(snap, address, buffer);
				assertArrayEquals(new byte[] { 'H', 'e', 'l', 'l' }, buffer.array());

				conn.getMethod("write_mem")
						.invoke(Map.of("process", process, "address", address, "data", data));
				waitTxDone();

				// No refresh or target read may repair the trace before these assertions.
				buffer.clear();
				tb.trace.getMemoryManager().getBytes(snap, address, buffer);
				assertArrayEquals(data, buffer.array());
				for (int i = 0; i < data.length; i++) {
					assertEquals(TraceMemoryState.KNOWN,
						tb.trace.getMemoryManager().getState(snap, address.add(i)));
				}
				assertEquals(snap, tb.trace.getTimeManager().getMaxSnap().longValue());
				assertArrayEquals(data, (byte[]) conn.pyeval(
					"util.get_process().ReadMemory(0x%x, %d, lldb.SBError())"
							.formatted(offset, data.length)));
			}
			conn.success();
		}
	}

	private void start(LldbAndConnection conn, String obj) {
		conn.execute("file " + obj);
		conn.execute("ghidra trace start");
		conn.execute("process launch --stop-at-entry");
		conn.execute("ghidra trace sync-enable");
		conn.execute("ghidra trace sync-synth-stopped");
	}

	private void txPut(LldbAndConnection conn, String obj) {
		conn.execute("ghidra trace tx-start 'Tx'");
		conn.execute("ghidra trace put-" + obj);
		conn.execute("ghidra trace tx-commit");
	}

	private void txCreate(LldbAndConnection conn, String path) {
		conn.execute("ghidra trace tx-start 'Fake'");
		conn.execute("ghidra trace create-obj %s".formatted(path));
		conn.execute("ghidra trace tx-commit");
	}

	private void breakAt(LldbAndConnection conn, String fn) {
		conn.execute("ghidra trace sync-enable");
		conn.execute("breakpoint set -n " + fn);
		conn.execute("script lldb.debugger.SetAsync(False)");
		conn.execute("run");
	}

	private int getDepth(LldbAndConnection conn) {
		String[] split = conn.executeCapture("bt").split("\n");
		int initDepth = 0;
		for (String str : split) {
			if (str.contains("frame #")) {
				initDepth++;
			}
		}
		return initDepth;
	}

}
