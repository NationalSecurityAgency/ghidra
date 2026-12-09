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
// Reports the CodeManager projection counters for the current program, without
// touching the listing.
//
// Why this exists: the LS-2 code slice was accepted on row equivalence, but it
// was never timed end to end. A wall-clock A/B over a whole analysis cannot
// resolve a sub-second effect (the L1 gate MDE was 5.80 s), so the honest way to
// size the effect is to count the reads the projection actually serves and
// multiply by the per-read delta measured in isolation
// (db.TmpL1VsL2Bench: L2 688.0 ns vs L1 1168.5 ns, -480.6 ns/read).
//
// Usage, as a postScript after -process or -import:
//   -postScript CodeReadCounters.java <output-file>
//
// The output is one COUNTERS line, so two runs can be diffed mechanically.
//@category Program

import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.code.CodeManager;

public class CodeReadCounters extends GhidraScript {

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 1) {
			throw new IllegalArgumentException("usage: CodeReadCounters.java <output-file>");
		}
		Path out = Paths.get(args[0]).toAbsolutePath();
		Files.createDirectories(out.getParent());

		ProgramDB program = (ProgramDB) currentProgram;
		CodeManager codeMgr = program.getCodeManager();

		String line = "COUNTERS"
			+ " program=" + currentProgram.getName()
			+ " requested=" + Boolean.getBoolean("ghidra.db.nativeCode.enabled")
			+ " active=" + codeMgr.isNativeCodeActive()
			+ " fallbackWarnings=" + codeMgr.getFallbackWarnings()
			+ " javaPointReads=" + codeMgr.getJavaPointReads()
			+ " javaIterationReads=" + codeMgr.getJavaIterationReads()
			+ " nativePointReads=" + codeMgr.getNativePointReads()
			+ " nativeIterationBatches=" + codeMgr.getNativeIterationBatches()
			+ " nativeIterationRows=" + codeMgr.getNativeIterationRows();

		try (BufferedWriter w = Files.newBufferedWriter(out, StandardCharsets.UTF_8)) {
			w.write(line);
			w.write('\n');
		}
		println("CODE_READ_COUNTERS " + out);
		println(line);
	}
}
