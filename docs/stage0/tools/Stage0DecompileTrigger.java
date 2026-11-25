//@category Stage0
// Trigger decompilation on every function in the current program.
// Used to drive the Stage 0 capture proxy through a real end-to-end DecompileProcess session.

import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.util.task.TaskMonitor;

public class Stage0DecompileTrigger extends GhidraScript {

	@Override
	public void run() throws Exception {
		DecompInterface decompiler = new DecompInterface();
		try {
			if (!decompiler.openProgram(currentProgram)) {
				print("Stage0: openProgram FAILED");
				return;
			}
			decompiler.toggleSyntaxTree(true);   // request p-code / syntax tree too
			FunctionIterator funcs = currentProgram.getListing().getFunctions(true);
			int n = 0;
			while (funcs.hasNext() && n < 5) {
				Function f = funcs.next();
				DecompileResults r = decompiler.decompileFunction(f, 120, TaskMonitor.DUMMY);
				String c = r.getDecompiledFunction() == null ? "<null>"
				                                            : r.getDecompiledFunction().getC();
				print("Stage0 decompiled " + f.getEntryPoint() + " len=" + (c == null ? -1 : c.length()));
				n++;
			}
			print("Stage0: decompiled " + n + " functions");
		}
		finally {
			decompiler.dispose();
		}
	}
}
