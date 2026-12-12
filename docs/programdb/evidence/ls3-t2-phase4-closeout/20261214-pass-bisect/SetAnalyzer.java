// Mechanism-B first-diverging-pass bisection: toggle one analyzer by exact
// registration name before analysis runs. Usage (as -preScript):
//   SetAnalyzer.java <AnalyzerName> <true|false>
// The option key is the analyzer registration name under
// Program.ANALYSIS_PROPERTIES (AnalysisScheduler.java:130-140
// registerOption(analyzer.getName(), ...) / optionsChanged reads
// options.getBoolean(analyzer.getName(), defaultEnablement)).
// HeadlessAnalyzer calls initializeOptions() before preScripts and again
// after (HeadlessAnalyzer.java:1012-1063), so this write is honored.
//@category Storage
import ghidra.app.script.GhidraScript;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.listing.Program;

public class SetAnalyzer extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 2) {
			throw new IllegalArgumentException(
				"usage: SetAnalyzer.java <AnalyzerName> <true|false>");
		}
		String name = args[0];
		boolean enabled = Boolean.parseBoolean(args[1]);
		Program program = currentProgram;
		program.getOptions(Program.ANALYSIS_PROPERTIES).setBoolean(name, enabled);
		AutoAnalysisManager.getAnalysisManager(program).initializeOptions();
		println("SETANALYZER name=" + name + " enabled=" + enabled);
	}
}
