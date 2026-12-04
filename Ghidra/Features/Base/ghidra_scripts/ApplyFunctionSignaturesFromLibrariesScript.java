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
//Applies external library function signatures to the current program's functions
//@category Functions

import java.util.*;
import java.util.stream.Stream;

import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.script.GhidraScript;
import ghidra.features.base.values.GhidraValuesMap;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.util.GhidraProgramUtilities;
import util.CollectionUtils;

public class ApplyFunctionSignaturesFromLibrariesScript extends GhidraScript {

	private enum AnalysisChoice {
		NO_ANALYSIS,
		ONLY_IF_NEEDED,
		FORCE_REANALYSIS
	}

	/// Maps the project path of each program processed so far to the largest remaining recursion
	/// depth it was processed with, so that a library reachable through multiple paths (or a
	/// dependency cycle) is only analyzed, recursed into, and saved once
	private Map<String, Integer> processedDepths = new HashMap<>();

	private record LibInfo(String libName, DomainFile df) {}

	private AnalysisChoice analysisChoice;
	private boolean save;
	private int originalDepth;

	@Override
	public void run() throws Exception {
		if (currentProgram == null) {
			printerr("No current program.");
			return;
		}

		final String ANALYZE_PROMPT = "Analyze Libraries";
		final String RECURSION_PROMPT = "Recursively Apply Signatures to Libraries (depth)";
		final String SAVE_PROMPT = "Save Changes to Unopened Libraries";

		GhidraValuesMap values = new GhidraValuesMap();
		values.defineChoice(ANALYZE_PROMPT, AnalysisChoice.NO_ANALYSIS.name(),
			Stream.of(AnalysisChoice.values()).map(AnalysisChoice::name).toArray(String[]::new));
		values.defineInt(RECURSION_PROMPT, 0);
		values.defineBoolean(SAVE_PROMPT, false);
		values = askValues("Apply Function Signatures From Libraries", null, values);

		analysisChoice = AnalysisChoice.valueOf(values.getChoice(ANALYZE_PROMPT));
		save = values.getBoolean(SAVE_PROMPT);
		originalDepth = values.getInt(RECURSION_PROMPT);

		// Never process the main program as a library (i.e., a dependency cycle back to it)
		processedDepths.clear();
		processedDepths.put(currentProgram.getDomainFile().getPathname(), originalDepth);

		int unassociatedTotal = apply(currentProgram, originalDepth);

		if (unassociatedTotal > 0) {
			println("Some processed programs had missing library associations which could affect " +
				"how many library function signatures get applied.");
			println("To associate missing libraries to a program, in the program do " +
				"'File -> Load Libraries' or manually associate the libraries at " +
				"'Window -> External Programs'");
		}
	}

	/// Applies external function signatures to the given [Program] from its libraries.
	/// Several options may be passed in to control whether or not the libraries are first analyzed
	/// before retrieving their function signatures.
	/// 
	/// @param program The [Program] to receive the function signatures
	/// @param depth The current recursive signature depth:
	///   * 0: only apply signatures to the main program
	///   * 1: apply signatures to the main program and its direct library dependencies
	///   * 2: apply signatures to the main program, its direct library dependencies, and those 
	///        library's direct library dependencies
	///   * n: apply signatures to `n` levels
	/// @throws Exception if a problem occurred
	///
	private int apply(Program program, int depth) throws Exception {
		if (depth < 0) {
			return 0;
		}

		ExternalManager extMgr = program.getExternalManager();
		List<LibInfo> libInfos = new ArrayList<>();
		int unassociatedCount = 0;

		for (String libName : extMgr.getExternalLibraryNames()) {
			String libPath = extMgr.getExternalLibraryPath(libName);
			if (libPath == null) {
				unassociatedCount++;
				continue;
			}
			DomainFile df = state.getProject().getProjectData().getFile(libPath);
			if (df == null) {
				unassociatedCount++;
				continue;
			}
			libInfos.add(new LibInfo(libName, df));
		}

		log(depth, "Applying function signatures to %s at depth %d...".formatted(program.getName(),
			originalDepth - depth));
		if (unassociatedCount > 0) {
			logIndent(depth, "Skipping %d unassociated libraries".formatted(unassociatedCount));
		}

		for (LibInfo libInfo : libInfos) {	
			DomainFile df = libInfo.df();
			String libName = libInfo.libName();
			String libPath = df.getPathname();

			logIndent(depth, "Opening %s...".formatted(libPath));

			DomainObject obj = null;
			try {
				obj = df.getDomainObject(this, false, false, monitor);

				if (!(obj instanceof Program lib)) {
					continue;
				}

				// A library already processed with at least this much remaining depth has nothing
				// left to do but supply its signatures to this program
				Integer processedDepth = processedDepths.get(libPath);
				if (processedDepth != null && processedDepth >= depth - 1) {
					logIndent(depth, "%s has already been processed".formatted(libPath));
					applySignatures(program, lib, extMgr.getExternalLocations(libName), depth);
					continue;
				}
				processedDepths.put(libPath, depth - 1);

				// Only analyze on the first visit (a revisit just has more depth to recurse into)
				boolean libAnalyzed = GhidraProgramUtilities.isAnalyzed(lib);
				if (processedDepth == null) {
					if (!libAnalyzed) {
						logIndent(depth, "%s has not been analyzed".formatted(libPath));
					}
					if (analysisChoice == AnalysisChoice.FORCE_REANALYSIS ||
						(analysisChoice == AnalysisChoice.ONLY_IF_NEEDED && !libAnalyzed)) {
						analyzeLibrary(lib, depth);
					}
				}

				// Recursively apply signatures from the library's own dependencies to the library
				unassociatedCount += apply(lib, depth - 1);

				// Save the library (if the user set the option)
				if (save && lib.isChanged()) {
					saveLibrary(lib, depth);
				}

				// Apply the function signatures
				applySignatures(program, lib, extMgr.getExternalLocations(libName), depth);
			}
			finally {
				if (obj != null) {
					obj.release(this);
				}
			}
		}

		return unassociatedCount;
	}

	/// Analyzes the given [library][Program]
	///
	/// @param lib The [library][Program] to analyze
	/// @param depth The current recursive signature depth:
	private void analyzeLibrary(Program lib, int depth) {
		int id = lib.startTransaction("Library Analysis");
		try {
			logIndent(depth, "Analyzing %s...".formatted(lib.getPath()));
			// Blocks until analysis completes, even if the library is open in a tool and
			// analysis therefore runs on that tool's background thread
			analyzeAll(lib);
			if (!monitor.isCancelled()) {
				GhidraProgramUtilities.markProgramAnalyzed(lib);
			}
		}
		finally {
			lib.endTransaction(id, true);
		}
	}

	/// Attempts to save the given [library][Program]. If the [library][Program] is open in another 
	/// tool, the save is not attempted and a message is printed so the user knows they must save
	/// it manually if they want to.
	/// 
	/// @param lib The [library][Program] to save
	/// @param depth The current recursive signature depth
	private void saveLibrary(Program lib, int depth) {
		String libPath = lib.getPath();
		boolean isOpenElsewhere =
			lib.getConsumerList().stream().anyMatch(consumer -> consumer != this);
		if (isOpenElsewhere) {
			// A tool (e.g., the CodeBrowser) may be modifying it in the background;
			// leave saving to the user
			logIndent(depth, "%s is open in a tool...not saving".formatted(libPath));
		}
		else {
			logIndent(depth, "Saving %s...".formatted(libPath));
			try {
				saveProgram(lib);
			}
			catch (Exception e) {
				logErrIndent(depth, "Failed to save %s: %s".formatted(libPath, e.getMessage()));
			}
		}
	}

	/// Applies external function signatures from the given [library][Program] to the given
	/// [Program], if they are not of type [SourceType#DEFAULT]
	///
	/// @param program The [Program] to receive the function signatures
	/// @param lib The [library][Program] to get the function signatures from
	/// @param extLocIter The external locations associated with the given [library][Program]
	/// @param depth The current recursive signature depth
	/// @throws Exception if a problem occurred
	private void applySignatures(Program program, Program lib, ExternalLocationIterator extLocIter,
			int depth) throws Exception {
		// The current program is already in the script's transaction; any other program (i.e., a
		// library reached through recursion) needs its own
		int id =
			program == currentProgram ? -1 : program.startTransaction("Apply Function Signatures");
		try {
			for (ExternalLocation extLoc : CollectionUtils.asIterable(extLocIter)) {
				monitor.checkCancelled();
				Function exeFunc = extLoc.getFunction();
				if (exeFunc == null) {
					continue;
				}
				for (Symbol symbol : lib.getSymbolTable().getSymbols(extLoc.getLabel())) {
					if (!(symbol.getObject() instanceof Function libFunc)) {
						continue;
					}

					// Only propagate signatures that something actually established (analysis,
					// import, the user, or a deeper library). This lets an unanalyzed library
					// pass along signatures it received from its own dependencies without
					// clobbering anything with its default signatures.
					if (libFunc.getSignatureSource() == SourceType.DEFAULT) {
						continue;
					}

					Address addr = exeFunc.getEntryPoint();
					FunctionSignature exeSig = exeFunc.getSignature();
					FunctionSignature libSig = libFunc.getSignature();

					if (exeSig.isEquivalentSignature(libSig)) {
						continue;
					}
					logIndent(depth, "In %s, applying from %s at %s: %s --> %s"
							.formatted(program.getName(), lib.getName(), addr, exeSig, libSig));
					new ApplyFunctionSignatureCmd(addr, libSig, SourceType.ANALYSIS)
							.applyTo(program, monitor);
				}
			}
		}
		finally {
			if (id != -1) {
				program.endTransaction(id, true);
			}
		}
	}

	private void log(int depth, String msg) {
		println(formatMsg(depth, false, msg));
	}

	private void logIndent(int depth, String msg) {
		println(formatMsg(depth, true, msg));
	}

	private void logErrIndent(int depth, String msg) {
		printerr(formatMsg(depth, true, msg));
	}

	private String formatMsg(int depth, boolean indent, String msg) {
		if (indent) {
			depth -= 1;
		}
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < originalDepth - depth + 1; i++) {
			sb.append("|");
			if (i < originalDepth - depth) {
				sb.append(" ");
			}
		}
		sb.append("____");
		sb.append(msg);
		return sb.toString();
	}
}
