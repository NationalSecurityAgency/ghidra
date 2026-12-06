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
package ghidra.app.plugin.core.analysis;

import java.io.File;
import java.io.IOException;
import java.util.Map;

import ghidra.app.services.*;
import ghidra.app.util.bin.format.dwarf.*;
import ghidra.app.util.bin.format.dwarf.attribs.DWARFAttributeId;
import ghidra.app.util.bin.format.dwarf.sectionprovider.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class DWARFAnalyzer extends AbstractAnalyzer {
	private static final String DWARF_LOADED_OPTION_NAME = "DWARF Loaded";
	private static final String DWARF_ANALYZER_NAME = "DWARF";
	private static final String DWARF_ANALYZER_DESCRIPTION =
		"Automatically extracts DWARF info from ELF/MachO/PE files.\n" +
			"Copies symbols from external debug files into the program.";


	/**
	 * Returns true if DWARF has already been imported into the specified program.
	 * 
	 * @param program {@link Program} to check
	 * @return true if DWARF has already been imported, false if not yet
	 */
	public static boolean isAlreadyImported(Program program) {
		Options options = program.getOptions(Program.PROGRAM_INFO);
		return options.getBoolean(DWARF_LOADED_OPTION_NAME, false);
	}

	private DWARFImportOptions importOptions = new DWARFImportOptions();
	private long lastTxId = -1;

	public DWARFAnalyzer() {
		super(DWARF_ANALYZER_NAME, DWARF_ANALYZER_DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setDefaultEnablement(true);
		setPriority(AnalysisPriority.FORMAT_ANALYSIS.after());
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean getDefaultEnablement(Program program) {
		// TODO: DWARF implementation needs improvements to handle Harvard Architectures properly
		// Currently unable to produce addresses which should refer to data space resulting in
		// improperly placed symbols, etc.
		Language language = program.getLanguage();
		return language.getDefaultSpace() == language.getDefaultDataSpace();
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {

		long txId = program.getCurrentTransactionInfo().getID();
		if (txId == lastTxId) {
			// Only run once per analysis session - as denoted by being in the same transaction
			return true;
		}
		lastTxId = txId;

		if (isAlreadyImported(program)) {
			Msg.info(this, "DWARF already imported, skipping.");
			return false;
		}

		DWARFSectionProvider dsp =
			DWARFSectionProviderFactory.createSectionProviderFor(program, monitor); // closed by DWARFProgram
		if (dsp == null) {
			Msg.info(this, "Unable to find DWARF information, skipping DWARF analysis");
			return false;
		}

		try {

			if (importOptions.isCopyExternalDebugFileSymbols() &&
				dsp instanceof ExternalDebugFileSectionProvider extDSP) {

				ExternalDebugFileSymbolImporter extDFSI = new ExternalDebugFileSymbolImporter(
					program, extDSP.getExternalProgram(), monitor);
				extDFSI.importSymbols(log);
			}

			boolean splitComplete = true;
			try (DWARFProgram prog = new DWARFProgram(program, importOptions, dsp)) {
				if (!prog.getRegisterMappings().isValid() && importOptions.isImportFuncs()) {
					log.appendMsg("No DWARF to Ghidra register mappings found for this program's " +
						"language [%s], function information may be incorrect / incomplete."
								.formatted(program.getLanguageID().getIdAsString()));
				}
				prog.init(monitor);

				DWARFImporter importer = new DWARFImporter(prog, monitor);
				DWARFImportSummary importResults = importer.performImport();
				importResults.logSummaryResults();

				Map<Long, DWARFCompilationUnit> skeletons =
					prog.getDIEContainer().getSkeletonsByDwoId();
				for (DWARFCompilationUnit skeleton : skeletons.values()) {
					monitor.checkCancelled();
					File dwoFile = findDWOFile(program, skeleton);
					if (dwoFile == null) {
						log.appendMsg("Unable to find split DWARF file for unit at 0x%x"
								.formatted(skeleton.getStartOffset()));
						splitComplete = false;
						continue;
					}
					try (DWARFProgram dwoProgram = new DWARFProgram(program, importOptions,
						new CompressedSectionProvider(new ElfDWOSectionProvider(dwoFile, dsp)))) {
						dwoProgram.getDIEContainer().setSkeletonsByDwoId(Map.of(skeleton.getDwoId(), skeleton));
						dwoProgram.init(monitor);
						boolean matched = dwoProgram.getCompilationUnits()
								.stream()
								.anyMatch(cu -> !cu.isTypeUnit() &&
									cu.getDwoId() == skeleton.getDwoId());
						if (!matched) {
							log.appendMsg("Split DWARF ID mismatch in " + dwoFile);
							splitComplete = false;
							continue;
						}
						new DWARFImporter(dwoProgram, monitor).performImport().logSummaryResults();
					}
					catch (IOException e) {
						log.appendMsg("Failed to import split DWARF file " + dwoFile + ": " + e);
						Msg.error(this, "Failed to import split DWARF file " + dwoFile, e);
						splitComplete = false;
					}
				}
			}
			Options propList = program.getOptions(Program.PROGRAM_INFO);
			propList.setBoolean(DWARF_LOADED_OPTION_NAME, splitComplete);
			dsp.updateProgramInfo(program);
			return splitComplete;
		}
		catch (CancelledException ce) {
			throw ce;
		}
		catch (DWARFException e) {
			log.appendMsg("Error during DWARFAnalyzer import: " + e.getMessage());
			Msg.error(this, "Error during DWARFAnalyzer import: " + e.getMessage());
		}
		catch (IOException e) {
			log.appendMsg("Error during DWARFAnalyzer import: " + e);
			Msg.error(this, "Error during DWARFAnalyzer import: ", e);
		}
		return false;
	}

	private File findDWOFile(Program program, DWARFCompilationUnit skeleton) {
		DIEAggregate root = skeleton.getCompUnitDIEA();
		String name = root.getString(DWARFAttributeId.DW_AT_dwo_name,
			root.getString(DWARFAttributeId.DW_AT_GNU_dwo_name, null));
		if (name == null) {
			return null;
		}
		File namedFile = new File(name);
		if (namedFile.isAbsolute() && namedFile.isFile()) {
			return namedFile;
		}
		String compDir = skeleton.getCompileDirectory();
		if (compDir != null) {
			File candidate = new File(compDir, name);
			if (candidate.isFile()) {
				return candidate;
			}
		}
		String executablePath = program.getExecutablePath();
		if (executablePath != null) {
			File executable = new File(executablePath);
			File candidate = new File(executable.getParentFile(), name);
			if (candidate.isFile()) {
				return candidate;
			}
		}
		return namedFile.isFile() ? namedFile : null;
	}

	@Override
	public boolean canAnalyze(Program program) {
		return DWARFProgram.isDWARF(program);
	}

	@Override
	public void registerOptions(Options options, Program program) {
		importOptions.registerOptions(options);
	}

	@Override
	public AnalysisOptionsUpdater getOptionsUpdater() {
		return importOptions.getOptionsUpdater();
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		importOptions.optionsChanged(options);
	}

}
