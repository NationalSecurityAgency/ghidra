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
package ghidra.app.plugin.core.datamgr;

import static org.junit.Assert.*;

import java.io.IOException;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.junit.Test;

import generic.jar.ResourceFile;
import generic.test.AbstractGenericTest;
import ghidra.framework.Application;
import ghidra.program.database.dtarchive.DataTypeArchiveFactory;
import ghidra.program.model.data.*;
import ghidra.program.model.dtarchive.ArchiveWarning;
import ghidra.program.model.dtarchive.FileDataTypeArchive;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.lang.ProgramArchitecture;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.VersionException;
import ghidra.util.task.TaskMonitor;

public class DataTypeArchiveIDTest extends AbstractGenericTest {

	private static final String WIN_VS12_32_GDT_PATH = "typeinfo/win32/windows_vs12_32.gdt";
	private static final String WIN_VS12_64_GDT_PATH = "typeinfo/win32/windows_vs12_64.gdt";
	private static final String GENERIC_CLIB_32_GDT_PATH = "typeinfo/generic/generic_clib.gdt";
	private static final String GENERIC_CLIB_64_GDT_PATH = "typeinfo/generic/generic_clib_64.gdt";
	private static final String MAC_OS_10_9_GDT_PATH = "typeinfo/mac_10.9/mac_osx.gdt";

	//@formatter:off
	private static final Map<String, String> archiveIdMap = Map.ofEntries(
			Map.entry(WIN_VS12_32_GDT_PATH, "2644092282468053077"),
			Map.entry(WIN_VS12_64_GDT_PATH, "3193696833254024484"),
			Map.entry(GENERIC_CLIB_32_GDT_PATH, "2644097909188870631"),
			Map.entry(GENERIC_CLIB_64_GDT_PATH, "3193699959493190971"),
			Map.entry(MAC_OS_10_9_GDT_PATH, "2650667045259492112"),
			Map.entry("typeinfo/golang/golang_1.15_anybit_any.gdt", "3600806988729184131"),
			Map.entry("typeinfo/golang/golang_1.16_anybit_any.gdt", "3597021567582750001"),
			Map.entry("typeinfo/golang/golang_1.17_anybit_any.gdt", "3533627828569507753"),
			Map.entry("typeinfo/golang/golang_1.18_anybit_any.gdt", "3528902399865061936"),
			Map.entry("typeinfo/golang/golang_1.19_anybit_any.gdt", "3533812166493410774"),
			Map.entry("typeinfo/golang/golang_1.20_anybit_any.gdt", "3533817003441909616"),
			Map.entry("typeinfo/golang/golang_1.21_anybit_any.gdt", "3574190573109087960"),
			Map.entry("typeinfo/golang/golang_1.22_anybit_any.gdt", "3596108668808850319"),
			Map.entry("typeinfo/golang/golang_1.23_anybit_any.gdt", "3629085086035854850"));
	//@formatter:on

	private Map<ResourceFile, String> getCurrentGdts() {
		return Application.findFilesByExtensionInApplication(".gdt")
				.stream()
				.filter(f -> f.getAbsolutePath().replace('\\', '/').contains("/data/typeinfo/"))
				.collect(Collectors.toMap(Function.identity(), f -> getGdtUniversalId(f)));
	}

	private String getGdtUniversalId(ResourceFile gdtFile) {
		FileDataTypeArchive archive = null;
		try {
			archive = DataTypeArchiveFactory.openReadOnly(gdtFile, this, TaskMonitor.DUMMY);
			assertEquals(archive.getWarningMessage(true), ArchiveWarning.NONE,
				archive.getWarning());
			return archive.getUniversalID().toString();
		}
		catch (IOException | VersionException | CancelledException e) {
			return "failed to read " + gdtFile.getName();
		}
		finally {
			archive.release(this);
		}
	}

	private String getGdtRelativePath(ResourceFile gdtFile) {
		String path = gdtFile.getAbsolutePath().replace('\\', '/');
		int ix = path.indexOf("/typeinfo/");
		path = path.substring(ix + 1);
		return path;
	}

	@Test
	public void testArchiveIDMatch() {

		Map<ResourceFile, String> currentGdts = getCurrentGdts();
		Set<String> notFound = new HashSet<>(archiveIdMap.keySet());
		for (ResourceFile gdtFile : currentGdts.keySet()) {
			String currentID = currentGdts.get(gdtFile);

			String gdtRelativePath = getGdtRelativePath(gdtFile);
			String oldID = archiveIdMap.get(gdtRelativePath);
			if (oldID == null) {
				fail("New archive added, test must be updated: %s, ID: %s"
						.formatted(gdtRelativePath, currentID));
			}

			notFound.remove(gdtRelativePath);

			assertEquals("Archive UniversalID mismatch: " + gdtRelativePath, oldID, currentID);
		}

		if (!notFound.isEmpty()) {
			System.out.println("The following standard archives were not found:");
			for (String p : notFound) {
				System.out.println("missing archive: " + p);
			}
			fail("One or more standard archives are missing");
		}

	}

	private void verifyArchive(DataType dt, String gdtPath) {
		SourceArchive sourceArchive = dt.getSourceArchive();
		assertEquals(archiveIdMap.get(gdtPath), sourceArchive.getSourceArchiveID().toString());
		int ix = gdtPath.lastIndexOf('/');
		String gdtName = gdtPath.substring(ix + 1);
		ix = gdtName.indexOf(".gdt");
		gdtName = gdtName.substring(0, ix); // strip-off file extension
		assertEquals(gdtName, sourceArchive.getName());
	}

	@Test
	public void spotCheckWindowsVS12_32() throws Exception {
		ResourceFile gdtFile = Application.getModuleDataFile(WIN_VS12_32_GDT_PATH);
		FileDataTypeArchive archive =
			DataTypeArchiveFactory.openReadOnly(gdtFile, this, TaskMonitor.DUMMY);
		DataTypeManager dtm = archive.getDataTypeManager();
		assertEquals(ArchiveWarning.NONE, archive.getWarning());
		try {
			DataType dt = dtm.getDataType("/winsock.h/fd_set");
			assertNotNull(dt);
			assertEquals("2592696207400888580", dt.getUniversalID().toString());
			verifyArchive(dt, WIN_VS12_32_GDT_PATH);

			ProgramArchitecture arch = archive.getProgramArchitecture();
			assertNotNull("Missing archive architecture", arch);
			LanguageCompilerSpecPair lcs = arch.getLanguageCompilerSpecPair();
			assertEquals("x86:LE:32:default", lcs.getLanguageID().toString());
			assertEquals("windows", lcs.getCompilerSpecID().toString());
		}
		finally {
			archive.release(this);
		}
	}

	@Test
	public void spotCheckWindowsVS12_64() throws Exception {
		ResourceFile gdtFile = Application.getModuleDataFile(WIN_VS12_64_GDT_PATH);
		FileDataTypeArchive archive =
			DataTypeArchiveFactory.openReadOnly(gdtFile, this, TaskMonitor.DUMMY);
		DataTypeManager dtm = archive.getDataTypeManager();
		assertEquals(ArchiveWarning.NONE, archive.getWarning());
		try {
			DataType dt = dtm.getDataType("/winsock.h/fd_set");
			assertNotNull(dt);
			assertEquals("3193696894570554681", dt.getUniversalID().toString());
			verifyArchive(dt, WIN_VS12_64_GDT_PATH);

			ProgramArchitecture arch = archive.getProgramArchitecture();
			assertNotNull("Missing archive architecture", arch);
			LanguageCompilerSpecPair lcs = arch.getLanguageCompilerSpecPair();
			assertEquals("x86:LE:64:default", lcs.getLanguageID().toString());
			assertEquals("windows", lcs.getCompilerSpecID().toString());
		}
		finally {
			archive.release(this);
		}
	}

	@Test
	public void spotCheckGenericCLib32() throws Exception {
		ResourceFile gdtFile = Application.getModuleDataFile(GENERIC_CLIB_32_GDT_PATH);
		FileDataTypeArchive archive =
			DataTypeArchiveFactory.openReadOnly(gdtFile, this, TaskMonitor.DUMMY);
		DataTypeManager dtm = archive.getDataTypeManager();
		assertEquals(ArchiveWarning.NONE, archive.getWarning());
		try {
			DataType dt = dtm.getDataType("/select.h/fd_set");
			assertNotNull(dt);
			assertEquals("2592696207400888580", dt.getUniversalID().toString());
			verifyArchive(dt, GENERIC_CLIB_32_GDT_PATH);

			ProgramArchitecture arch = archive.getProgramArchitecture();
			assertNotNull("Missing archive architecture", arch);
			LanguageCompilerSpecPair lcs = arch.getLanguageCompilerSpecPair();
			assertEquals("x86:LE:32:default", lcs.getLanguageID().toString());
			assertEquals("gcc", lcs.getCompilerSpecID().toString());
		}
		finally {
			archive.release(this);
		}
	}

	@Test
	public void spotCheckGenericCLib64() throws Exception {
		ResourceFile gdtFile = Application.getModuleDataFile(GENERIC_CLIB_64_GDT_PATH);
		FileDataTypeArchive archive =
			DataTypeArchiveFactory.openReadOnly(gdtFile, this, TaskMonitor.DUMMY);
		DataTypeManager dtm = archive.getDataTypeManager();

		assertEquals(ArchiveWarning.NONE, archive.getWarning());
		try {
			DataType dt = dtm.getDataType("/select.h/fd_set");
			assertNotNull(dt);
			assertEquals("3193700096632251689", dt.getUniversalID().toString());
			verifyArchive(dt, GENERIC_CLIB_64_GDT_PATH);

			ProgramArchitecture arch = archive.getProgramArchitecture();
			assertNotNull("Missing archive architecture", arch);
			LanguageCompilerSpecPair lcs = arch.getLanguageCompilerSpecPair();
			assertEquals("x86:LE:64:default", lcs.getLanguageID().toString());
			assertEquals("gcc", lcs.getCompilerSpecID().toString());
		}
		finally {
			archive.release(this);
		}
	}

	@Test
	public void spotCheckMacOS10_9() throws Exception {
		ResourceFile gdtFile = Application.getModuleDataFile(MAC_OS_10_9_GDT_PATH);
		FileDataTypeArchive archive =
			DataTypeArchiveFactory.openReadOnly(gdtFile, this, TaskMonitor.DUMMY);
		DataTypeManager dtm = archive.getDataTypeManager();

		assertEquals(ArchiveWarning.NONE, archive.getWarning());
		try {
			DataType dt = dtm.getDataType("/_fd_def.h/fd_set");
			assertNotNull(dt);
			assertEquals("3015963966244190568", dt.getUniversalID().toString());
			verifyArchive(dt, MAC_OS_10_9_GDT_PATH);
		}
		finally {
			archive.release(this);
		}
	}

}
