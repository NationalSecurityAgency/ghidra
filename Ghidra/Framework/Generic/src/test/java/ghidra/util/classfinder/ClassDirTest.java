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
package ghidra.util.classfinder;

import static org.junit.Assert.*;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.stream.Collectors;

import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

public class ClassDirTest extends AbstractGenericTest {

	// Note: "Initializer" is an extension point suffix defined by the Generic module

	@Test
	public void testScan() throws Exception {
		File root = createTempDirectory("ClassDirTest");
		createFile(root, "TopInitializer.class");
		createFile(root, "a/b/DeepInitializer.class");
		createFile(root, "a/b/NotAnExtensionPointXyz.class");
		createFile(root, "a/Outer$InnerInitializer.class");
		createFile(root, "a/TextInitializer.txt");
		createFile(root, "x.y/DottedInitializer.class");
		createFile(root, "a/d$d/DollarInitializer.class");

		List<ClassFileInfo> list = new ArrayList<>();
		new ClassDir(root, "module", TaskMonitor.DUMMY).getClasses(list, TaskMonitor.DUMMY);

		String path = root.getAbsolutePath();
		assertEquals(
			Set.of(new ClassFileInfo(path, "TopInitializer", "Initializer", "module"),
				new ClassFileInfo(path, "a.b.DeepInitializer", "Initializer", "module")),
			list.stream().collect(Collectors.toSet()));
	}

	@Test
	public void testScanCancelled() throws Exception {
		File root = createTempDirectory("ClassDirTest");
		TaskMonitor monitor = new TaskMonitorAdapter(true);
		monitor.cancel();
		assertThrows(CancelledException.class, () -> new ClassDir(root, "", monitor));
	}

	private void createFile(File root, String relativePath) throws Exception {
		Path path = root.toPath().resolve(relativePath);
		Files.createDirectories(path.getParent());
		Files.createFile(path);
	}
}
