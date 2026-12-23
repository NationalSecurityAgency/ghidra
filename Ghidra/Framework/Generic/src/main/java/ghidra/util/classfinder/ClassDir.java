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

import java.io.File;
import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;

import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

class ClassDir implements ClassLocation {

	private File dir;
	private String modulePath;
	private Set<ClassFileInfo> classes = new HashSet<>();

	ClassDir(File dir, String modulePath, TaskMonitor monitor) throws CancelledException {
		this.dir = dir;
		this.modulePath = modulePath;
		scanDir(monitor);
	}

	@Override
	public void getClasses(List<ClassFileInfo> list, TaskMonitor monitor) {
		list.addAll(classes);
	}

	private void scanDir(TaskMonitor monitor) throws CancelledException {
		try {
			// Links are not followed here because doing so makes the walker perform extra file 
			// I/O on every directory to detect cycles.  The visitor handles links as needed.
			Files.walkFileTree(dir.toPath(), new ClassFileVisitor(monitor));
		}
		catch (IOException e) {
			Msg.error(this, "Error reading directory: " + dir, e);
		}
		monitor.checkCancelled();
	}

	@Override
	public String toString() {
		return dir.toString();
	}

	/**
	 * Collects the potential extension points found in a directory tree.
	 * <p>
	 * Note: File system queries can be slow (e.g., on Windows with anti-virus software), and there 
	 * may be tens of thousands of class files.  Rely on the attributes given to the visitor, which 
	 * some platforms obtain for free when listing a directory, rather than querying each file.
	 */
	private class ClassFileVisitor extends SimpleFileVisitor<Path> {

		private final Path root = dir.toPath();
		private final String rootPath = dir.getAbsolutePath();
		private final TaskMonitor monitor;

		ClassFileVisitor(TaskMonitor monitor) {
			this.monitor = monitor;
		}

		@Override
		public FileVisitResult preVisitDirectory(Path path, BasicFileAttributes attrs) {
			if (monitor.isCancelled()) {
				return FileVisitResult.TERMINATE;
			}
			if (path.equals(root)) {
				return FileVisitResult.CONTINUE;
			}
			if (!isPackageName(path.getFileName().toString())) {
				return FileVisitResult.SKIP_SUBTREE;
			}
			monitor.setMessage("Scanning package: " + toJavaName(path));
			return FileVisitResult.CONTINUE;
		}

		@Override
		public FileVisitResult visitFile(Path path, BasicFileAttributes attrs)
				throws IOException {
			if (monitor.isCancelled()) {
				return FileVisitResult.TERMINATE;
			}

			String filename = path.getFileName().toString();
			if (filename.endsWith(CLASS_EXT)) {
				String simpleName = removeClassExt(filename);
				String epName = ClassSearcher.getExtensionPointSuffix(simpleName);
				if (epName != null) {
					String className = removeClassExt(toJavaName(path));
					classes.add(new ClassFileInfo(rootPath, className, epName, modulePath));
				}
			}
			else if ((attrs.isSymbolicLink() || attrs.isOther()) &&
				(path.equals(root) || isPackageName(filename)) && Files.isDirectory(path)) {
				// Linked directory (e.g., symbolic link, Windows junction)
				Files.walkFileTree(path, EnumSet.of(FileVisitOption.FOLLOW_LINKS),
					Integer.MAX_VALUE, this);
			}
			return FileVisitResult.CONTINUE;
		}

		@Override
		public FileVisitResult visitFileFailed(Path path, IOException e) {
			Msg.debug(ClassDir.this, "Unable to read: " + path, e);
			return FileVisitResult.CONTINUE;
		}

		@Override
		public FileVisitResult postVisitDirectory(Path path, IOException e) {
			if (e != null) {
				Msg.debug(ClassDir.this, "Unable to fully read directory: " + path, e);
			}
			return FileVisitResult.CONTINUE;
		}

		private boolean isPackageName(String name) {
			// java can't handle dir names with '.'-- it conflicts with the package structure.
			// Names with '$' are never considered to be extension points.
			return !name.contains(".") && !name.contains("$");
		}

		private String toJavaName(Path path) {
			return root.relativize(path).toString().replace(File.separatorChar, '.');
		}

		private String removeClassExt(String name) {
			return name.substring(0, name.length() - CLASS_EXT.length());
		}
	}
}
