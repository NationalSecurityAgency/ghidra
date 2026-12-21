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
package ghidra.file.jad;

import java.io.*;
import java.nio.file.*;
import java.util.Iterator;
import java.util.stream.Stream;
import java.util.zip.ZipException;

import org.apache.commons.io.FileUtils;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.io.filefilter.FalseFileFilter;
import org.apache.commons.io.filefilter.TrueFileFilter;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.formats.gfilesystem.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.*;
import utilities.util.FileUtilities;

/**
 * Given a JAR file, this class will recursively decompile it.
 */
public class JarDecompiler {

	/**
	 * Returns true if the filename appears to be a jar file
	 * @param filename string filename
	 * @return boolean true if it is probably a jar file
	 */
	public static boolean isJarFilename(String filename) {
		return "jar".equalsIgnoreCase(FilenameUtils.getExtension(filename));
	}

	private FSRL jarFile;
	private File outputDirectory;
	private MessageLog log = new MessageLog();

	public JarDecompiler(FSRL jarFile, File outputDirectory) {
		this.jarFile = jarFile;
		this.outputDirectory = outputDirectory;
	}

	public void decompile(TaskMonitor monitor) throws IOException, CancelledException {
		FileUtilities.checkedMkdirs(outputDirectory);
		checkForLinks();
		monitor.setMessage("");
		unzip(monitor);
		if (monitor.isCancelled()) {
			return;
		}
		checkForLinks();
		monitor.setMessage("");
		processListing(outputDirectory, monitor);
		monitor.setMessage("");
	}

	public MessageLog getLog() {
		return log;
	}

	/**
	 * Refuses to proceed if the output directory tree contains any symbolic links.  Extracted
	 * files (and the files JAD writes next to them) could otherwise be written through a
	 * pre-existing link to a location outside of the output directory.
	 * 
	 * @throws IOException if a symbolic link was found, or if an I/O error occurred
	 */
	private void checkForLinks() throws IOException {
		Path root = outputDirectory.toPath();
		try (Stream<Path> paths = Files.walk(root)) {
			Path link = paths.filter(Files::isSymbolicLink).findFirst().orElse(null);
			if (link != null) {
				throw new IOException(
					"Output directory '%s' contains a symbolic link: '%s'".formatted(root, link));
			}
		}
	}

	private String getRelPath(File directory) {
		return directory.getPath().substring(outputDirectory.getPath().length());
	}

	private void processListing(File directory, TaskMonitor monitor) {

		// WARNING: this method starts a new thread for every directory found
		// in the extracted jar
		Iterator<File> iterator = FileUtils.iterateFilesAndDirs(directory, FalseFileFilter.INSTANCE,
			TrueFileFilter.INSTANCE);

		while (iterator.hasNext()) {
			File dir = iterator.next();
			Task task = new JarDecompilerTask(dir, jarFile.getName() + ":" + getRelPath(dir));
			TaskLauncher.launch(task);
		}
	}

	private void unzip(TaskMonitor monitor)
			throws ZipException, IOException, FileNotFoundException, CancelledException {

		FileSystemService fsService = FileSystemService.getInstance();
		try (GFileSystem fs = fsService.openFileSystemContainer(jarFile, monitor)) {
			monitor.setIndeterminate(true);
			monitor.initialize(0);
			for (GFile file : fs) {
				if (monitor.isCancelled()) {
					break;
				}
				File outputFile = FileUtilities.getSecureFile(outputDirectory, file.getPath());
				FileUtilities.checkedMkdirs(outputFile.getParentFile());
				if (!file.isDirectory()) {
					monitor.setMessage("Unzipping jar file... ");
					monitor.incrementProgress(1);
					// Don't follow a link at the destination, even one created after the earlier
					// checks were made
					try (ByteProvider fileBP = fs.getByteProvider(file, monitor);
							InputStream is = fileBP.getInputStream(0);
							OutputStream os = Files.newOutputStream(outputFile.toPath(),
								StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
								StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
						FSUtilities.streamCopy(is, os, monitor);
					}
				}
			}
		}
	}
}
