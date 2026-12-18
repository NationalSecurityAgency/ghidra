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
package ghidra.app.plugin.core.archive;

import java.io.*;
import java.lang.reflect.InvocationTargetException;
import java.util.Set;

import javax.swing.SwingUtilities;

import org.apache.commons.io.FilenameUtils;

import docking.widgets.OptionDialog;
import ghidra.formats.gfilesystem.AbstractFileExtractorTask;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.formats.gfilesystem.FSUtilities;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.GFile;
import ghidra.formats.gfilesystem.GFileSystem;
import ghidra.framework.main.FrontEndTool;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.model.ProjectManager;
import ghidra.framework.protocol.ghidra.GhidraURL;
import ghidra.util.HTMLUtilities;
import ghidra.util.Msg;
import ghidra.util.NotOwnerException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Task that restores a Ghidra Project Archive file (a zip file with a .gar extension)
 *
 */
class RestoreTask extends AbstractFileExtractorTask {

	// files that should always be skipped when extracting the zip file
	private static final Set<String> FILES_TO_SKIP = Set.of( //
		"/" + ArchivePlugin.JAR_VERSION_TAG.toLowerCase(),
		"/" + ArchivePlugin.PROJECT_PROPERTY_FILE.toLowerCase(),
		"/" + ArchivePlugin.PROJECT_STATE_FILE.toLowerCase(),
		"/" + ArchivePlugin.OLD_PROJECT_SAVE_DIR.toLowerCase(),
		"/" + ArchivePlugin.OLD_PROJECT_GROUPS_DIR.toLowerCase());

	private File projectArchiveFile;
	private ProjectLocator projectLocator;
	private ArchivePlugin plugin;
	private File projectFile;
	private File projectDir;

	RestoreTask(ProjectLocator projectLocator, File projectArchiveFile, ArchivePlugin plugin) {
		super("Restoring Project: " + projectLocator.getName(), true, false, true,
			projectLocator.getProjectDir());
		this.projectLocator = projectLocator;
		this.projectArchiveFile = projectArchiveFile;
		this.plugin = plugin;

		this.projectFile = projectLocator.getMarkerFile();
		this.projectDir = projectLocator.getProjectDir();

	}

	@Override
	public void run(TaskMonitor monitor) throws CancelledException {
		FileSystemService fsService = FileSystemService.getInstance();
		String locInfo = "\"" + projectLocator.toString() + "\" from \"" +
			projectArchiveFile.getAbsolutePath() + "\"";

		if (projectFile.exists() || projectDir.exists()) {
			Msg.showError(this, null, "Restore Archive Error",
				"Project already exists at: " + projectDir);
			return;
		}

		FSRL archiveFSRL = fsService.getLocalFSRL(projectArchiveFile);
		try (GFileSystem fs = fsService.openFileSystemContainer(archiveFSRL, monitor)) {
			verifyArchive(fs, monitor);
			if (!confirmRestore(fs, monitor)) {
				return;
			}
			startExtract(fs, null, monitor);
			createProjectMarkerFile();
			openRestoredProject();
			Msg.info(this, "Restore Archive: " + locInfo + " succeeded.");
		}
		catch (CancelledException ce) {
			plugin.cleanupRestoredProject(projectLocator);
			Msg.info(this, "Restore Archive: " + locInfo + " was cancelled by user.");
		}
		catch (Throwable e) {
			plugin.cleanupRestoredProject(projectLocator);
			String eMsg = (e.getMessage() != null) ? ":\n\n" + e.getMessage() : "";
			Msg.showError(this, null, "Restore Archive Failed",
				"An error occurred when restoring the project archive\n " + projectArchiveFile +
					" to \n " + projectDir + eMsg,
				e);
			Msg.info(this, "Restore Archive: " + locInfo + " failed.");
		}
	}

	private void createProjectMarkerFile() throws IOException {
		if (!projectFile.createNewFile()) {
			throw new IOException("Couldn't create file " + projectFile.getAbsolutePath());
		}
	}

	private void verifyArchive(GFileSystem fs, TaskMonitor monitor) throws IOException {
		if (!fs.getFSRL().getProtocol().equals("zip")) {
			throw new IOException("Not a zip file: " + fs.getFSRL());
		}
		GFile magicFile = fs.lookup("/" + ArchivePlugin.JAR_VERSION_TAG);
		if (magicFile == null) {
			throw new IOException("Missing Ghidra Project Archive (.gar) marker file");
		}
	}

	/**
	 * Shows the user how many files and directories the archive will create and how much disk
	 * space it will use, and lets them decide whether to continue.  Nothing is written to disk
	 * before the user agrees.
	 * 
	 * @param fs the archive's {@link GFileSystem}
	 * @param monitor {@link TaskMonitor} to watch for cancel
	 * @return true if the user chose to continue the restore
	 * @throws IOException if the archive could not be read
	 * @throws CancelledException if the scan was cancelled
	 */
	private boolean confirmRestore(GFileSystem fs, TaskMonitor monitor)
			throws IOException, CancelledException {
		monitor.setMessage("Scanning archive...");
		ArchiveStats stats = new ArchiveStats();
		scanDirectory(fs, fs.lookup(null), stats, monitor);

		long usableSpace = getUsableSpace(projectDir);
		boolean insufficientSpace = usableSpace >= 0 && stats.bytes > usableSpace;

		StringBuilder msg = new StringBuilder();
		msg.append("<html>Archive: <b>%s</b><br>".formatted(
			HTMLUtilities.escapeHTML(projectArchiveFile.getName())));
		msg.append("Archive size: <b>%s</b><br><br>".formatted(
			formatSize(projectArchiveFile.length())));
		msg.append("Restoring this archive will create:<br><br>");
		msg.append("&nbsp;&nbsp;Files: <b>%,d</b><br>".formatted(stats.files));
		msg.append("&nbsp;&nbsp;Directories: <b>%,d</b><br>".formatted(stats.dirs));
		msg.append("&nbsp;&nbsp;Total size: <b>%s</b><br><br>".formatted(formatSize(stats.bytes)));
		msg.append("in: <b>%s</b><br>".formatted(HTMLUtilities.escapeHTML(projectDir.getPath())));
		if (usableSpace >= 0) {
			msg.append("Free space on this disk: <b>%s</b><br>".formatted(formatSize(usableSpace)));
		}
		if (insufficientSpace) {
			msg.append("<br><font color=\"red\"><b>WARNING: The archive is larger than the " +
				"free space on this disk.</b></font><br>");
		}
		msg.append("<br>Archives from untrusted sources may contain a very large number of " +
			"files<br>that can exhaust disk space or file system capacity.<br><br>" +
			"Do you want to continue?");

		int choice = OptionDialog.showOptionDialogWithCancelAsDefaultButton(
			plugin.getTool().getToolFrame(), "Confirm Restore Project", msg.toString(), "Restore",
			insufficientSpace ? OptionDialog.WARNING_MESSAGE : OptionDialog.QUESTION_MESSAGE);
		return choice == OptionDialog.OPTION_ONE;
	}

	/**
	 * Recursively adds the given archive directory, and the files and directories below it, to
	 * the given stats.  Entries that the restore will skip are not counted.  Nothing is written
	 * to disk.
	 *
	 * @param fs the archive's {@link GFileSystem}
	 * @param dir the archive directory to scan
	 * @param stats the {@link ArchiveStats} to add to
	 * @param monitor {@link TaskMonitor} to watch for cancel
	 * @throws IOException if the archive could not be read, or a file has an unknown size
	 * @throws CancelledException if the scan was cancelled
	 */
	private void scanDirectory(GFileSystem fs, GFile dir, ArchiveStats stats, TaskMonitor monitor)
			throws IOException, CancelledException {
		stats.dirs++;
		for (GFile file : fs.getListing(dir)) {
			monitor.checkCancelled();
			if (shouldSkip(file)) {
				continue;
			}
			if (file.isDirectory()) {
				scanDirectory(fs, file, stats, monitor);
			}
			else {
				long length = file.getLength();
				if (length < 0) {
					throw new IOException("Archive entry has unknown size: " + file.getPath());
				}
				stats.files++;
				stats.bytes += length;
			}
		}
	}

	/**
	 * {@return the usable space on the disk that will hold the given directory, or -1 if
	 * unknown}
	 * 
	 * @param dir a directory that may not exist yet
	 */
	private static long getUsableSpace(File dir) {
		for (File f = dir; f != null; f = f.getParentFile()) {
			if (f.exists()) {
				return f.getUsableSpace();
			}
		}
		return -1;
	}

	private static String formatSize(long bytes) {
		String[] units = { "bytes", "KB", "MB", "GB", "TB" };
		double size = bytes;
		int unit = 0;
		while (size >= 1024 && unit < units.length - 1) {
			size /= 1024;
			unit++;
		}
		return unit == 0 ? "%,d bytes".formatted(bytes) : "%.1f %s".formatted(size, units[unit]);
	}

	/**
	 * Running counts of what restoring an archive will create on disk, filled in by
	 * {@link #scanDirectory(GFileSystem, GFile, ArchiveStats, TaskMonitor)}
	 */
	private static class ArchiveStats {

		/** The number of files that will be created */
		long files;

		/** The number of directories that will be created, including the project directory */
		long dirs;

		/** The total size of the files, in bytes */
		long bytes;
	}

	@Override
	protected void processFile(GFile file, File destFSFile, TaskMonitor monitor)
			throws IOException, CancelledException {
		if (!shouldSkip(file)) {
			restoreFile(file, destFSFile.getCanonicalFile(), monitor);
		}
	}

	/**
	 * Copies a file out of the archive, refusing to write more bytes than the archive declared
	 * for it (the size the user was shown in the confirmation dialog).  Unlike the base class,
	 * any error aborts the restore.
	 * 
	 * @param srcFile the archive file to copy
	 * @param outputFile the destination file
	 * @param monitor {@link TaskMonitor} to watch for cancel
	 * @throws IOException if the copy failed or the file was larger than declared
	 * @throws CancelledException if the copy was cancelled
	 */
	private void restoreFile(GFile srcFile, File outputFile, TaskMonitor monitor)
			throws IOException, CancelledException {
		monitor.setMessage(srcFile.getName());
		long expected = srcFile.getLength();
		try (InputStream in = getSourceFileInputStream(srcFile, monitor);
				OutputStream out = new FileOutputStream(outputFile)) {
			if (in == null) {
				throw new IOException("Unable to read archive entry: " + srcFile.getPath());
			}
			byte[] buffer = new byte[64 * 1024];
			long copied = 0;
			int n;
			while ((n = in.read(buffer)) != -1) {
				monitor.checkCancelled();
				copied += n;
				if (copied > expected) {
					throw new IOException("Archive entry is larger than its declared size (" +
						expected + " bytes): " + srcFile.getPath());
				}
				out.write(buffer, 0, n);
			}
			if (copied != expected) {
				throw new IOException("Archive entry is smaller than its declared size (" +
					expected + " bytes): " + srcFile.getPath());
			}
		}
	}

	@Override
	protected void processDirectory(GFile srcGFileDirectory, File destDirectory,
			TaskMonitor monitor) throws IOException, CancelledException {
		if (!shouldSkip(srcGFileDirectory)) {
			super.processDirectory(srcGFileDirectory, destDirectory, monitor);
		}
	}

	@Override
	protected String mapSourceFilenameToDest(GFile srcFile) throws IOException {
		String filename = srcFile.getName();
		if (!FSUtilities.getSafeFilename(filename).equals(filename)) {
			throw new IOException("Bad filename in archive: \"" + filename + "\"");
		}
		return filename;
	}

	private boolean shouldSkip(GFile file) {
		String path = file.getPath().toLowerCase();
		if (FILES_TO_SKIP.contains(path)) {
			return true;
		}
		if (ArchivePlugin.OLD_FOLDER_PROPERTIES_FILE.equalsIgnoreCase(file.getName())) {
			// ignore this file in any directory in the archive
			return true;
		}
		String ext = "." + FilenameUtils.getExtension(file.getName());
		if (GhidraURL.MARKER_FILE_EXTENSION.equalsIgnoreCase(ext)) {
			// ignore .gpr marker files, any file name
			return true;
		}
		return false;
	}

	private void openRestoredProject() {
		try {
			SwingUtilities.invokeAndWait(() -> {
				ProjectManager pm = plugin.getTool().getProjectManager();
				try {
					Project project = pm.openProject(projectLocator, true, true);
					pm.rememberProject(projectLocator);
					FrontEndTool tool = (FrontEndTool) plugin.getTool();
					tool.setActiveProject(project);
				}
				catch (NotOwnerException e) {
					// can't happen since resetOwner is true
				}
				catch (Exception e) {
					Msg.info(this,
						"Restore Archive: Error opening project: " + projectLocator.getName());

					Msg.showError(this, null, "Restore Archive Error",
						"Failed to open newly restored project", e);
				}
			});
		}
		catch (InvocationTargetException | InterruptedException e) {
			// ignore
		}
	}
}
