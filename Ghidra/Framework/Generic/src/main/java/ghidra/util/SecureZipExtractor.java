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
package ghidra.util;

import java.io.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermission;
import java.util.*;
import java.util.function.Function;

import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipFile;
import org.apache.commons.compress.utils.InputStreamStatistics;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.math.NumberUtils;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import utilities.util.FileUtilities;

/// A utility class to safely extract zip files.
///
/// Protects against:
/// * <a href="https://en.wikipedia.org/wiki/Directory_traversal_attack">Zip Slip</a>
/// * <a href="https://en.wikipedia.org/wiki/Zip_bomb">Zip Bomb</a>
public class SecureZipExtractor {

	/// System property that overrides the maximum allowed number of extracted file entries
	public static final String MAX_ENTRIES_PROPERTY = "ghidra.securezipextractor.max.entries";

	/// System property that overrides the maximum allowed compression ratio of a single entry
	public static final String MAX_THRESHOLD_RATIO_PROPERTY =
		"ghidra.securezipextractor.max.threshold.ratio";

	/// System property that overrides the maximum allowed uncompressed size (in bytes) of a single
	/// entry
	public static final String MAX_SINGLE_FILE_SIZE_PROPERTY =
		"ghidra.securezipextractor.max.single.file.size";

	/// System property that overrides the maximum allowed total uncompressed size (in bytes) of all
	/// extracted entries
	public static final String MAX_TOTAL_SIZE_PROPERTY = "ghidra.securezipextractor.max.total.size";

	private static final String OVERRIDE_HINT =
		" To override this limit, set -D%s=<value> in support/launch.properties.";

	private static final int MAX_ENTRIES = Integer.getInteger(MAX_ENTRIES_PROPERTY, 3000);
	private static final double MAX_THRESHOLD_RATIO =
		NumberUtils.toDouble(System.getProperty(MAX_THRESHOLD_RATIO_PROPERTY), 100.0); // 100:1
	private static final long MAX_SINGLE_FILE_SIZE =
		Long.getLong(MAX_SINGLE_FILE_SIZE_PROPERTY, 100 * 1024 * 1024); // 100 MB
	private static final long MAX_TOTAL_SIZE =
		Long.getLong(MAX_TOTAL_SIZE_PROPERTY, 1024 * 1024 * 1024); // 1 GB

	/// Securely extracts the given zip file to the given directory
	///
	/// @param zipFile The zip [File] to extract
	/// @param targetDir The directory to unzip to
	/// @param monitor A cancellable [TaskMonitor]
	/// @throws IOException if a zip slip, zip bomb, or other IO-related error occurred
	/// @throws CancelledException if the operation was cancelled
	public static void extractSecurely(File zipFile, File targetDir, TaskMonitor monitor)
			throws IOException, CancelledException {
		try (ZipFile archive = ZipFile.builder().setFile(zipFile).get()) {
			extractSecurely(archive, Collections.list(archive.getEntries()), targetDir, monitor);
		}
	}

	/// Securely extracts the given entries of the given zip archive to the given directory.  Each
	/// entry is extracted to a path relative to the target directory that matches its name in the
	/// archive.
	///
	/// @param archive The original [ZipFile] to extract from
	/// @param entries The [entries][ZipArchiveEntry] to extract
	/// @param targetDir The directory to unzip to
	/// @param monitor A cancellable [TaskMonitor]
	/// @throws IOException if a zip slip, zip bomb, or other IO-related error occurred
	/// @throws CancelledException if the operation was cancelled
	public static void extractSecurely(ZipFile archive, List<ZipArchiveEntry> entries,
			File targetDir, TaskMonitor monitor) throws IOException, CancelledException {
		extractSecurely(archive, entries, targetDir, ZipArchiveEntry::getName, monitor);
	}

	/// Securely extracts the given entries of the given zip archive to the given directory.  Each
	/// entry is extracted to the path relative to the target directory that is returned by the
	/// given path mapper.
	///
	/// @param archive The original [ZipFile] to extract from
	/// @param entries The [entries][ZipArchiveEntry] to extract
	/// @param targetDir The directory to unzip to
	/// @param pathMapper A [Function] that maps an entry to its output path, relative to the
	///   target directory
	/// @param monitor A cancellable [TaskMonitor]
	/// @throws IOException if a zip slip, zip bomb, or other IO-related error occurred
	/// @throws CancelledException if the operation was cancelled
	public static void extractSecurely(ZipFile archive, List<ZipArchiveEntry> entries,
			File targetDir, Function<ZipArchiveEntry, String> pathMapper, TaskMonitor monitor)
			throws IOException, CancelledException {
		int remaining = MAX_ENTRIES;
		long total = 0;
		for (ZipArchiveEntry entry : entries) {
			monitor.checkCancelled();

			File outputFile = FileUtilities.getSecureFile(targetDir, pathMapper.apply(entry));

			if (entry.isDirectory()) {
				outputFile.mkdirs();
			}
			else {
				if (remaining-- <= 0) {
					throw new IOException(
						("Maximum number of extracted files (%d) has been exceeded!" +
							OVERRIDE_HINT).formatted(MAX_ENTRIES, MAX_ENTRIES_PROPERTY));
				}
				outputFile.getParentFile().mkdirs();
				total += extractSecurely(archive, entry, outputFile.toPath(), total);
			}
		}
	}

	/// Securely writes the given zip entry to the given output path
	///
	/// @param archive The original [ZipFile] to extract from
	/// @param entry The [entry][ZipArchiveEntry] to extract
	/// @param outputPath The [Path] to extract the entry to
	/// @param totalBytesExtracted The total number of bytes that have been extracted so far
	/// @return The number of bytes extracted for this entry
	/// @throws IOException if a zip bomb or other IO-related error occurred
	private static long extractSecurely(ZipFile archive, ZipArchiveEntry entry, Path outputPath,
			long totalBytesExtracted) throws IOException {
		// The entry name comes from the archive, so make it safe to put in an error message by
		// replacing control/format characters and line breaks, and limiting its length
		String name = StringUtils.abbreviate(
			entry.getName().replaceAll("[\\p{C}\\p{Zl}\\p{Zp}]", "?"), 200);

		try (InputStream is = archive.getInputStream(entry)) {
			if (!(is instanceof InputStreamStatistics stats)) {
				throw new IOException(
					"Stream on '%s' does not support InputStreamStatistics tracking."
							.formatted(name));
			}

			try (OutputStream os = Files.newOutputStream(outputPath, StandardOpenOption.CREATE,
				StandardOpenOption.TRUNCATE_EXISTING)) {

				byte[] buffer = new byte[4096];
				int bytesRead;

				while ((bytesRead = is.read(buffer)) != -1) {
					os.write(buffer, 0, bytesRead);

					long uncompressed = stats.getUncompressedCount();
					long compressed = stats.getCompressedCount();

					// Check single file threshold
					if (uncompressed > MAX_SINGLE_FILE_SIZE) {
						throw new IOException(
							("Zip bomb detected: Single entry '%s' exceeds maximum allowed size " +
								"(%d bytes)." + OVERRIDE_HINT).formatted(name, MAX_SINGLE_FILE_SIZE,
									MAX_SINGLE_FILE_SIZE_PROPERTY));
					}

					// Check total extraction threshold
					if (totalBytesExtracted + uncompressed > MAX_TOTAL_SIZE) {
						throw new IOException(
							("Zip bomb detected: Total extraction size exceeds limit (%d bytes) " +
								"while extracting '%s'." + OVERRIDE_HINT).formatted(MAX_TOTAL_SIZE,
									name, MAX_TOTAL_SIZE_PROPERTY));
					}

					// Check compression ratio (only after sufficient data is read to avoid
					// false positives)
					if (compressed > 1024) {
						double ratio = (double) uncompressed / compressed;
						if (ratio > MAX_THRESHOLD_RATIO) {
							throw new IOException(
								("Zip bomb detected: Compression ratio on '%s' exceeds limit " +
									"(%.2f > %.2f)." + OVERRIDE_HINT).formatted(name, ratio,
										MAX_THRESHOLD_RATIO, MAX_THRESHOLD_RATIO_PROPERTY));
						}
					}
				}
			}

			// Update its permissions (supported only on UNIX platforms)
			if (entry.getPlatform() == ZipArchiveEntry.PLATFORM_UNIX) {
				int mode = entry.getUnixMode();
				if (mode != 0) { // 0 indicates non-unix platform
					Set<PosixFilePermission> perms = getPermissions(mode);
					try {
						Files.setPosixFilePermissions(outputPath, perms);
					}
					catch (UnsupportedOperationException e) {
						// ignore error...possibly on Windows
					}
				}
			}

			return stats.getUncompressedCount();
		}
	}

	/// Converts Unix permissions to a set of [PosixFilePermission]s.
	///
	/// @param unixMode integer representation of file permissions
	/// @return set of POSIX file permissions
	private static Set<PosixFilePermission> getPermissions(int unixMode) {

		Set<PosixFilePermission> permissions = new HashSet<>();

		if ((unixMode & 0400) != 0) {
			permissions.add(PosixFilePermission.OWNER_READ);
		}
		if ((unixMode & 0200) != 0) {
			permissions.add(PosixFilePermission.OWNER_WRITE);
		}
		if ((unixMode & 0100) != 0) {
			permissions.add(PosixFilePermission.OWNER_EXECUTE);
		}
		if ((unixMode & 0040) != 0) {
			permissions.add(PosixFilePermission.GROUP_READ);
		}
		if ((unixMode & 0020) != 0) {
			permissions.add(PosixFilePermission.GROUP_WRITE);
		}
		if ((unixMode & 0010) != 0) {
			permissions.add(PosixFilePermission.GROUP_EXECUTE);
		}
		if ((unixMode & 0004) != 0) {
			permissions.add(PosixFilePermission.OTHERS_READ);
		}
		if ((unixMode & 0002) != 0) {
			permissions.add(PosixFilePermission.OTHERS_WRITE);
		}
		if ((unixMode & 0001) != 0) {
			permissions.add(PosixFilePermission.OTHERS_EXECUTE);
		}

		return permissions;
	}
}
