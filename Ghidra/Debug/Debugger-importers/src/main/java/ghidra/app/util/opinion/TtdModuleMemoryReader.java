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
package ghidra.app.util.opinion;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

import ghidra.app.util.bin.format.mz.OldDOSHeader;
import ghidra.app.util.bin.format.pe.Constants;
import ghidra.app.util.bin.format.pe.FileHeader;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Relates fully framed 0x11 memory-page captures to module load ranges. Neither capture order
 * nor this association establishes a replay position or a module lifetime.
 */
enum TtdModuleMemoryReader {
	;
	/** Address-associated capture counts only; no capture time or module lifetime is implied. */
	record Summary(TtdModuleRecordReader.ModuleLoad module, long captureCount,
			long uniquePageCount, Long baseCaptureOffset, boolean peHeaderMatches) {}

	private static final class Mutable {
		long count;
		Set<Long> pages = new HashSet<>();
		Long baseOffset;
		boolean peMatches;
	}

	static List<Summary> read(File run, List<TtdModuleRecordReader.ModuleLoad> modules,
			TaskMonitor monitor) throws IOException, CancelledException {
		NavigableMap<Long, TtdModuleRecordReader.ModuleLoad> byBase = new TreeMap<>();
		Set<Long> ambiguousBases = new HashSet<>();
		Map<TtdModuleRecordReader.ModuleLoad, Mutable> summaries = new LinkedHashMap<>();
		for (TtdModuleRecordReader.ModuleLoad module : modules) {
			if (byBase.putIfAbsent(module.base(), module) != null) {
				// A reused image base cannot identify a capture's module by address alone.
				ambiguousBases.add(module.base());
			}
			summaries.put(module, new Mutable());
		}
		try (TtdPageFileReader pages = new TtdPageFileReader(run)) {
			pages.forEachFramedMemoryCapture(capture -> {
				Map.Entry<Long, TtdModuleRecordReader.ModuleLoad> entry =
					byBase.floorEntry(capture.address());
				if (entry == null || ambiguousBases.contains(entry.getKey())) {
					return;
				}
				TtdModuleRecordReader.ModuleLoad module = entry.getValue();
				if (capture.address() - module.base() >= module.size()) {
					return;
				}
				Mutable summary = summaries.get(module);
				summary.count++;
				summary.pages.add(capture.address());
				if (capture.address() == module.base() && summary.baseOffset == null) {
					summary.baseOffset = capture.fileOffset();
					summary.peMatches = headerMatches(capture.bytes(), module);
				}
			}, monitor);
		}
		List<Summary> result = new ArrayList<>();
		for (Map.Entry<TtdModuleRecordReader.ModuleLoad, Mutable> entry : summaries.entrySet()) {
			Mutable summary = entry.getValue();
			result.add(new Summary(entry.getKey(), summary.count, summary.pages.size(),
				summary.baseOffset, summary.peMatches));
		}
		return List.copyOf(result);
	}

	private static boolean headerMatches(byte[] bytes, TtdModuleRecordReader.ModuleLoad module) {
		// The DOS signature and e_lfanew need the first 0x40 bytes.
		if (bytes.length < 0x40) {
			return false;
		}
		ByteBuffer data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		int pe = data.getInt(0x3c);
		int optionalHeaderOffset = Integer.BYTES + FileHeader.IMAGE_SIZEOF_FILE_HEADER;
		if (data.getShort(0) != OldDOSHeader.IMAGE_DOS_SIGNATURE || pe < 0 ||
			// Include the checksum's final four bytes; widen before adding an untrusted offset.
			(long) pe + optionalHeaderOffset + 68 > bytes.length ||
			data.getInt(pe) != Constants.IMAGE_NT_SIGNATURE ||
			data.getShort(pe + optionalHeaderOffset) != Constants.IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
			return false;
		}
		return Integer.toUnsignedLong(data.getInt(pe + 8)) == module.timestamp() &&
			Integer.toUnsignedLong(data.getInt(pe + optionalHeaderOffset + 56)) == module.size() &&
			Integer.toUnsignedLong(data.getInt(pe + optionalHeaderOffset + 64)) == module
					.checksum();
	}
}
