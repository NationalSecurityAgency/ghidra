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

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Scans for candidate 0x0c module-load records in the memory/process stream. The legacy
 * catalogue offset includes four bytes before the packet; the framed process walk verifies
 * candidates at catalogue offset +4. See ttd/packet-layouts.md. File offsets are not replay times.
 */
enum TtdModuleRecordReader {
	;
	private static final int RECORD_PREFIX_SIZE = 42;
	private static final int MAX_NAME_CHARACTERS = 512;
	// Candidate-admission heuristics, not general limits of the private recording format.
	private static final int MIN_NAME_CHARACTERS = 5;
	private static final long MAX_CANDIDATE_IMAGE_SIZE = 0x20000000L;

	record ModuleLoad(long fileOffset, long major, long base, long size, long checksum,
			long timestamp, long auxiliaryId, String path) {}

	static List<ModuleLoad> read(File run, TaskMonitor monitor)
			throws IOException, CancelledException {
		List<ModuleLoad> modules = new ArrayList<>();
		try (TtdPageFileReader pages = new TtdPageFileReader(run);
				RandomAccessFile file = new RandomAccessFile(run, "r")) {
			for (TtdPageFileReader.Stream stream : pages.readStreams()) {
				if (stream.id() != 1) {
					continue;
				}
				byte[] buffer = new byte[(int) pages.pageSize()];
				ByteBuffer data = ByteBuffer.wrap(buffer).order(ByteOrder.LITTLE_ENDIAN);
				for (TtdPageFileReader.Page page : stream.pages()) {
					monitor.checkCancelled();
					file.seek(page.indexInFile() * pages.pageSize());
					file.readFully(buffer);
					int end = Math.toIntExact(
						TtdPageFileReader.PAGE_USED_BYTES_ORIGIN + page.usedBytes());
					if (end > buffer.length) {
						throw new IOException("TTD used-byte count exceeds process page boundary");
					}
					collectPageModules(data, page.indexInFile() * pages.pageSize(), end, modules);
				}
				break;
			}
		}
		modules.sort(Comparator.comparingLong(ModuleLoad::major)
				.thenComparingLong(ModuleLoad::fileOffset));
		return List.copyOf(modules);
	}

	private record Candidate(ModuleLoad module, int size) {}

	private static void collectPageModules(ByteBuffer data, long baseOffset, int end,
			List<ModuleLoad> modules) {
		for (int pos = TtdPageFileReader.PAGE_HEADER_SIZE; pos + RECORD_PREFIX_SIZE <= end; pos++) {
			Candidate candidate = readCandidate(data, pos, baseOffset, end);
			if (candidate != null) {
				modules.add(candidate.module());
				pos += candidate.size() - 1;
			}
		}
	}

	private static Candidate readCandidate(ByteBuffer data, int pos, long baseOffset, int end) {
		byte[] buffer = data.array();
		// All four bytes are significant; a one-byte type comparison admits false candidates.
		if (data.getInt(pos + 4) != 0x0c) {
			return null;
		}
		long major = data.getLong(pos + 8);
		long base = data.getLong(pos + 16);
		long size = Integer.toUnsignedLong(data.getInt(pos + 24));
		int count = Short.toUnsignedInt(data.getShort(pos + 40));
		if (major == 0 || major >= Long.MAX_VALUE || base < 0x10000 ||
			base >= 0x800000000000L || (base & 0xfff) != 0 ||
			size == 0 || size > MAX_CANDIDATE_IMAGE_SIZE || count < MIN_NAME_CHARACTERS ||
			count > MAX_NAME_CHARACTERS ||
			pos + RECORD_PREFIX_SIZE + count * 2 > end) {
			return null;
		}
		int stringOffset = pos + RECORD_PREFIX_SIZE;
		if (data.getShort(stringOffset + (count - 1) * 2) != 0) {
			return null;
		}
		String path = new String(buffer, stringOffset, (count - 1) * 2,
			StandardCharsets.UTF_16LE);
		String lower = path.toLowerCase(Locale.ROOT);
		if (!path.contains("\\") ||
			(!lower.endsWith(".exe") && !lower.endsWith(".dll"))) {
			return null;
		}
		var module = new ModuleLoad(baseOffset + pos,
			major, base, size, Integer.toUnsignedLong(data.getInt(pos + 28)),
			Integer.toUnsignedLong(data.getInt(pos + 32)),
			Integer.toUnsignedLong(data.getInt(pos + 36)), path);
		return new Candidate(module, RECORD_PREFIX_SIZE + count * 2);
	}
}
