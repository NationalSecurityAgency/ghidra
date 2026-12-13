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

/**
 * Reads the optional serialized-schedule indicator from a TTD index header.
 */
enum TtdIndexReader {
	;
	static final String INDEX_MAGIC = "TTDIdx\0";
	static final long INDEX_RUN_ID_OFFSET = 0x20;
	static final int INDEX_HEADER_SIZE = 0x300;
	private static final int SCHEDULE_SLOT_OFFSET = 0x1cc;
	private static final int MISSING_SCHEDULE = -3;

	/**
	 * The replay DLL checks this index-header field for -3 before reading a serialized schedule.
	 * A value of -3 means the schedule must be reconstructed from trace data. Any other value only
	 * establishes that a schedule slot exists, not that this importer can decode it.
	 */
	static boolean hasSerializedSchedule(File index) throws IOException {
		try (RandomAccessFile input = new RandomAccessFile(index, "r")) {
			if (input.length() < INDEX_HEADER_SIZE) {
				throw new IOException("Truncated TTD index header: " + index);
			}
			byte[] header = new byte[INDEX_HEADER_SIZE];
			input.readFully(header);
			if (!INDEX_MAGIC.equals(new String(header, 0, INDEX_MAGIC.length(),
				StandardCharsets.US_ASCII))) {
				throw new IOException("Not a TTD index: " + index);
			}
			ByteBuffer data = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
			return data.getInt(SCHEDULE_SLOT_OFFSET) != MISSING_SCHEDULE;
		}
	}
}
