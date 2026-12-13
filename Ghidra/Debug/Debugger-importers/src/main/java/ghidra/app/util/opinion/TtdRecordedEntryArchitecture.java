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

import java.io.IOException;
import java.util.Map;
import java.util.Set;

import ghidra.pcode.emu.PcodeThread;

/** ISA-dependent state and recorded-operation policy for the bounded entry cursor. */
interface TtdRecordedEntryArchitecture {
	/** Gets the recorded PC, or the supplied continuation address when omitted. */
	long getProgramCounter(Map<String, Long> values, long fallback);

	/** Gets the recorded entry stack pointer. */
	long getStackPointer(Map<String, Long> values);

	/** Gets aggregate recorded flags, retaining prior unmodeled bits when omitted. */
	long getFlags(Map<String, Long> values, long fallback);

	/** Seeds scalar, flag, vector, and thread-base state from validated recorded inputs. */
	void seedState(PcodeThread<byte[]> thread, Map<String, Long> values,
			Set<String> zeroVectors, long threadBase) throws IOException;

	/** Reads the cursor's scalar observations, reassembling individually modeled flag bits. */
	Map<String, Long> readRegisters(PcodeThread<byte[]> thread, long pc, long flags);

	/** Decodes only the supported recorded special-result register envelope. */
	Map<String, Long> decodeSpecial(TtdExecutionPacketReader.MajorPacket packet) throws IOException;

	/** Identifies an exact supported opcode/result pair, or returns null. */
	String getSpecialKind(byte[] opcode, Map<String, Long> values, boolean completeSingleStep);

	/** Applies validated special-result scalars; omitted fields retain their prior values. */
	void applyValues(PcodeThread<byte[]> thread, Map<String, Long> values);

	/** Tests whether an executed userop is a single-thread bus-lock marker we may elide. */
	boolean isLockMarker(String opName);
}
