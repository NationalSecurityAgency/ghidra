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

import static org.junit.Assert.*;

import java.nio.*;

import org.junit.Test;

import db.Transaction;
import ghidra.program.model.lang.*;
import ghidra.program.util.DefaultLanguageService;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.trace.database.DBTrace;
import ghidra.trace.model.Lifespan;
import ghidra.trace.model.target.TraceObject.ConflictResolution;
import ghidra.trace.model.target.path.KeyPath;

/** Checks publication of a deterministic hard-checkpoint result into a trace. */
public class TtdHardCheckpointIntegrationTest extends AbstractGhidraHeadlessIntegrationTest {
	@Test
	public void testInstallsDeterministicHardCheckpointAtResume() throws Exception {
		var language = DefaultLanguageService.getLanguageService()
				.getLanguage(new LanguageID("x86:LE:64:default"));
		var trace = new DBTrace("checkpoint", language.getDefaultCompilerSpec(), this);
		try {
			try (Transaction tx = trace.openTransaction("Prepare checkpoint test")) {
				var objects = trace.getObjectManager();
				objects.createRootObject(TtdTraceMetadata.ROOT_SCHEMA);
				objects.createObject(KeyPath.parse("Threads"))
						.insert(Lifespan.ALL, ConflictResolution.DENY);
				trace.getThreadManager().createThread("Threads[stream-2]", "stream 2", 0);
				objects.createObject(KeyPath.parse("Replay"))
						.insert(Lifespan.ALL, ConflictResolution.DENY);
				objects.createObject(KeyPath.parse("Replay.Majors"))
						.insert(Lifespan.ALL, ConflictResolution.DENY);
				objects.createObject(KeyPath.parse("Replay.HardCheckpoints"))
						.insert(Lifespan.ALL, ConflictResolution.DENY);
				var resume = objects.createObject(KeyPath.parse("Replay.Majors[12]"));
				resume.insert(Lifespan.ALL, ConflictResolution.DENY);
				resume.setValue(Lifespan.ALL, "StateStatus",
					"UNRESOLVED_NO_ADJACENT_REGISTER_PACKET");
				resume.setValue(Lifespan.ALL, "OwnerStreamGuess", 2);

				var registers = registerPacket(0x118, 0x1122334455667788L, 0x180001234L, 0x246);
				var marker = new TtdExecutionPacketReader.MajorPacket(0x138, 4, 2, 0, null,
					new byte[24]);
				var checkpoint =
					new TtdMinorCounter.HardCheckpoint(0x11, 0x12, 7, registers, marker);
				var interval = new TtdExecutionPacketReader.MajorInterval(2, 0x10, 0x100, 0x140L,
					0x12L, java.util.List.of());
				TtdTraceLoader.importHardCheckpoint(trace, interval, checkpoint,
					registerRange(language));
			}

			long snap = TtdTraceLoader.snapshotKey(0x12, 0);
			var checkpoint = trace.getObjectManager()
					.getObjectByCanonicalPath(
						KeyPath.parse("Replay.HardCheckpoints[stream-2-11]"));
			assertEquals(true, checkpoint.getValue(0, "StateInstalled").getValue());
			assertEquals(snap, checkpoint.getValue(0, "Snapshot").getValue());
			var thread =
				trace.getThreadManager().getThreadsByPath("Threads[stream-2]").iterator().next();
			var frame =
				trace.getStackManager().getStack(thread, snap, false).getFrame(snap, 0, false);
			var registers = trace.getMemoryManager().getMemoryRegisterSpace(frame, false);
			assertEquals(0x1122334455667788L,
				registers.getViewValue(snap, language.getRegister("RAX"))
						.getUnsignedValue()
						.longValue());
			assertEquals(0x180001234L,
				registers.getViewValue(snap, language.getRegister("RIP"))
						.getUnsignedValue()
						.longValue());
		}
		finally {
			trace.release(this);
		}
	}

	private static TtdExecutionPacketReader.MajorPacket registerPacket(long offset, long rax,
			long rip, long flags) {
		byte[] ids = { 6, 0x16, 0x17 };
		int length = ids.length + 3 * Long.BYTES;
		ByteBuffer bytes = ByteBuffer.allocate((6 + length + 3) & ~3)
				.order(ByteOrder.LITTLE_ENDIAN);
		bytes.put((byte) 0x23)
				.put((byte) 0)
				.putShort((short) length)
				.put((byte) 0)
				.put((byte) ids.length)
				.put(ids)
				.putLong(rax)
				.putLong(rip)
				.putLong(flags);
		return new TtdExecutionPacketReader.MajorPacket(offset, 0x23, 0, length, null,
			bytes.array());
	}

	private static ghidra.program.model.address.AddressRange registerRange(Language language) {
		var addresses = new ghidra.program.model.address.AddressSet();
		for (Register register : language.getRegisters()) {
			if (register.getAddress().isRegisterAddress()) {
				addresses.add(register.getAddress(),
					register.getAddress().add(register.getMinimumByteSize() - 1));
			}
		}
		return new ghidra.program.model.address.AddressRangeImpl(addresses.getMinAddress(),
			addresses.getMaxAddress());
	}
}
