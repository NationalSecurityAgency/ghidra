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
package ghidra.trace.database.memory;

import static org.junit.Assert.*;
import static org.junit.Assume.*;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.Map.Entry;

import org.junit.Ignore;
import org.junit.Test;

import db.DBHandle;
import db.Transaction;
import ghidra.framework.data.OpenMode;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.trace.database.DBTrace;
import ghidra.trace.model.*;
import ghidra.trace.model.memory.*;
import ghidra.trace.model.memory.TraceMemoryOperations.StatePredicate;
import ghidra.trace.model.thread.TraceThread;
import ghidra.trace.model.thread.TraceThreadManager;
import ghidra.util.Msg;
import ghidra.util.SystemUtilities;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;

public abstract class AbstractDBTraceMemoryManagerMemoryTest
		extends AbstractDBTraceMemoryManagerTest {

	@Override
	protected String getCtxXml() {
		return CTX_XML_REGS_PER_FRAME; // per-whatever is not under test here, so just pick one
	}

	@Test
	public void testSetState() {
		try (Transaction tx = b.startTransaction()) {
			memory.setState(0, b.addr(0x4000), b.addr(0x5000), TraceMemoryState.KNOWN);

			// +1 Overflow
			memory.setState(0, b.range(0x4000, 0x7fffffffffffffffL), TraceMemoryState.KNOWN);
			memory.setState(0, b.range(0x4000, 0xffffffffffffffffL), TraceMemoryState.KNOWN);

			// NOP
			memory.setState(0, b.addr(0x4500), b.addr(0x5000), TraceMemoryState.KNOWN);

			AddressSet set = new AddressSet();
			set.add(b.addr(0x2000), b.addr(0x2500));
			set.add(b.addr(0x4000), b.addr(0x5000)); // NOP when set
			memory.setState(0, set, TraceMemoryState.KNOWN);

			/**
			 * NOTE: This is no longer an error, though still dubious. Probably, register edits
			 * should always be done in an overlay, but I won't stop someone who tries directly on
			 * the raw register space. I might just not know their use case.
			 */
			AddressSpace regs = b.trace.getBaseAddressFactory().getRegisterSpace();
			memory.setState(0, regs.getAddress(0x4000), TraceMemoryState.KNOWN);
			memory.setState(0,
				new AddressRangeImpl(regs.getAddress(0x4000), regs.getAddress(0x5000)),
				TraceMemoryState.KNOWN);
		}
	}

	@Test
	public void testSetGetStateOneByte() {
		assertEquals(null, memory.getState(3, b.addr(0x4000)));

		try (Transaction tx = b.startTransaction()) {
			memory.setState(3, b.addr(0x4000), TraceMemoryState.KNOWN);
		}

		assertEquals(TraceMemoryState.KNOWN, memory.getState(3, b.addr(0x4000)));
		assertEquals(TraceMemoryState.UNKNOWN, memory.getState(3, b.addr(0x4001)));
		assertEquals(TraceMemoryState.UNKNOWN, memory.getState(3, b.addr(0x3fff)));
		assertEquals(TraceMemoryState.UNKNOWN, memory.getState(2, b.addr(0x4000)));
		assertEquals(TraceMemoryState.UNKNOWN, memory.getState(4, b.addr(0x4000)));

		try (Transaction tx = b.startTransaction()) {
			memory.setState(3, b.addr(0x4000), TraceMemoryState.ERROR);
		}

		assertEquals(TraceMemoryState.ERROR, memory.getState(3, b.addr(0x4000)));
		assertEquals(TraceMemoryState.UNKNOWN, memory.getState(3, b.addr(0x4001)));
		assertEquals(TraceMemoryState.UNKNOWN, memory.getState(3, b.addr(0x3fff)));
		assertEquals(TraceMemoryState.UNKNOWN, memory.getState(2, b.addr(0x4000)));
		assertEquals(TraceMemoryState.UNKNOWN, memory.getState(4, b.addr(0x4000)));
	}

	@Test
	public void testSetRangeGetState() {
		try (Transaction tx = b.startTransaction()) {
			memory.setState(3, b.addr(0x4000), b.addr(0x5000), TraceMemoryState.KNOWN);
		}

		assertEquals(TraceMemoryState.KNOWN, memory.getState(3, b.addr(0x4800)));
		assertEquals(TraceMemoryState.KNOWN, memory.getState(3, b.addr(0x4000)));
		assertEquals(TraceMemoryState.KNOWN, memory.getState(3, b.addr(0x5000)));
		assertEquals(TraceMemoryState.UNKNOWN, memory.getState(3, b.addr(0x3fff)));
		assertEquals(TraceMemoryState.UNKNOWN, memory.getState(3, b.addr(0x5001)));
		assertEquals(TraceMemoryState.UNKNOWN, memory.getState(2, b.addr(0x4800)));
		assertEquals(TraceMemoryState.UNKNOWN, memory.getState(4, b.addr(0x4800)));
	}

	@Test
	public void testGetMostRecentStateSingleRange() {
		try (Transaction tx = b.startTransaction()) {
			memory.setState(3, b.addr(0x4000), b.addr(0x5000), TraceMemoryState.KNOWN);
		}

		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x3fff)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x4000)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x5001)));

		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x3fff)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(3, b.addr(0x4000)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(3, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x5001)));

		assertEquals(null, memory.getMostRecentStateEntry(4, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(4, b.addr(0x3fff)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(4, b.addr(0x4000)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(4, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(4, b.addr(0x5001)));
	}

	@Test
	public void testGetMostRecentStateSameSnap() {
		try (Transaction tx = b.startTransaction()) {
			memory.setState(3, b.addr(0x4000), b.addr(0x5000), TraceMemoryState.KNOWN);
			memory.setState(3, b.addr(0x4020), b.addr(0x4080), TraceMemoryState.ERROR);
		}

		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x3fff)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x4000)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x401f)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x4020)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x4080)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x4081)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x5001)));

		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x3fff)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(3, b.addr(0x4000)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(3, b.addr(0x401f)));
		assertSnapState(3, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(3, b.addr(0x4020)));
		assertSnapState(3, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(3, b.addr(0x4080)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(3, b.addr(0x4081)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(3, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x5001)));

		assertEquals(null, memory.getMostRecentStateEntry(5, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(5, b.addr(0x3fff)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(5, b.addr(0x4000)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(5, b.addr(0x401f)));
		assertSnapState(3, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(5, b.addr(0x4020)));
		assertSnapState(3, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(5, b.addr(0x4080)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(5, b.addr(0x4081)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(5, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(5, b.addr(0x5001)));
	}

	@Test
	public void testGetMostRecentStateLaterBefore() {
		try (Transaction tx = b.startTransaction()) {
			memory.setState(3, b.addr(0x4000), b.addr(0x5000), TraceMemoryState.KNOWN);
			memory.setState(4, b.addr(0x3000), b.addr(0x3500), TraceMemoryState.ERROR);
		}

		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x2fff)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x3000)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x3500)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x3501)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x3fff)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x4000)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x5001)));

		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x2fff)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x3000)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x3500)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x3501)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x3fff)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(3, b.addr(0x4000)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(3, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x5001)));

		assertEquals(null, memory.getMostRecentStateEntry(4, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(4, b.addr(0x2fff)));
		assertSnapState(4, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(4, b.addr(0x3000)));
		assertSnapState(4, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(4, b.addr(0x3500)));
		assertEquals(null, memory.getMostRecentStateEntry(4, b.addr(0x3501)));
		assertEquals(null, memory.getMostRecentStateEntry(4, b.addr(0x3fff)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(4, b.addr(0x4000)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(4, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(4, b.addr(0x5001)));

		assertEquals(null, memory.getMostRecentStateEntry(5, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(5, b.addr(0x2fff)));
		assertSnapState(4, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(5, b.addr(0x3000)));
		assertSnapState(4, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(5, b.addr(0x3500)));
		assertEquals(null, memory.getMostRecentStateEntry(5, b.addr(0x3501)));
		assertEquals(null, memory.getMostRecentStateEntry(5, b.addr(0x3fff)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(5, b.addr(0x4000)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(5, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(5, b.addr(0x5001)));
	}

	@Test
	public void testGetMostRecentStateLaterOverStart() {
		try (Transaction tx = b.startTransaction()) {
			memory.setState(3, b.addr(0x4000), b.addr(0x5000), TraceMemoryState.KNOWN);
			memory.setState(4, b.addr(0x3000), b.addr(0x4500), TraceMemoryState.ERROR);
		}

		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x2fff)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x3000)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x3fff)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x4000)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x4500)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x4501)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(2, b.addr(0x5001)));

		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x2fff)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x3000)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x3fff)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(3, b.addr(0x4000)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(3, b.addr(0x4500)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(3, b.addr(0x4501)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(3, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(3, b.addr(0x5001)));

		assertEquals(null, memory.getMostRecentStateEntry(4, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(4, b.addr(0x2fff)));
		assertSnapState(4, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(4, b.addr(0x3000)));
		assertSnapState(4, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(4, b.addr(0x3fff)));
		assertSnapState(4, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(4, b.addr(0x4000)));
		assertSnapState(4, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(4, b.addr(0x4500)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(4, b.addr(0x4501)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(4, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(4, b.addr(0x5001)));

		assertEquals(null, memory.getMostRecentStateEntry(5, b.addr(0)));
		assertEquals(null, memory.getMostRecentStateEntry(5, b.addr(0x2fff)));
		assertSnapState(4, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(5, b.addr(0x3000)));
		assertSnapState(4, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(5, b.addr(0x3fff)));
		assertSnapState(4, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(5, b.addr(0x4000)));
		assertSnapState(4, TraceMemoryState.ERROR,
			memory.getMostRecentStateEntry(5, b.addr(0x4500)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(5, b.addr(0x4501)));
		assertSnapState(3, TraceMemoryState.KNOWN,
			memory.getMostRecentStateEntry(5, b.addr(0x5000)));
		assertEquals(null, memory.getMostRecentStateEntry(5, b.addr(0x5001)));
	}

	@Test
	public void testGetMostRecentStates() {
		try (Transaction tx = b.startTransaction()) {
			memory.setState(3, b.addr(0x4000), b.addr(0x7000), TraceMemoryState.KNOWN);
			memory.setState(3, b.addr(0x5000), b.addr(0x6000), TraceMemoryState.ERROR);
			memory.setState(4, b.addr(0x3000), b.addr(0x4800), TraceMemoryState.KNOWN);
		}

		Map<TraceAddressSnapRange, TraceMemoryState> expected;

		expected = new HashMap<>();
		assertEquals(expected,
			collectAsMap(memory.getMostRecentStates(2, b.range(0x2800, 0x9000))));

		expected = new HashMap<>();
		expected.put(b.srange(Lifespan.at(3), 0x4000, 0x4800), TraceMemoryState.KNOWN);
		expected.put(b.srange(Lifespan.nowOn(3), 0x4801, 0x4fff), TraceMemoryState.KNOWN);
		expected.put(b.srange(Lifespan.nowOn(3), 0x5000, 0x6000), TraceMemoryState.ERROR);
		expected.put(b.srange(Lifespan.nowOn(3), 0x6001, 0x7000), TraceMemoryState.KNOWN);
		assertEquals(expected,
			collectAsMap(memory.getMostRecentStates(3, b.range(0x2800, 0x9000))));

		expected = new HashMap<>();
		expected.put(b.srange(Lifespan.nowOn(4), 0x3000, 0x4800), TraceMemoryState.KNOWN);
		expected.put(b.srange(Lifespan.nowOn(3), 0x4801, 0x4fff), TraceMemoryState.KNOWN);
		expected.put(b.srange(Lifespan.nowOn(3), 0x5000, 0x6000), TraceMemoryState.ERROR);
		expected.put(b.srange(Lifespan.nowOn(3), 0x6001, 0x7000), TraceMemoryState.KNOWN);
		assertEquals(expected,
			collectAsMap(memory.getMostRecentStates(4, b.range(0x2800, 0x9000))));
		assertEquals(expected,
			collectAsMap(memory.getMostRecentStates(5, b.range(0x2800, 0x9000))));
	}

	@Test
	public void testGetAddressesWithState() {
		try (Transaction tx = b.startTransaction()) {
			memory.setState(3, b.addr(0x4000), b.addr(0x7000), TraceMemoryState.KNOWN);
			memory.setState(3, b.addr(0x5000), b.addr(0x6000), TraceMemoryState.ERROR);
			memory.setState(4, b.addr(0x3000), b.addr(0x4800), TraceMemoryState.KNOWN);
		}

		AddressSet set = new AddressSet();
		set.add(b.range(0x2800, 0x3800));
		set.add(b.range(0x3c00, 0x4800));
		set.add(b.range(0x4c00, 0x6100));
		set.add(b.range(0x8000, 0x9000));

		AddressSet expected;
		AddressSetView result;

		expected = new AddressSet();
		expected.add(b.range(0x3000, 0x3800));
		expected.add(b.range(0x3c00, 0x4800));
		result = memory.getAddressesWithState(4, set, StatePredicate.IS_KNOWN);
		assertEquals(expected, set.intersect(result));

		expected = new AddressSet();
		expected.add(b.range(0x4000, 0x4800));
		expected.add(b.range(0x4c00, 0x4fff));
		expected.add(b.range(0x6001, 0x6100));
		result = memory.getAddressesWithState(3, set, StatePredicate.IS_KNOWN);
		assertEquals(expected, set.intersect(result));

		// Test gaps
		expected = new AddressSet();
		expected.add(b.range(0x2800, 0x3800));
		expected.add(b.range(0x3c00, 0x3fff));
		expected.add(b.range(0x8000, 0x9000));
		result = memory.getAddressesWithState(3, set, StatePredicate.IS_KNOWN_OR_ERROR);
		assertEquals(expected, set.subtract(result));
	}

	@Test
	public void testGetStates() {
		try (Transaction tx = b.startTransaction()) {
			memory.setState(3, b.addr(0x4000), b.addr(0x7000), TraceMemoryState.KNOWN);
			memory.setState(3, b.addr(0x5000), b.addr(0x6000), TraceMemoryState.ERROR);
		}

		Map<TraceAddressSnapRange, TraceMemoryState> expected;

		expected = new HashMap<>();
		expected.put(b.srange(Lifespan.nowOn(3), 0x4000, 0x4fff), TraceMemoryState.KNOWN);
		expected.put(b.srange(Lifespan.nowOn(3), 0x5000, 0x6000), TraceMemoryState.ERROR);
		expected.put(b.srange(Lifespan.nowOn(3), 0x6001, 0x7000), TraceMemoryState.KNOWN);
		assertEquals(expected, collectAsMap(memory.getStates(3, b.range(0x3000, 0x8000))));
	}

	@Test
	public void testBytes0Length() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(0, memory.putBytes(3, b.addr(0x4000), b.buf()));
			assertEquals(0, getBlockRecordCount());
			assertEquals(0, getBufferRecordCount());
		}

		assertEquals(0, memory.getBytes(3, b.addr(0x4000), b.buf()));

		ByteBuffer read = b.buf(-1, -2, -3, -4);
		assertEquals(4, memory.getBytes(3, b.addr(0x3ffe), read));
		assertEquals(0, read.remaining());
		// NOTE: I think this is OK, because the state ought to be UNKNOWN anyway.
		assertArrayEquals(b.arr(-1, -2, -3, -4), read.array());
	}

	@Test
	public void testBytesSimple4Zeros() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(3, b.addr(0x4000), b.buf(0, 0, 0, 0)));
			assertEquals(4, memory.putBytes(3, b.addr(0x4000), b.buf(0, 0, 0, 0))); // Should have no effect
			assertEquals(1, getBlockRecordCount());
			// Zeros do not require buffer backing
			assertEquals(0, getBufferRecordCount());
		}

		// verify the corresponding change in state;
		Map<TraceAddressSnapRange, TraceMemoryState> expected;
		expected = new HashMap<>();
		expected.put(b.srange(Lifespan.nowOn(3), 0x4000, 0x4003), TraceMemoryState.KNOWN);
		assertEquals(expected, collectAsMap(memory.getStates(3, b.range(0x3000, 0x5000))));

		ByteBuffer read = b.buf(-1, -2, -3, -4); // Verify zeros actually written
		assertEquals(4, memory.getBytes(3, b.addr(0x4000), read));
		assertArrayEquals(b.arr(0, 0, 0, 0), read.array());
	}

	@Test
	public void testBytesSimple4Bytes() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(3, b.addr(0x4000), b.buf(1, 2, 3, 4)));
			assertEquals(1, getBlockRecordCount());
			assertEquals(1, getBufferRecordCount());
		}
		DBTraceMemoryBufferEntry bufEnt = getBufferStore().getObjectAt(0);
		assertFalse(bufEnt.isCompressed());

		// verify the corresponding change in state;
		Map<TraceAddressSnapRange, TraceMemoryState> expected;
		expected = new HashMap<>();
		expected.put(b.srange(Lifespan.nowOn(3), 0x4000, 0x4003), TraceMemoryState.KNOWN);
		assertEquals(expected, collectAsMap(memory.getStates(3, b.range(0x3000, 0x5000))));

		ByteBuffer read = ByteBuffer.allocate(4);
		assertEquals(4, memory.getBytes(3, b.addr(0x4000), read));
		assertArrayEquals(b.arr(1, 2, 3, 4), read.array());
	}

	@Test
	public void testBytesSpan4Bytes() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(3, b.addr(0x3ffe), b.buf(1, 2, 3, 4)));
			assertEquals(2, getBlockRecordCount());
			assertEquals(2, getBufferRecordCount());
		}

		ByteBuffer read = ByteBuffer.allocate(4);
		assertEquals(4, memory.getBytes(3, b.addr(0x3ffe), read));
		assertArrayEquals(b.arr(1, 2, 3, 4), read.array());
	}

	@Test
	public void testBytesSpan12BytesInChunks() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(3, b.addr(0x3ffa), b.buf(1, 2, 3, 4)));
			assertEquals(1, getBlockRecordCount());
			assertEquals(4, memory.putBytes(3, b.addr(0x3ffe), b.buf(5, 6, 7, 8)));
			assertEquals(2, getBlockRecordCount());
			assertEquals(4, memory.putBytes(3, b.addr(0x4002), b.buf(9, 10, 11, 12)));
			assertEquals(2, getBlockRecordCount());
			assertEquals(2, getBufferRecordCount());
		}

		ByteBuffer read = ByteBuffer.allocate(12);
		assertEquals(12, memory.getBytes(3, b.addr(0x3ffa), read));
		assertArrayEquals(b.arr(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12), read.array());
	}

	@Test
	public void testBytesOverflow() {
		try (Transaction tx = b.startTransaction()) {
			ByteBuffer write = b.buf(1, 2, 3, 4);
			assertEquals(2, memory.putBytes(3, b.addr(0xfffffffffffffffeL), write));
			assertEquals(2, write.remaining());
			assertEquals(1, getBlockRecordCount());
			assertEquals(1, getBufferRecordCount());
		}

		ByteBuffer read = b.buf(-1, -1, -1, -1);
		assertEquals(2, memory.getBytes(3, b.addr(0xfffffffffffffffeL), read));
		assertEquals(2, read.remaining());
		assertArrayEquals(b.arr(1, 2, -1, -1), read.array());
	}

	@Test
	public void testBytesWriteSameLater() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(3, b.addr(0x4000), b.buf(1, 2, 3, 4)));
			assertEquals(1, getBlockRecordCount());
			assertEquals(1, getBufferRecordCount());

			assertEquals(4, memory.putBytes(5, b.addr(0x4000), b.buf(1, 2, 3, 4)));
			assertEquals(1, getBlockRecordCount()); // Should not require a new block
			assertEquals(1, getBufferRecordCount()); // Definitely not another buffer
		}

		// verify the corresponding change in state;
		Map<TraceAddressSnapRange, TraceMemoryState> expected;

		expected = new HashMap<>();
		assertEquals(expected, collectAsMap(memory.getStates(2, b.range(0x3000, 0x5000))));
		assertEquals(expected, collectAsMap(memory.getStates(4, b.range(0x3000, 0x5000))));
		assertEquals(expected, collectAsMap(memory.getStates(6, b.range(0x3000, 0x5000))));

		expected = new HashMap<>();
		expected.put(b.srange(Lifespan.span(3, 4), 0x4000, 0x4003), TraceMemoryState.KNOWN);
		assertEquals(expected, collectAsMap(memory.getStates(3, b.range(0x3000, 0x5000))));
		expected = new HashMap<>();
		expected.put(b.srange(Lifespan.nowOn(5), 0x4000, 0x4003), TraceMemoryState.KNOWN);
		assertEquals(expected, collectAsMap(memory.getStates(5, b.range(0x3000, 0x5000))));

		ByteBuffer read = b.buf(0, 0, 0, 0);
		assertEquals(4, memory.getBytes(5, b.addr(0x4000), read));
		assertArrayEquals(b.arr(1, 2, 3, 4), read.array());
	}

	@Test
	public void testBytesArrayOffset() {
		try (Transaction tx = b.startTransaction()) {
			byte[] array = new byte[20];
			array[9] = -1;
			array[10] = 1;
			array[11] = 2;
			array[12] = 3;
			array[13] = 4;
			array[14] = -1;
			assertEquals(4, memory.putBytes(3, b.addr(0x4000), ByteBuffer.wrap(array, 10, 4)));
		}

		byte[] array = new byte[20];
		array[9] = -2;
		array[16] = -2;
		ByteBuffer read = ByteBuffer.wrap(array, 10, 6);
		assertEquals(6, memory.getBytes(3, b.addr(0x3fff), read));
		assertArrayEquals(b.arr(-2, 0, 1, 2, 3, 4, 0, -2), Arrays.copyOfRange(array, 9, 17));
	}

	@Test
	public void testGetBytesMostRecent() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(3, b.addr(0x4000), b.buf(1, 2, 3, 4)));
			assertEquals(4, memory.putBytes(4, b.addr(0x4002), b.buf(5, 6, 7, 8)));
			assertEquals(1, memory.putBytes(5, b.addr(0x4003), b.buf(0)));
			assertEquals(3, getBlockRecordCount());
			assertEquals(1, getBufferRecordCount());
		}

		ByteBuffer read = b.buf(-1, -1, -1, -1);
		assertEquals(4, memory.getBytes(2, b.addr(0x4000), read));
		assertArrayEquals(b.arr(-1, -1, -1, -1), read.array());

		read.position(0);
		assertEquals(4, memory.getBytes(3, b.addr(0x4000), read));
		assertArrayEquals(b.arr(1, 2, 3, 4), read.array());

		read.position(0);
		assertEquals(4, memory.getBytes(4, b.addr(0x4002), read));
		assertArrayEquals(b.arr(5, 6, 7, 8), read.array());

		read.position(0);
		assertEquals(4, memory.getBytes(4, b.addr(0x4000), read));
		assertArrayEquals(b.arr(1, 2, 5, 6), read.array());

		read = ByteBuffer.allocate(10);
		assertEquals(10, memory.getBytes(5, b.addr(0x3ffe), read));
		assertArrayEquals(b.arr(0, 0, 1, 2, 5, 0, 7, 8, 0, 0), read.array());
	}

	@Test
	public void testPutBytesIntoPastGetBytesMostRecent() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(4, b.addr(0x4800), b.buf(5, 6, 7, 8)));
			assertEquals(4, memory.putBytes(3, b.addr(0x4802), b.buf(1, 2, 3, 4)));
			assertEquals(10,
				memory.putBytes(2, b.addr(0x47fe), b.buf(9, 10, 11, 12, 13, 14, 15, 16, 17, 18)));
			assertEquals(3, getBlockRecordCount());
			assertEquals(1, getBufferRecordCount());
		}

		ByteBuffer read = b.buf(-1, -1, -1, -1);
		assertEquals(4, memory.getBytes(1, b.addr(0x4802), read));
		assertArrayEquals(b.arr(-1, -1, -1, -1), read.array());

		read.position(0);
		assertEquals(4, memory.getBytes(3, b.addr(0x4802), read));
		assertArrayEquals(b.arr(1, 2, 3, 4), read.array());

		read.position(0);
		assertEquals(4, memory.getBytes(4, b.addr(0x4800), read));
		assertArrayEquals(b.arr(5, 6, 7, 8), read.array());

		read.position(0);
		assertEquals(4, memory.getBytes(4, b.addr(0x4802), read));
		assertArrayEquals(b.arr(7, 8, 3, 4), read.array());

		read = ByteBuffer.allocate(14);
		assertEquals(14, memory.getBytes(4, b.addr(0x47fc), read));
		assertArrayEquals(b.arr(0, 0, 9, 10, 5, 6, 7, 8, 3, 4, 17, 18, 0, 0), read.array());
	}

	@Test
	public void testGetBytesCrossScratch() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(Long.MIN_VALUE, b.addr(0x4000), b.buf(1, 2, 3, 4)));
		}

		ByteBuffer read = b.buf(-1, -1, -1, -1);
		assertEquals(4, memory.getBytes(1, b.addr(0x4000), read));
		assertArrayEquals(b.arr(-1, -1, -1, -1), read.array());

		read.position(0);
		assertEquals(4, memory.getBytes(-1, b.addr(0x4000), read));
		assertArrayEquals(b.arr(1, 2, 3, 4), read.array());
	}

	@Test
	public void testPutBytesPackGetBytes() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(3, b.addr(0x4000), b.buf(1, 2, 3, 4)));
			memory.pack();
			assertEquals(1, getBlockRecordCount());
			assertEquals(1, getBufferRecordCount());
		}
		DBTraceMemoryBufferEntry bufEnt = getBufferStore().getObjectAt(0);
		assertTrue(bufEnt.isCompressed());

		ByteBuffer read = ByteBuffer.allocate(4);
		assertEquals(4, memory.getBytes(3, b.addr(0x4000), read));
		assertArrayEquals(b.arr(1, 2, 3, 4), read.array());

		assertTrue(bufEnt.isCompressed());
	}

	@Test
	public void testPutBytesPackGetFullBlock() {
		Address start = b.addr(0x4000);
		byte[] expected = new byte[memory.getBlockSize()];
		// This block needs multiple GZIP reads, but the rest of the backing buffer is zero.
		new Random(0).nextBytes(expected);
		try (Transaction tx = b.startTransaction()) {
			assertEquals(expected.length, memory.putBytes(3, start, ByteBuffer.wrap(expected)));
			memory.pack();
		}
		DBTraceMemoryBufferEntry source = getBufferStore().getObjectAt(0);
		assertTrue(source.isCompressed());

		ByteBuffer read = ByteBuffer.allocate(expected.length);
		assertEquals(expected.length, memory.getBytes(3, start, read));
		assertEquals(expected.length, read.position());
		assertArrayEquals(expected, read.array());
		assertTrue(source.isCompressed());
	}

	@Test
	public void testCopyFromCompressedBlock() throws Exception {
		Address start = b.addr(0x4000);
		byte[] expected = new byte[memory.getBlockSize()];
		// A compressible block isolates overwriting the inflated bytes from short GZIP reads.
		Arrays.fill(expected, (byte) 0x5a);
		try (Transaction tx = b.startTransaction()) {
			assertEquals(expected.length, memory.putBytes(3, start, ByteBuffer.wrap(expected)));
			memory.pack();
			DBTraceMemoryBufferEntry source = getBufferStore().getObjectAt(0);
			assertTrue(source.isCompressed());

			// A distinct destination keeps the source compressed during the copy.
			DBTraceMemoryBufferEntry destination = getBufferStore().create();
			destination.acquireBlock(0);
			destination.copyFrom(0, source, 0);
			assertTrue(source.isCompressed());

			ByteBuffer read = ByteBuffer.allocate(expected.length);
			assertEquals(expected.length, destination.getBytes(read, 0, expected.length, 0));
			assertArrayEquals(expected, read.array());
		}
	}

	@Test
	public void testPutBytesPackPutBytes() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(3, b.addr(0x4000), b.buf(1, 2, 3, 4)));
			memory.pack();
			assertEquals(1, getBlockRecordCount());
			assertEquals(1, getBufferRecordCount());
			DBTraceMemoryBufferEntry bufEnt = getBufferStore().getObjectAt(0);
			assertTrue(bufEnt.isCompressed());
			assertEquals(4, memory.putBytes(3, b.addr(0x4000), b.buf(1, 2, 3, 4)));
			assertFalse(bufEnt.isCompressed()); // TODO: This is an implementation quirk. Do I care?
		}

		ByteBuffer read = ByteBuffer.allocate(4);
		assertEquals(4, memory.getBytes(3, b.addr(0x4000), read));
		assertArrayEquals(b.arr(1, 2, 3, 4), read.array());
	}

	@Test
	public void testFindBytes() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(5, memory.putBytes(3, b.addr(0x4000), b.buf(1, 2, 3, 4, 5)));
		}

		try {
			memory.findBytes(3, b.range(0x4000, 0x4003), b.buf(1, 2, 3, 4), b.buf(-1, -1, -1), true,
				TaskMonitor.DUMMY);
		}
		catch (IllegalArgumentException e) {
			// pass
		}

		// Degenerate
		assertNull(memory.findBytes(2, b.range(0x4000, 0x4003), b.buf(), b.buf(), true,
			TaskMonitor.DUMMY));

		// Too soon
		assertNull(memory.findBytes(2, b.range(0x4000, 0x4003), b.buf(1, 2, 3, 4),
			b.buf(-1, -1, -1, -1), true, TaskMonitor.DUMMY));

		// Too small
		assertNull(memory.findBytes(3, b.range(0x4000, 0x4002), b.buf(1, 2, 3, 4),
			b.buf(-1, -1, -1, -1), true, TaskMonitor.DUMMY));

		// Too high
		assertNull(memory.findBytes(3, b.range(0x4001, 0x4004), b.buf(1, 2, 3, 4),
			b.buf(-1, -1, -1, -1), true, TaskMonitor.DUMMY));

		// Too high, into unknown
		assertNull(memory.findBytes(3, b.range(0x4001, 0x4005), b.buf(1, 2, 3, 4, 5),
			b.buf(-1, -1, -1, -1, -1), true, TaskMonitor.DUMMY));

		// Too low
		assertNull(memory.findBytes(3, b.range(0x3fff, 0x4002), b.buf(1, 2, 3, 4),
			b.buf(-1, -1, -1, -1), true, TaskMonitor.DUMMY));

		// Perfect match
		assertEquals(b.addr(0x4000), memory.findBytes(3, b.range(0x4000, 0x4003), b.buf(1, 2, 3, 4),
			b.buf(-1, -1, -1, -1), true, TaskMonitor.DUMMY));

		// Make it work for the match
		assertEquals(b.addr(0x4000), memory.findBytes(3, b.range(0x0, -1), b.buf(1, 2, 3, 4),
			b.buf(-1, -1, -1, -1), true, TaskMonitor.DUMMY));

		// Make it work for the match
		assertEquals(b.addr(0x4000),
			memory.findBytes(3, b.range(0x0, -1), b.buf(1), b.buf(-1), true, TaskMonitor.DUMMY));

		// Sub match
		assertEquals(b.addr(0x4001), memory.findBytes(3, b.range(0x4000, 0x4003), b.buf(2, 3, 4),
			b.buf(-1, -1, -1), true, TaskMonitor.DUMMY));
	}

	protected void dumpStates() {
		Msg.debug(this, "STATES");
		for (DBTraceMemorySpace space : memory.getActiveSpaces()) {
			for (Entry<TraceAddressSnapRange, TraceMemoryState> entry : space.stateMapSpace
					.entries()) {
				Msg.debug(this, "  " + entry);
			}
		}
	}

	@Test
	public void testRemoveBytes() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(10,
				memory.putBytes(2, b.addr(0x47fe), b.buf(9, 10, 11, 12, 13, 14, 15, 16, 17, 18)));
			assertEquals(4, memory.putBytes(4, b.addr(0x4800), b.buf(5, 6, 7, 8)));
			assertEquals(4, memory.putBytes(3, b.addr(0x4802), b.buf(1, 2, 3, 4)));
			assertEquals(3, getBlockRecordCount());
			assertEquals(1, getBufferRecordCount());
			/* 0x fe ff 00 01 02 03 04 05 06 07
			 * 
			 * 4:        5  6  7  8
			 * 3:              1  2  3  4
			 * 2:  9 10 11 12 13 14 15 16 17 18
			 */

			memory.removeBytes(2, b.addr(0x47ff), 14);
			/* 0x fe ff 00 01 02 03 04 05 06 07
			 * 
			 * 4:        5  6  7  8
			 * 3:              1  2  3  4
			 * 2:  9 .. .. .. .. .. .. .. .. ..
			 */
		}

		ByteBuffer read = ByteBuffer.allocate(4);
		assertEquals(4, memory.getBytes(1, b.addr(0x4802), read));
		assertArrayEquals(b.arr(0, 0, 0, 0), read.array());

		read.position(0);
		assertEquals(4, memory.getBytes(3, b.addr(0x4802), read));
		assertArrayEquals(b.arr(1, 2, 3, 4), read.array());

		read.position(0);
		assertEquals(4, memory.getBytes(4, b.addr(0x4800), read));
		assertArrayEquals(b.arr(5, 6, 7, 8), read.array());

		read.position(0);
		assertEquals(4, memory.getBytes(4, b.addr(0x4802), read));
		assertArrayEquals(b.arr(7, 8, 3, 4), read.array());

		read = ByteBuffer.allocate(14);
		assertEquals(14, memory.getBytes(4, b.addr(0x47fc), read));
		assertArrayEquals(b.arr(0, 0, 9, 0, 5, 6, 7, 8, 3, 4, 0, 0, 0, 0), read.array());

		// Check overall effect on state
		Map<TraceAddressSnapRange, TraceMemoryState> expected;
		expected = new HashMap<>();
		expected.put(b.srange(Lifespan.nowOn(2), 0x47fe, 0x47fe), TraceMemoryState.KNOWN);
		expected.put(b.srange(Lifespan.nowOn(4), 0x4800, 0x4803), TraceMemoryState.KNOWN);
		expected.put(b.srange(Lifespan.nowOn(3), 0x4804, 0x4805), TraceMemoryState.KNOWN);
		assertEquals(expected,
			collectAsMap(memory.getMostRecentStates(6, b.range(0x4700, 0x4900))));
	}

	@Test
	public void testSaveAndLoad() throws Exception {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(3, b.addr(0x4000), b.buf(1, 2, 3, 4)));
			assertEquals(1, getBlockRecordCount());
			assertEquals(1, getBufferRecordCount());
		}

		Path tmp = Files.createTempFile("test", ".db");
		Files.delete(tmp); // saveAs must create the file
		b.trace.getDBHandle().saveAs(tmp.toFile(), false, new ConsoleTaskMonitor());

		DBHandle opened = new DBHandle(tmp.toFile());
		DBTrace restored = null;
		try {
			restored = new DBTrace(opened, OpenMode.UPDATE, new ConsoleTaskMonitor(), this);

			DBTraceMemorySpace rSpace =
				restored.getMemoryManager().getMemorySpace(b.language.getDefaultDataSpace(), true);
			assertEquals(1, rSpace.bufferStore.getRecordCount());

			// verify the corresponding change in state;
			Map<TraceAddressSnapRange, TraceMemoryState> expected;
			expected = new HashMap<>();
			expected.put(b.srange(Lifespan.nowOn(3), 0x4000, 0x4003), TraceMemoryState.KNOWN);
			assertEquals(expected, collectAsMap(memory.getStates(3, b.range(0x3000, 0x5000))));

			ByteBuffer read = ByteBuffer.allocate(4);
			assertEquals(4, rSpace.getBytes(3, b.addr(0x4000), read));
			assertArrayEquals(b.arr(1, 2, 3, 4), read.array());
		}
		finally {
			if (restored != null) {
				restored.release(this);
			}
		}
	}

	@Test
	public void testAddButAbortedStillEmpty() throws Exception {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(3, b.addr(0x4000), b.buf(1, 2, 3, 4)));
			assertEquals(1, getBlockRecordCount());
			assertEquals(1, getBufferRecordCount());

			// verify the corresponding change in state;
			Map<TraceAddressSnapRange, TraceMemoryState> expected;
			expected = new HashMap<>();
			expected.put(b.srange(Lifespan.nowOn(3), 0x4000, 0x4003), TraceMemoryState.KNOWN);
			assertEquals(expected, collectAsMap(memory.getStates(3, b.range(0x3000, 0x5000))));

			tx.abort();
		}
		assertEquals(0, getBlockRecordCount());
		assertEquals(0, getBufferRecordCount());

		// verify the corresponding change in state;
		Map<AddressRange, TraceMemoryState> expected;
		expected = new HashMap<>();
		assertEquals(expected, collectAsMap(memory.getStates(3, b.range(0x3000, 0x5000))));

		ByteBuffer read = ByteBuffer.allocate(4);
		assertEquals(4, memory.getBytes(3, b.addr(0x4000), read));
		assertArrayEquals(b.arr(0, 0, 0, 0), read.array());
	}

	@Test
	public void testAddThenUndo() throws Exception {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(3, b.addr(0x4000), b.buf(1, 2, 3, 4)));
			assertEquals(1, getBlockRecordCount());
			assertEquals(1, getBufferRecordCount());

			// verify the corresponding change in state;
			Map<TraceAddressSnapRange, TraceMemoryState> expected;
			expected = new HashMap<>();
			expected.put(b.srange(Lifespan.nowOn(3), 0x4000, 0x4003), TraceMemoryState.KNOWN);
			assertEquals(expected, collectAsMap(memory.getStates(3, b.range(0x3000, 0x5000))));
		}
		b.trace.undo();

		assertEquals(0, getBlockRecordCount());
		assertEquals(0, getBufferRecordCount());

		// verify the corresponding change in state;
		Map<AddressRange, TraceMemoryState> expected;
		expected = new HashMap<>();
		assertEquals(expected, collectAsMap(memory.getStates(3, b.range(0x3000, 0x5000))));

		ByteBuffer read = ByteBuffer.allocate(4);
		assertEquals(4, memory.getBytes(3, b.addr(0x4000), read));
		assertArrayEquals(b.arr(0, 0, 0, 0), read.array());
	}

	@Test
	public void testAddThenUndoThenRedo() throws Exception {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(4, memory.putBytes(3, b.addr(0x4000), b.buf(1, 2, 3, 4)));
			assertEquals(1, getBlockRecordCount());
			assertEquals(1, getBufferRecordCount());

			// verify the corresponding change in state;
			Map<TraceAddressSnapRange, TraceMemoryState> expected;
			expected = new HashMap<>();
			expected.put(b.srange(Lifespan.nowOn(3), 0x4000, 0x4003), TraceMemoryState.KNOWN);
			assertEquals(expected, collectAsMap(memory.getStates(3, b.range(0x3000, 0x5000))));
		}
		b.trace.undo();

		assertEquals(0, getBlockRecordCount());
		assertEquals(0, getBufferRecordCount());

		// verify the corresponding change in state;
		Map<TraceAddressSnapRange, TraceMemoryState> expected;
		expected = new HashMap<>();
		assertEquals(expected, collectAsMap(memory.getStates(3, b.range(0x3000, 0x5000))));

		ByteBuffer read = ByteBuffer.allocate(4);
		assertEquals(4, memory.getBytes(3, b.addr(0x4000), read));
		assertArrayEquals(b.arr(0, 0, 0, 0), read.array());

		b.trace.redo();

		assertEquals(1, getBlockRecordCount());
		assertEquals(1, getBufferRecordCount());

		expected = new HashMap<>();
		expected.put(b.srange(Lifespan.nowOn(3), 0x4000, 0x4003), TraceMemoryState.KNOWN);
		assertEquals(expected, collectAsMap(memory.getStates(3, b.range(0x3000, 0x5000))));

		read.position(0);
		assertEquals(4, memory.getBytes(3, b.addr(0x4000), read));
		assertArrayEquals(b.arr(1, 2, 3, 4), read.array());
	}

	@Test
	public void testHighBlockNumbers() throws Exception {
		/**
		 * This test gets down into the block buffer implementation. If the block number exceeds
		 * 127, if might (accidentally) get treated as negative. Thanks Java! We can create this
		 * situation by writing to the same b.address at more than 127 different snaps.
		 */

		try (Transaction tx = b.startTransaction()) {
			for (int i = 0; i < 300; i++) {
				memory.putBytes(i, b.addr(0x4000), b.buf(1, 2, 3, i % 256));
			}
		}

		for (int i = 0; i < 300; i++) {
			ByteBuffer buf = ByteBuffer.allocate(4);
			memory.getBytes(i, b.addr(0x4000), buf);
			assertArrayEquals(b.arr(1, 2, 3, i % 256), buf.array());
		}
	}

	@Test
	public void testOverlaySpaces() throws Exception {
		try (Transaction tx = b.startTransaction()) {
			AddressSpace os = memory.createOverlayAddressSpace("test",
				b.trace.getBaseAddressFactory().getDefaultAddressSpace());
			DBTraceMemorySpace space = memory.getMemorySpace(os, true);
			assertEquals(4, space.putBytes(0, os.getAddress(0x4000), b.buf(1, 2, 3, 4)));

			ByteBuffer read = ByteBuffer.allocate(4);
			// This is from original space, not overlay, so should be 0s
			assertEquals(4, memory.getBytes(0, b.addr(0x4000), read));
			assertArrayEquals(b.arr(0, 0, 0, 0), read.array());
			read.clear();

			assertEquals(4, space.getBytes(0, os.getAddress(0x4000), read));
			assertArrayEquals(b.arr(1, 2, 3, 4), read.array());
		}
	}

	@Test
	public void testReplicateNpeScenario() throws Exception {
		ByteBuffer buf4k = ByteBuffer.allocate(0x1000);
		AddressSetView set = b.set(
			b.range(0x00400000, 0x00404fff),
			b.range(0x00605000, 0x00606fff),
			b.range(0x7ffff7a2c000L, 0x7ffff7a33fffL));
		Random random = new Random();
		for (int i = 0; i < 30; i++) {
			try (Transaction tx = b.startTransaction()) {
				for (int j = 0; j < 3; j++) {
					for (AddressRange r : set) {
						for (AddressRange rc : new AddressRangeChunker(r, 0x1000)) {
							if (random.nextInt(100) < 20) {
								memory.setState(0, rc, TraceMemoryState.ERROR);
								continue;
							}
							buf4k.position(0);
							buf4k.limit(0x1000);
							memory.putBytes(0, rc.getMinAddress(), buf4k);
						}
					}
				}
			}

			try (Transaction tx = b.startTransaction()) {
				memory.setState(0, b.range(0, -1), TraceMemoryState.UNKNOWN);
			}
		}
	}

	@Test
	public void testFindBytesAcrossLifespan() {
		try (Transaction tx = b.startTransaction()) {
			assertEquals(5, memory.putBytes(2, b.addr(0x4ffb), b.buf(1, 1, 1, 1, 1)));
			assertEquals(5, memory.putBytes(3, b.addr(0x4000), b.buf(1, 2, 3, 4, 5)));
			// Test lifespan
			assertEquals(5, memory.putBytes(4, b.addr(0x4001), b.buf(1, 2, 3, 4, 5)));
			assertEquals(5, memory.putBytes(5, b.addr(0x4200), b.buf(1, 2, 3, 4, 5)));
			// Test block spanning
			assertEquals(5, memory.putBytes(6, b.addr(0x4fff), b.buf(1, 2, 3, 4, 5)));
			assertEquals(5, memory.putBytes(7, b.addr(0x4321), b.buf(1, 2, 3, 4, 5)));
			assertEquals(5, memory.putBytes(8, b.addr(0x4000), b.buf(1, 2, 3, 4, 5)));
			assertEquals(5, memory.putBytes(9, b.addr(0x4000), b.buf(1, 1, 1, 1, 1)));
			assertEquals(5, memory.putBytes(10, b.addr(0x5ffb), b.buf(1, 1, 1, 1, 1)));

		}

		ImmutableTraceAddressSnapRange hit1 =
				new ImmutableTraceAddressSnapRange(b.range(0x4000, 0x4005), Lifespan.at(3));
		ImmutableTraceAddressSnapRange hit2 =
				new ImmutableTraceAddressSnapRange(b.range(0x4001, 0x4006), Lifespan.span(4, 7));
		ImmutableTraceAddressSnapRange hit3 =
				new ImmutableTraceAddressSnapRange(b.range(0x4200, 0x4205), Lifespan.nowOn(5));
		ImmutableTraceAddressSnapRange hit4 =
				new ImmutableTraceAddressSnapRange(b.range(0x4fff, 0x5004), Lifespan.nowOn(6));
		ImmutableTraceAddressSnapRange hit5 =
				new ImmutableTraceAddressSnapRange(b.range(0x4321, 0x4326), Lifespan.nowOn(7));
		ImmutableTraceAddressSnapRange hit6 =
				new ImmutableTraceAddressSnapRange(b.range(0x4000, 0x4005), Lifespan.at(8));
		ImmutableTraceAddressSnapRange hit7 =
				new ImmutableTraceAddressSnapRange(b.range(0x3fff, 0x4005), Lifespan.nowOn(9));
		ImmutableTraceAddressSnapRange hit8 =
				new ImmutableTraceAddressSnapRange(b.range(0x4ffb, 0x5001), Lifespan.span(2, 5));
		ImmutableTraceAddressSnapRange hit9 =
				new ImmutableTraceAddressSnapRange(b.range(0x5ffb, 0x6001), Lifespan.nowOn(10));

		// Lifespan All
		List<TraceAddressSnapRange> bytesAcrossLifespan =
				memory.findBytesAcrossLifespan(Lifespan.ALL, b.range(0, 0xFFFF_FFFF_FFFF_FFFFL),
						new byte[] { 1, 2, 3, 4, 5 }, TaskMonitor.DUMMY);
		assertContainsExactly(List.of(hit1, hit2, hit3, hit4, hit5, hit6), bytesAcrossLifespan);

		// Narrow lifespan
		bytesAcrossLifespan = memory.findBytesAcrossLifespan(Lifespan.before(5),
				b.range(0, 0xFFFF_FFFF_FFFF_FFFFL),
				new byte[] { 1, 2, 3, 4, 5 }, TaskMonitor.DUMMY);
		assertContainsExactly(List.of(hit1, hit2), bytesAcrossLifespan);

		// Narrow Range
		bytesAcrossLifespan = memory.findBytesAcrossLifespan(Lifespan.ALL, b.range(0x4200, 0x4500),
				new byte[] { 1, 2, 3, 4, 5 }, TaskMonitor.DUMMY);
		assertContainsExactly(List.of(hit3, hit5), bytesAcrossLifespan);

		// Narrow lifespan/range
		bytesAcrossLifespan = memory.findBytesAcrossLifespan(Lifespan.since(5),
				b.range(0x4200, 0x4500),
				new byte[] { 1, 2, 3, 4, 5 }, TaskMonitor.DUMMY);
		assertContainsExactly(List.of(hit3), bytesAcrossLifespan);

		// Narrow lifespan/range (miss)
		bytesAcrossLifespan = memory.findBytesAcrossLifespan(Lifespan.before(5),
				b.range(0x4200, 0x4500),
				new byte[] { 1, 2, 3, 4, 5 }, TaskMonitor.DUMMY);
		assertContainsExactly(List.of(), bytesAcrossLifespan);

		// Empty pattern
		bytesAcrossLifespan =
				memory.findBytesAcrossLifespan(Lifespan.ALL, b.range(0, 0xFFFF_FFFF_FFFF_FFFFL), new byte[] {},
						TaskMonitor.DUMMY);
		assertContainsExactly(List.of(), bytesAcrossLifespan);

		// Leading 0s, with block crossing
		bytesAcrossLifespan = memory.findBytesAcrossLifespan(Lifespan.ALL,
				b.range(0, 0xFFFF_FFFF_FFFF_FFFFL),
				new byte[] { 0, 1, 1, 1, 1, 1 }, TaskMonitor.DUMMY);
		// hit7 should work, no memory block means it's all 0s
		assertContainsExactly(List.of(hit7), bytesAcrossLifespan);

		// Trailing 0s, with block crossing
		bytesAcrossLifespan = memory.findBytesAcrossLifespan(Lifespan.before(6),
				b.range(0, 0xFFFF_FFFF_FFFF_FFFFL),
				new byte[] { 1, 1, 1, 1, 1, 0 }, TaskMonitor.DUMMY);
		// hit8 should work, no memory block means it's all 0s
		assertContainsExactly(List.of(hit8), bytesAcrossLifespan);

		// 1 byte intersect on range, start of pattern, with block crossing
		bytesAcrossLifespan = memory.findBytesAcrossLifespan(Lifespan.ALL, b.range(0x4fff, 0x4fff),
				new byte[] { 1, 2, 3, 4, 5  }, TaskMonitor.DUMMY);
		assertContainsExactly(List.of(hit4), bytesAcrossLifespan);

		// 1 byte intersect on range, end of pattern, with block crossing
		bytesAcrossLifespan = memory.findBytesAcrossLifespan(Lifespan.ALL, b.range(0x5004, 0x5004),
				new byte[] { 1, 2, 3, 4, 5  }, TaskMonitor.DUMMY);
		assertContainsExactly(List.of(hit4), bytesAcrossLifespan);

		// Block crossing into never touched memory
		bytesAcrossLifespan = memory.findBytesAcrossLifespan(Lifespan.nowOn(6),
				b.range(0, 0xFFFF_FFFF_FFFF_FFFFL),
				new byte[] { 1, 1, 1, 1, 1, 0 }, TaskMonitor.DUMMY);
		assertContainsExactly(List.of(hit9), bytesAcrossLifespan);
	}

	/**
	 * Based on old issue: https://github.com/NationalSecurityAgency/ghidra/issues/2760 that came up
	 * again in another context.
	 * 
	 * @throws Exception because
	 */
	@Test
	@Ignore("Developer's desk")
	public void testReplicateClassCastExceptionScenario() throws Exception {
		final int TICKS = 100_000;

		assumeFalse(SystemUtilities.isInTestingBatchMode());
		TraceMemoryManager memory = b.trace.getMemoryManager();
		TraceThreadManager threads = b.trace.getThreadManager();

		try (Transaction tx = b.startTransaction()) {
			TraceThread th = threads.addThread("Threads[0]", Lifespan.nowOn(1));
			b.createObjectsFramesAndRegs(th, Lifespan.nowOn(0), b.host, 1);
			TraceMemorySpace regspace = memory.getMemoryRegisterSpace(th, true);
			Register pc = b.trace.getBaseLanguage().getProgramCounter();

			long start = System.currentTimeMillis();
			// For each tick, write PC with a dummy value
			for (int tick = 0; tick < TICKS; tick++) {
				RegisterValue value = new RegisterValue(pc, BigInteger.valueOf(tick));
				regspace.setValue(tick, value); // CRASH HERE
			}
			long current = System.currentTimeMillis();
			double ticksPerSecond = 1000.0 * TICKS / (current - start);
			Msg.debug(this, "%f/s".formatted(ticksPerSecond));
		}
	}

	@Test
	public void testPrimedHighAddressStateCacheAfterWholeSpaceUnknown() throws Exception {
		AddressSet visible = new AddressSet(b.range(0x7ffd1f5b4e10L, 0x7ffd1f5b4f6fL));
		AddressSet listing = new AddressSet(b.range(0x7ffd1f5b4ebfL, 0x7ffd1f5b4ec8L));
		Lifespan span = Lifespan.at(0);
		DBTraceMemorySpace registerSpace;
		try (Transaction tx = b.startTransaction()) {
			AddressSpace registers = b.trace.getBaseAddressFactory().getRegisterSpace();
			AddressSpace overlay = memory.createOverlayAddressSpace("ThreadRegisters", registers);
			assertTrue(overlay.isRegisterSpace());
			registerSpace = memory.getMemorySpace(overlay, true);
			assertEquals(352,
				memory.putBytes(0, visible.getMinAddress(), ByteBuffer.allocate(352)));
		}
		assertTrue(registerSpace.getAddressesWithState(span, visible,
			StatePredicate.IS_KNOWN_OR_ERROR).isEmpty());
		assertTrue("A foreign-space stock-predicate query must not populate the cache",
			registerSpace.addressSetStateCache.isEmpty());
		assertTrue(registerSpace.getAddressesWithState(span, visible,
			state -> state == TraceMemoryState.KNOWN || state == TraceMemoryState.ERROR).isEmpty());
		assertTrue("A foreign-space non-stock-predicate query must not populate the cache",
			registerSpace.addressSetStateCache.isEmpty());
		DBTraceMemorySpace space = memory.getMemorySpace(visible.getMinAddress().getAddressSpace(),
			false);
		assertNotNull(space);
		assertEquals(visible,
			memory.getAddressesWithState(span, visible, StatePredicate.IS_KNOWN_OR_ERROR));
		assertEquals(listing,
			memory.getAddressesWithState(span, listing, StatePredicate.IS_KNOWN_OR_ERROR));
		assertFalse("The regression must actually prime the stock-predicate cache",
			space.addressSetStateCache.isEmpty());

		b.trace.setEventsEnabled(false);
		try (var _ = b.suspendEvents(); var _ = b.startTransaction()) {
			AddressSpace ram = visible.getMinAddress().getAddressSpace();
			AddressRange wholeSpace =
				new AddressRangeImpl(ram.getMinAddress(), ram.getMaxAddress());
			memory.setState(0, wholeSpace, TraceMemoryState.UNKNOWN);
			assertTrue("Changing state must discard primed cache entries",
				space.addressSetStateCache.isEmpty());
			// Repeat the invalidation after priming the now-empty result, as two
			// independent invalidation notifications can arrive at the same snapshot.
			assertEquals(new AddressSet(), memory.getAddressesWithState(span, visible,
				StatePredicate.IS_KNOWN_OR_ERROR));
			memory.setState(0, wholeSpace, TraceMemoryState.UNKNOWN);
		}

		assertEquals(TraceMemoryState.UNKNOWN, memory.getState(0, b.addr(0x7ffd1f5b4ec0L)));
		for (AddressSet query : new AddressSet[] { visible, listing }) {
			AddressSetView uncached = memory.getAddressesWithState(span, query,
				state -> state == TraceMemoryState.KNOWN || state == TraceMemoryState.ERROR);
			AddressSetView cached =
				memory.getAddressesWithState(span, query, StatePredicate.IS_KNOWN_OR_ERROR);
			assertTrue(uncached.isEmpty());
			assertEquals(uncached, cached);
			assertEquals(query, query.subtract(cached));
		}
	}
}
