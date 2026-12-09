/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package db;

import static org.junit.Assert.*;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

/**
 * UC-C1 boundary test for {@link NativeAddressMap}. The expected keys are the
 * goldens of {@code ghidra.program.database.map.AddressMapDB} (same values as
 * {@code AddressMapDBTest}): type tag in bits 63..60, then base index in
 * bits 59..32, then the 32-bit offset.
 *
 * The native side is gated exactly like the other native facades; when the DLL
 * is not present the class is skipped rather than failed. Run with
 * {@code -I docs/programdb/tools/native-address-map.init.gradle}.
 */
public class NativeAddressMapTest {

	private static final long INVALID = -1;

	private NativeAddressMap view;
	private NativeAddressMap.Handle handle;

	@Before
	public void setUp() {
		Assume.assumeTrue("ghidra.db.nativeAddressMap.enabled is off",
			NativeAddressMap.isRequested());
		view = NativeAddressMap.get();
		Assume.assumeNotNull(view);
		handle = view.open(snapshot(0, spaces(), bases()));
	}

	@After
	public void tearDown() {
		if (handle != null) {
			handle.close();
		}
	}

	@Test
	public void registerAndStackGoldens() {
		assertEquals(0x3000_0000_0000_0000L, encode(1, 4, 0, 0));
		assertEquals(0x3000_0000_0000_000aL, encode(1, 4, 10, 0));
		assertEquals(0x3000_0000_ffff_ffffL, encode(1, 4, -1, 0));
		assertEquals(0x4000_0000_0000_0000L, encode(2, 5, 0, 0));
		assertEquals(0x4000_0000_ffff_ffffL, encode(2, 5, -1, 0));

		NativeAddressMap.Decoded decoded = handle.decode(0x3000_0000_0000_000aL);
		assertEquals(3, decoded.kind);
		assertEquals(10, decoded.offset);
		decoded = handle.decode(0x4000_0000_ffff_ffffL);
		assertEquals(4, decoded.kind);
		assertEquals(-1, decoded.offset);
	}

	@Test
	public void variableExternalAndHashGoldens() {
		assertEquals(0x5000_0000_0000_0007L, encode(3, 10, 7, 0));
		assertEquals(0x6000_0000_0000_0007L, encode(4, 11, 7, 0));
		assertEquals(0x7000_0000_0000_0abcL,
			encode(5, 14, 0xabc, NativeAddressMap.DESC_FLAG_HASH));

		assertEquals(7, handle.decode(0x5000_0000_0000_0007L).offset);
		assertEquals(7, handle.decode(0x6000_0000_0000_0007L).offset);
		assertEquals(0xabc, handle.decode(0x7000_0000_0000_0abcL).offset);
	}

	@Test
	public void noAddressAndExtFrom() {
		assertEquals(-2, encodeAbsolute(0, 15, 0, NativeAddressMap.DESC_FLAG_EXT_FROM));
		NativeAddressMap.KeyResult plain = handle.encodeAbsolute(
			desc(0, 15, 0, 0), NativeAddressMap.OP_MATCH);
		assertEquals(NativeAddressMap.STATUS_INVALID, plain.status);
		assertEquals(INVALID, plain.key);

		NativeAddressMap.Decoded decoded = handle.decode(-2);
		assertEquals(15, decoded.kind);
		assertEquals(NativeAddressMap.DECODE_FLAG_EXT_FROM,
			decoded.flags & NativeAddressMap.DECODE_FLAG_EXT_FROM);
	}

	@Test
	public void memoryRelocatableAndAbsolute() {
		assertEquals(0x2000_0000_0001_0010L,
			encode(0, 1, 0x10010, NativeAddressMap.DESC_FLAG_MEMORY));
		assertEquals(0x1000_0000_0001_0010L,
			encodeAbsolute(0, 1, 0x10010, NativeAddressMap.DESC_FLAG_MEMORY));

		NativeAddressMap.Decoded decoded = handle.decode(0x2000_0000_0001_0010L);
		assertEquals(2, decoded.kind);
		assertEquals(0x10010, decoded.offset);
		decoded = handle.decode(0x1000_0000_0001_0010L);
		assertEquals(1, decoded.kind);
		assertEquals(0x10010, decoded.offset);
	}

	@Test
	public void secondSegmentUsesItsBaseIndex() {
		assertEquals(0x2000_0001_0000_0010L,
			encode(0, 1, 0x1_0000_0010L, NativeAddressMap.DESC_FLAG_MEMORY));
		NativeAddressMap.Decoded decoded = handle.decode(0x2000_0001_0000_0010L);
		assertEquals(1, decoded.baseIndex);
		assertEquals(0x10, decoded.offset);
	}

	@Test
	public void missingBaseMatchesJavaInvalidKey() {
		NativeAddressMap.KeyResult result = handle.encode(
			desc(0, 1, 0x2_0000_0000L, NativeAddressMap.DESC_FLAG_MEMORY),
			NativeAddressMap.OP_MATCH);
		assertEquals(NativeAddressMap.STATUS_INVALID, result.status);
		assertEquals(INVALID, result.key);

		result = handle.encode(
			desc(0, 1, 0x2_0000_0000L, NativeAddressMap.DESC_FLAG_MEMORY),
			NativeAddressMap.OP_CREATE);
		assertEquals(NativeAddressMap.STATUS_NEED_CREATE, result.status);
	}

	@Test
	public void singleSegmentKeyRange() {
		long[][] ranges = handle.keyRanges(
			desc(0, 1, 0x100, NativeAddressMap.DESC_FLAG_MEMORY),
			desc(0, 1, 0x200, NativeAddressMap.DESC_FLAG_MEMORY), false);
		assertEquals(1, ranges.length);
		assertArrayEquals(new long[] { 0x2000_0000_0000_0100L, 0x2000_0000_0000_0200L },
			ranges[0]);
	}

	@Test
	public void rangeCrossingSegmentBoundarySplits() {
		long[][] ranges = handle.keyRanges(
			desc(0, 1, 0xffff_fff0L, NativeAddressMap.DESC_FLAG_MEMORY),
			desc(0, 1, 0x1_0000_0010L, NativeAddressMap.DESC_FLAG_MEMORY), false);
		assertEquals(2, ranges.length);
		assertEquals(0x2000_0000_ffff_fff0L, ranges[0][0]);
		assertEquals(0x2000_0001_0000_0010L, ranges[1][1]);
	}

	@Test
	public void nonMemoryKeyRangeUsesTypeEncoding() {
		long[][] ranges = handle.keyRanges(desc(2, 5, 0, 0), desc(2, 5, 0x20, 0), true);
		assertEquals(1, ranges.length);
		assertArrayEquals(new long[] { 0x4000_0000_0000_0000L, 0x4000_0000_0000_0020L },
			ranges[0]);
	}

	@Test
	public void closedHandleIsRejected() {
		handle.close();
		assertThrows(IllegalStateException.class,
			() -> handle.encode(desc(1, 4, 0, 0), NativeAddressMap.OP_MATCH));
	}

	@Test
	public void imageBaseShiftIsAppliedOnDecode() {
		NativeAddressMap.Handle shifted = view.open(snapshot(0x1_0000, spaces(), bases()));
		try {
			assertEquals(0x2000_0000_0000_0010L,
				shifted.encode(desc(0, 1, 0x1_0010, NativeAddressMap.DESC_FLAG_MEMORY),
					NativeAddressMap.OP_MATCH).key);
			assertEquals(0x1_0010, shifted.decode(0x2000_0000_0000_0010L).offset);
		}
		finally {
			shifted.close();
		}
	}

	private long encode(int rank, int type, long offset, int flags) {
		NativeAddressMap.KeyResult result =
			handle.encode(desc(rank, type, offset, flags), NativeAddressMap.OP_MATCH);
		assertEquals(NativeAddressMap.STATUS_OK, result.status);
		return result.key;
	}

	private long encodeAbsolute(int rank, int type, long offset, int flags) {
		NativeAddressMap.KeyResult result =
			handle.encodeAbsolute(desc(rank, type, offset, flags), NativeAddressMap.OP_MATCH);
		assertEquals(NativeAddressMap.STATUS_OK, result.status);
		return result.key;
	}

	private static NativeAddressMap.Desc desc(int rank, int type, long offset, int flags) {
		NativeAddressMap.Desc desc = new NativeAddressMap.Desc();
		desc.rank = rank;
		desc.type = type;
		desc.offset = offset;
		desc.flags = flags;
		return desc;
	}

	private static SpaceSpec[] spaces() {
		return new SpaceSpec[] {
			new SpaceSpec(0, 1, false, 64, -1L, 0),          // default RAM
			new SpaceSpec(1, 4, false, 32, 0xffff_ffffL, 0),  // register
			new SpaceSpec(2, 5, true, 32, Integer.MAX_VALUE, Integer.MIN_VALUE), // stack
			new SpaceSpec(3, 10, false, 32, 0xffff_ffffL, 0), // external
			new SpaceSpec(4, 11, false, 32, 0xffff_ffffL, 0), // variable
			new SpaceSpec(5, 14, false, 60, (1L << 60) - 1, 0) // hash
		};
	}

	private static BaseSpec[] bases() {
		return new BaseSpec[] {
			new BaseSpec(0, false, 0),
			new BaseSpec(0, false, 0x1_0000_0000L)
		};
	}

	private static byte[] snapshot(long imageBase, SpaceSpec[] spaces, BaseSpec[] bases) {
		int size = 48 + 32 * spaces.length + 16 * bases.length;
		ByteBuffer buffer = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
		buffer.putInt(0x5041_4d41); // "AMAP"
		buffer.putInt(1);
		buffer.putLong(imageBase);
		buffer.putInt(0); // default rank
		buffer.putInt(2); // stack rank
		buffer.putLong(-(1L << 31));
		buffer.putLong(Integer.MAX_VALUE);
		buffer.putInt(spaces.length);
		buffer.putInt(bases.length);
		for (SpaceSpec space : spaces) {
			buffer.putInt(space.rank);
			buffer.putInt(space.type);
			buffer.putInt(space.signed ? 1 : 0);
			buffer.putInt(space.sizeBits);
			buffer.putLong(space.maxOffset);
			buffer.putLong(space.minOffset);
		}
		for (BaseSpec base : bases) {
			buffer.putInt(base.rank);
			buffer.putInt(base.signed ? 1 : 0);
			buffer.putLong(base.offset);
		}
		return buffer.array();
	}

	private static final class SpaceSpec {
		final int rank;
		final int type;
		final boolean signed;
		final int sizeBits;
		final long maxOffset;
		final long minOffset;

		SpaceSpec(int rank, int type, boolean signed, int sizeBits, long maxOffset,
				long minOffset) {
			this.rank = rank;
			this.type = type;
			this.signed = signed;
			this.sizeBits = sizeBits;
			this.maxOffset = maxOffset;
			this.minOffset = minOffset;
		}
	}

	private static final class BaseSpec {
		final int rank;
		final boolean signed;
		final long offset;

		BaseSpec(int rank, boolean signed, long offset) {
			this.rank = rank;
			this.signed = signed;
			this.offset = offset;
		}
	}
}
