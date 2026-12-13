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
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** Creates minimal deterministic page files for packet-reader integration tests. */
final class TtdSyntheticRunBuilder {
	private static final int PAGE_SIZE = 1 << 16;
	private static final int PAGE_HEADER_SIZE = 0x1c;
	private static final long IMAGE_BASE = 0x180000000L;
	private static final long IMAGE_SIZE = 0x3000;
	private static final long CHECKSUM = 0x1234;
	private static final long TIMESTAMP = 0x6789abcdL;

	private TtdSyntheticRunBuilder() {
	}

	static File createProcess(Path path) throws IOException {
		byte[] module = modulePacket();
		byte[] capture = memoryPacket(IMAGE_BASE, pePage());
		byte[] unload = unloadPacket(0x20, IMAGE_BASE);
		byte[] file = createFile(3);
		ByteBuffer data = ByteBuffer.wrap(file).order(ByteOrder.LITTLE_ENDIAN);
		writePage(data, 1, 1, 0, 2, List.of(module, unload), 4);
		writePage(data, 2, 1, 1, 2, List.of(capture), 0);
		Files.write(path, file);
		return path.toFile();
	}

	static File createMajorSequence(Path path, int majorCount) throws IOException {
		List<byte[]> packets = new ArrayList<>();
		packets.add(hardMarker(0));
		for (int major = 1; major <= majorCount; major++) {
			packets.add(softMarker(major));
		}
		writeSinglePage(path, 2, packets, 0);
		return path.toFile();
	}

	static File createMajorSequenceWithFalseStart(Path path) throws IOException {
		byte[] file = createFile(2);
		ByteBuffer data = ByteBuffer.wrap(file).order(ByteOrder.LITTLE_ENDIAN);
		List<byte[]> packets = List.of(hardMarker(0), softMarker(1), softMarker(2));
		int prefixBytes = 0x50;
		writePage(data, 1, 2, 0, 1, packets, prefixBytes);
		data.position(PAGE_SIZE + PAGE_HEADER_SIZE);
		data.put(hardMarker(0x40));
		data.put(softMarker(0x41));
		data.putInt(0x7f); // Prevent the false prefix from framing the remaining packet suffix.
		Files.write(path, file);
		return path.toFile();
	}

	private static void writeSinglePage(Path path, int streamId, List<byte[]> packets,
			int prefixBytes) throws IOException {
		byte[] file = createFile(2);
		ByteBuffer data = ByteBuffer.wrap(file).order(ByteOrder.LITTLE_ENDIAN);
		writePage(data, 1, streamId, 0, 1, packets, prefixBytes);
		Files.write(path, file);
	}

	private static byte[] createFile(int pages) {
		byte[] file = new byte[pages * PAGE_SIZE];
		ByteBuffer data = ByteBuffer.wrap(file).order(ByteOrder.LITTLE_ENDIAN);
		data.put("TTDLog\0".getBytes(StandardCharsets.US_ASCII));
		data.put(0x14, (byte) 1);
		data.put(0x18, (byte) 16);
		return file;
	}

	private static void writePage(ByteBuffer data, int pageIndex, int streamId,
			int indexInStream, int nextPage, List<byte[]> packets, int prefixBytes) {
		int page = pageIndex * PAGE_SIZE;
		data.position(page).put("Page".getBytes(StandardCharsets.US_ASCII));
		data.putInt(page + 4, streamId);
		data.putInt(page + 8, indexInStream);
		data.putInt(page + 12, pageIndex);
		data.putInt(page + 16, nextPage);
		data.putInt(page + 20, packets.size());
		int used = 8 + prefixBytes + packets.stream().mapToInt(p -> p.length).sum();
		data.putInt(page + 24, used);
		data.position(page + PAGE_HEADER_SIZE + prefixBytes);
		for (byte[] packet : packets) {
			data.put(packet);
		}
	}

	private static byte[] hardMarker(long major) {
		ByteBuffer packet = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
		packet.put(new byte[] { 4, 2, 0, 0 }).putLong(major).putLong(0).putInt(0x52d);
		return packet.array();
	}

	private static byte[] softMarker(long major) {
		ByteBuffer packet = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN);
		packet.put(new byte[] { 4, 1, 0, 0 }).putLong(major).putLong(0);
		return packet.array();
	}

	private static byte[] modulePacket() {
		byte[] name = "C:\\synthetic\\fixture.exe\0".getBytes(StandardCharsets.UTF_16LE);
		int characters = name.length / 2;
		int size = (38 + name.length + 3) & ~3;
		ByteBuffer packet = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
		packet.putInt(0x0c)
				.putLong(2)
				.putLong(IMAGE_BASE)
				.putInt((int) IMAGE_SIZE)
				.putInt((int) CHECKSUM)
				.putInt((int) TIMESTAMP)
				.putInt(7)
				.putShort((short) characters)
				.put(name);
		return packet.array();
	}

	private static byte[] memoryPacket(long address, byte[] bytes) {
		ByteBuffer packet = ByteBuffer.allocate(12 + bytes.length).order(ByteOrder.LITTLE_ENDIAN);
		packet.put((byte) 0x11)
				.put((byte) 0)
				.putShort((short) bytes.length)
				.putLong(address)
				.put(bytes);
		return packet.array();
	}

	private static byte[] unloadPacket(long major, long base) {
		return ByteBuffer.allocate(24)
				.order(ByteOrder.LITTLE_ENDIAN)
				.putInt(0x0d)
				.putLong(major)
				.putLong(base)
				.putInt(9)
				.array();
	}

	private static byte[] pePage() {
		byte[] bytes = new byte[0x1000];
		ByteBuffer pe = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		pe.putShort(0, (short) 0x5a4d);
		pe.putInt(0x3c, 0x80);
		pe.putInt(0x80, 0x4550);
		pe.putInt(0x88, (int) TIMESTAMP);
		pe.putShort(0x98, (short) 0x20b);
		pe.putInt(0x98 + 56, (int) IMAGE_SIZE);
		pe.putInt(0x98 + 64, (int) CHECKSUM);
		return bytes;
	}
}
