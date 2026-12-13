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
package ghidra.file.formats.apple.dmg;

import java.io.File;
import java.io.IOException;
import java.util.*;

import ghidra.app.util.bin.ByteProvider;
import ghidra.file.formats.apple.dmg.UDIFImage.Chunk;
import ghidra.file.formats.apple.dmg.UDIFImage.Partition;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * A {@link ByteProvider} that presents the bytes of a single partition of a UDIF image.
 * <p>
 * Chunks are decompressed on demand when they are read, and a limited number of decompressed
 * chunks are cached.  Uncompressed chunks are read directly from the image.
 */
public class UDIFPartitionByteProvider implements ByteProvider {
	private static final long MAX_CACHE_BYTES = 32 * 1024 * 1024;
	private static final int MAX_READAHEAD_CHUNKS = 16;

	private final ByteProvider provider;
	private final Partition partition;
	private final FSRL fsrl;
	private final List<Chunk> chunks;
	private final long[] chunkStarts;

	// decompressed chunks, keyed by index into chunks, in least recently used order
	private final LinkedHashMap<Integer, byte[]> cache = new LinkedHashMap<>(16, 0.75f, true);
	private long cacheBytes;
	private int lastDecodedIndex = -1;
	private int readahead = 1;

	/**
	 * Creates a provider for the specified partition of a UDIF image.
	 *
	 * @param provider {@link ByteProvider} containing the UDIF image, not owned by this instance
	 * @param partition {@link Partition} to present
	 * @param fsrl {@link FSRL} to report for this provider, typically the image's FSRL
	 */
	public UDIFPartitionByteProvider(ByteProvider provider, Partition partition, FSRL fsrl) {
		this.provider = provider;
		this.partition = partition;
		this.fsrl = fsrl;
		this.chunks = partition.chunks().stream().filter(c -> c.length() > 0).toList();
		this.chunkStarts = chunks.stream().mapToLong(Chunk::start).toArray();
	}

	@Override
	public FSRL getFSRL() {
		return fsrl;
	}

	@Override
	public File getFile() {
		return null;
	}

	@Override
	public String getName() {
		return fsrl != null ? fsrl.getName() : partition.name();
	}

	@Override
	public String getAbsolutePath() {
		return fsrl != null ? fsrl.getPath() : partition.name();
	}

	@Override
	public long length() {
		return partition.length();
	}

	@Override
	public byte readByte(long index) throws IOException {
		return readBytes(index, 1)[0];
	}

	@Override
	public byte[] readBytes(long index, long length) throws IOException {
		if (index < 0 || length < 0 || length > Integer.MAX_VALUE ||
			index + length > length()) {
			throw new IOException("Invalid read: %d:%d".formatted(index, length));
		}
		byte[] result = new byte[(int) length];
		int done = 0;
		while (done < result.length) {
			long pos = index + done;
			int ci = findChunk(pos);
			if (ci < 0 || pos >= chunks.get(ci).end()) {
				// gap between chunks, leave as zeros
				long next = ci + 1 < chunks.size() ? chunkStarts[ci + 1] : Long.MAX_VALUE;
				done += (int) Math.min(result.length - done, next - pos);
				continue;
			}
			Chunk chunk = chunks.get(ci);
			long ofsInChunk = pos - chunk.start();
			int len = (int) Math.min(result.length - done, chunk.end() - pos);
			if (chunk.isStored()) {
				// read directly from the image, anything past the stored bytes is zeros
				int avail = (int) Math.max(0, Math.min(len, chunk.compressedLength() - ofsInChunk));
				if (avail > 0) {
					byte[] bytes = provider.readBytes(chunk.compressedOffset() + ofsInChunk, avail);
					System.arraycopy(bytes, 0, result, done, avail);
				}
			}
			else if (!chunk.isZeros()) {
				byte[] data = getChunkData(ci);
				int avail = (int) Math.max(0, Math.min(len, data.length - ofsInChunk));
				System.arraycopy(data, (int) ofsInChunk, result, done, avail);
			}
			done += len;
		}
		return result;
	}

	/**
	 * {@return index of the last chunk that starts at or before the specified position, or -1}
	 *
	 * @param pos position in the partition
	 */
	private int findChunk(long pos) {
		int i = Arrays.binarySearch(chunkStarts, pos);
		return i >= 0 ? i : -i - 2;
	}

	private synchronized byte[] getChunkData(int ci) throws IOException {
		byte[] data = cache.get(ci);
		if (data != null) {
			return data;
		}

		// Decompressing some chunk types has a large fixed cost (eg. lzfse runs an external
		// tool), so when the chunks are being read sequentially, decompress several at once.
		List<Chunk> batch = new ArrayList<>();
		batch.add(chunks.get(ci));
		if (UDIFImage.isBatchable(chunks.get(ci))) {
			readahead =
				ci == lastDecodedIndex + 1 ? Math.min(readahead * 2, MAX_READAHEAD_CHUNKS) : 1;
			for (int i = ci + 1; i < chunks.size() && batch.size() < readahead &&
				chunks.get(i).type() == chunks.get(ci).type() && !cache.containsKey(i); i++) {
				batch.add(chunks.get(i));
			}
		}

		List<byte[]> results;
		try {
			results = UDIFImage.decompressChunks(provider, batch, TaskMonitor.DUMMY);
		}
		catch (CancelledException e) {
			throw new IOException(e);
		}
		for (int i = 0; i < results.size(); i++) {
			addToCache(ci + i, results.get(i));
		}
		lastDecodedIndex = ci + results.size() - 1;
		return results.get(0);
	}

	private void addToCache(int ci, byte[] data) {
		cache.put(ci, data);
		cacheBytes += data.length;
		Iterator<byte[]> it = cache.values().iterator();
		while (cacheBytes > MAX_CACHE_BYTES && cache.size() > 1) {
			cacheBytes -= it.next().length;
			it.remove();
		}
	}

	@Override
	public synchronized void close() throws IOException {
		cache.clear();
		cacheBytes = 0;
	}
}
