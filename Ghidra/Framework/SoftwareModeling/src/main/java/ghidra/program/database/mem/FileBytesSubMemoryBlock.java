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
package ghidra.program.database.mem;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import db.DBRecord;
import db.NativeMemoryView;
import ghidra.program.model.mem.MemoryAccessException;

/**
 * Class for handling {@link FileBytes} memory sub blocks (blocks whose bytes are backed by a FileBytes object
 */
class FileBytesSubMemoryBlock extends SubMemoryBlock {
	private final FileBytes fileBytes;
	private final long fileBytesOffset;

	FileBytesSubMemoryBlock(MemoryMapDBAdapter adapter, DBRecord record) throws IOException {
		super(adapter, record);
		long fileBytesID = record.getLongValue(MemoryMapDBAdapter.SUB_INT_DATA1_COL);
		fileBytesOffset = record.getLongValue(MemoryMapDBAdapter.SUB_LONG_DATA2_COL);
		fileBytes = adapter.getMemoryMap().getLayeredFileBytes(fileBytesID);
	}

	@Override
	public boolean isInitialized() {
		return true;
	}

	@Override
	protected int getPersistedSubType() {
		return MemoryMapDBAdapter.SUB_TYPE_FILE_BYTES;
	}

	/**
	 * Describes this sub-block as windows of the file's chains, or returns null when that cannot
	 * be done.
	 * <p>
	 * The bytes of a file are stored layer by layer, each layer a chain of its own, and a sub-block
	 * may start anywhere in the file and run over a layer boundary, so one sub-block can need more
	 * than one window. An untouched layer is served from its original chain (kind 4). Once a layer
	 * has been written its bytes live in the layered chain instead, but the kernel can still serve
	 * the span: the shell names it with the wire-only FileBytes-live kind 6, keyed by that layer's
	 * original chain id and based at the span's offset inside the layer, and the kernel follows the
	 * {@code GnMemFileBytesChain} record for that original chain. Null is reserved for a span that
	 * genuinely cannot be described: a bad layer count/size, an offset outside the file, a span
	 * beyond its end, or a layer index outside the file's layers.
	 *
	 * @return the windows of the file's chains, or null if this sub-block has none
	 */
	@Override
	public SubNativeSegment[] getNativeSegments() {
		int layerCount = fileBytes.getLayerCount();
		long layerSize = fileBytes.getLayerSize();
		if (layerCount <= 0 || layerSize <= 0 || fileBytesOffset < 0) {
			return null;
		}
		if (fileBytesOffset + subBlockLength > fileBytes.getSize()) {
			// a record that claims bytes the file does not hold cannot be described by its chains
			return null;
		}
		List<SubNativeSegment> segments = new ArrayList<>();
		long remaining = subBlockLength;
		long offsetInFile = fileBytesOffset;
		long blockOffset = subBlockOffset;
		while (remaining > 0) {
			int layer = (int) (offsetInFile / layerSize);
			if (layer < 0 || layer >= layerCount) {
				return null;
			}
			long withinLayer = offsetInFile % layerSize;
			long take = Math.min(remaining, layerSize - withinLayer);
			int kind = fileBytes.isShadowSparse(layer)
				? MemoryMapDBAdapter.SUB_TYPE_FILE_BYTES
				: NativeMemoryView.SUB_KIND_FILE_BYTES_LIVE;
			segments.add(new SubNativeSegment(kind, fileBytes.getOriginalChainId(layer), take,
				blockOffset, withinLayer));
			remaining -= take;
			offsetInFile += take;
			blockOffset += take;
		}
		return segments.toArray(new SubNativeSegment[0]);
	}

	@Override
	public byte getByte(long offsetInMemBlock) throws IOException {
		long offsetInSubBlock = offsetInMemBlock - subBlockOffset;
		return fileBytes.getModifiedByte(fileBytesOffset + offsetInSubBlock);
	}

	@Override
	public int getBytes(long offsetInMemBlock, byte[] b, int off, int len) throws IOException {
		long offsetInSubBlock = offsetInMemBlock - subBlockOffset;
		long available = subBlockLength - offsetInSubBlock;
		len = (int) Math.min(len, available);
		return fileBytes.getModifiedBytes(fileBytesOffset + offsetInSubBlock, b, off, len);
	}

	@Override
	public void putByte(long offsetInMemBlock, byte b) throws MemoryAccessException, IOException {
		long offsetInSubBlock = offsetInMemBlock - subBlockOffset;
		fileBytes.putByte(fileBytesOffset + offsetInSubBlock, b);
	}

	@Override
	public int putBytes(long offsetInMemBlock, byte[] b, int off, int len) throws IOException {
		long offsetInSubBlock = offsetInMemBlock - subBlockOffset;
		long available = subBlockLength - offsetInSubBlock;
		len = (int) Math.min(len, available);
		return fileBytes.putBytes(fileBytesOffset + offsetInSubBlock, b, off, len);
	}

	@Override
	protected boolean join(SubMemoryBlock block) throws IOException {
		if (!(block instanceof FileBytesSubMemoryBlock)) {
			return false;
		}
		FileBytesSubMemoryBlock other = (FileBytesSubMemoryBlock) block;
		if (fileBytes != other.fileBytes) {
			return false;
		}
		// are the two block consecutive in the fileBytes space?
		if (other.fileBytesOffset != fileBytesOffset + subBlockLength) {
			return false;
		}
		// ok we can join them
		setLength(subBlockLength + other.subBlockLength);
		adapter.deleteSubBlock(other.record.getKey());
		return true;
	}

	public FileBytes getFileBytes() {
		return fileBytes;
	}

	public long getFileBytesOffset() {
		return fileBytesOffset;
	}

	@Override
	protected SubMemoryBlock split(long memBlockOffset) throws IOException {
		// convert from offset in block to offset in this sub block
		int offset = (int) (memBlockOffset - subBlockOffset);
		long newLength = subBlockLength - offset;
		subBlockLength = offset;
		record.setLongValue(MemoryMapDBAdapter.SUB_LENGTH_COL, subBlockLength);
		adapter.updateSubBlockRecord(record);

		int fileBytesID = record.getIntValue(MemoryMapDBAdapter.SUB_INT_DATA1_COL);
		DBRecord newSubRecord = adapter.createSubBlockRecord(0, 0, newLength,
			MemoryMapDBAdapter.SUB_TYPE_FILE_BYTES, fileBytesID, fileBytesOffset + offset);

		return new FileBytesSubMemoryBlock(adapter, newSubRecord);
	}

	@Override
	protected String getDescription() {
		return "%s[0x%x, 0x%x]".formatted(fileBytes.getFilename(),
			fileBytesOffset + fileBytes.getFileOffset(), subBlockLength);
	}

	@Override
	protected boolean uses(FileBytes fb) {
		return fileBytes.equals(fb);
	}

}
