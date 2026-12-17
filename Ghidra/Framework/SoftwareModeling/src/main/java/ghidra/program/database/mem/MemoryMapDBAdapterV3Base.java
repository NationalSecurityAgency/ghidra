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
import java.io.InputStream;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;

import db.*;
import ghidra.program.database.map.AddressMapDB;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.MemoryBlockType;
import ghidra.util.Msg;
import ghidra.util.exception.*;

/**
 * MemoryMap adapter for version 3.
 * This version introduces the concept of sub memory blocks and FileBytes
 */
abstract class MemoryMapDBAdapterV3Base extends MemoryMapDBAdapter {
	/** Mode B 句柄；helper 只拿它，不拿壳。 */
	final MemoryMapAdapterHandle handle;

	private static final int V3_VERSION = 3;
	private static final String TABLE_NAME = "Memory Blocks";
	private static final String SUB_BLOCK_TABLE_NAME = "Sub Memory Blocks";

	/**
	 * The {@code Address Map} table name ({@code AddressMapDBAdapter.TABLE_NAME}). The
	 * adapter that owns it is package-private in {@code ghidra.program.database.map}, and
	 * the kernel's add-block call verifies the block range's base rows against this table,
	 * so the name is repeated here. A memory map opened on its own handle (the LS-1 scratch
	 * harness) has no such table and keeps the Java row writer.
	 */
	private static final String ADDRESS_MAP_TABLE_NAME = "ADDRESS MAP";

	static final int V3_NAME_COL = 0;
	static final int V3_COMMENTS_COL = 1;
	static final int V3_SOURCE_COL = 2;
	static final int V3_FLAGS_COL = 3;
	static final int V3_START_ADDR_COL = 4;
	static final int V3_LENGTH_COL = 5;
	static final int V3_SEGMENT_COL = 6;

	static final int V3_SUB_PARENT_ID_COL = 0;
	static final int V3_SUB_TYPE_COL = 1;
	static final int V3_SUB_LENGTH_COL = 2;
	static final int V3_SUB_START_OFFSET_COL = 3;
	static final int V3_SUB_INT_DATA1_COL = 4;
	static final int V3_SUB_LONG_DATA2_COL = 5;

	static final byte V3_SUB_TYPE_BIT_MAPPED = 0;
	static final byte V3_SUB_TYPE_BYTE_MAPPED = 1;
	static final byte V3_SUB_TYPE_BUFFER = 2;
	static final byte V3_SUB_TYPE_UNINITIALIZED = 3;
	static final byte V3_SUB_TYPE_FILE_BYTES = 4;

	static Schema V3_BLOCK_SCHEMA = new Schema(V3_VERSION, "Key",
		new Field[] { StringField.INSTANCE, StringField.INSTANCE, StringField.INSTANCE,
			ByteField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE, IntField.INSTANCE },
		new String[] { "Name", "Comments", "Source Name", "Flags", "Start Address", "Length",
			"Segment" });

	static Schema V3_SUB_BLOCK_SCHEMA = new Schema(V3_VERSION, "Key",
		new Field[] { LongField.INSTANCE, ByteField.INSTANCE, LongField.INSTANCE,
			LongField.INSTANCE, IntField.INSTANCE, LongField.INSTANCE },
		new String[] { "Parent ID", "Type", "Length", "Starting Offset", "Source ID",
			"Source Address/Offset" });

	private DBHandle dbHandle;

	private Table memBlockTable;
	private Table subBlockTable;
	private MemoryMapDB memMap;
	private AddressMapDB addrMap;

	private List<MemoryBlockDB> memoryBlocks = new ArrayList<>(); // sorted list of blocks
	private long maxSubBlockSize;

	/**
	 * T1 LS-1 C11 (A02) evidence flag: {@code true} when the last block creation wrote its
	 * block row and sub rows through {@code gn_mem_struct_add_block} instead of the Java row
	 * writer. The shell reads it to avoid a second block-added notification (the kernel
	 * publishes exactly one), and tests assert which route ran.
	 */
	private boolean lastCreateWentThroughKernel;

	MemoryMapDBAdapterV3Base(DBHandle dbHandle, MemoryMapDB memMap, long maxSubBlockSize,
			boolean create) throws VersionException, IOException {
		this.handle = new MemoryMapAdapterHandle(this);
		this.dbHandle = dbHandle;
		this.memMap = memMap;
		this.maxSubBlockSize = maxSubBlockSize;
		this.addrMap = memMap.getAddressMap();

		if (create) {
			memBlockTable = dbHandle.createTable(TABLE_NAME, V3_BLOCK_SCHEMA);
			subBlockTable = dbHandle.createTable(SUB_BLOCK_TABLE_NAME, V3_SUB_BLOCK_SCHEMA);
		}
		else {
			memBlockTable = dbHandle.getTable(TABLE_NAME);
			subBlockTable = dbHandle.getTable(SUB_BLOCK_TABLE_NAME);

			if (memBlockTable == null) {
				// the table name changed going from V1 to V2
				throw new VersionException(
					dbHandle.getTable(MemoryMapDBAdapterV0.V0_TABLE_NAME) != null);
			}
			if (subBlockTable == null || memBlockTable.getSchema().getVersion() != V3_VERSION) {
				int version = memBlockTable.getSchema().getVersion();
				throw new VersionException(version < V3_VERSION);
			}
		}

	}

	@Override
	void deleteTable(DBHandle dbHandle) throws IOException {
		throw new UnsupportedOperationException();
	}

	@Override
	void refreshMemory() throws IOException {
		Map<Long, List<SubMemoryBlock>> subBlockMap = getSubBlockMap();

		Map<Long, MemoryBlockDB> blockMap = memoryBlocks.stream()
				.collect(Collectors.toMap(MemoryBlockDB::getID, Function.identity()));

		List<MemoryBlockDB> newBlocks = new ArrayList<>();
		NativeMemoryView view = nativeRowCodec();
		RecordIterator it = memBlockTable.iterator();
		while (it.hasNext()) {
			DBRecord record = it.next();
			if (view != null) {
				verifyBlockRow(view, record);
			}
			long key = record.getKey();
			MemoryBlockDB block = blockMap.remove(key);
			if (block != null) {
				block.refresh(record, subBlockMap.get(key));
			}
			else {
				block = new MemoryBlockDB(this, record, subBlockMap.get(key));
			}
			newBlocks.add(block);
		}
		for (MemoryBlockDB block : blockMap.values()) {
			block.invalidate();
		}
		Collections.sort(newBlocks);
		memoryBlocks = newBlocks;
	}

	@Override
	List<MemoryBlockDB> getMemoryBlocks() {
		return memoryBlocks;
	}

	private void cacheNewBlock(MemoryBlockDB newBlock) {
		int insertionIndex = Collections.binarySearch(memoryBlocks, newBlock);
		if (insertionIndex >= 0) {  // should not find direct hit
			throw new AssertException("New memory block collides with existing block");
		}
		memoryBlocks.add(-insertionIndex - 1, newBlock);
	}

	/**
	 * Test-tree only: the {@code Address Map} table on this adapter's own handle, or
	 * {@code null} when the map is detached (the LS-1 scratch shape) and therefore has no
	 * address-map rows for the kernel add-block route to verify. Package-private on purpose:
	 * no product source and no proxy/ABI entry reaches the hook.
	 * 
	 * @return the address map table of this adapter's handle, or {@code null}
	 */
	Table getAddressMapTableForTests() {
		return dbHandle.getTable(ADDRESS_MAP_TABLE_NAME);
	}


	/**
	 * C11 (A02) evidence: whether the last block creation wrote its rows through the kernel.
	 * @return {@code true} when {@code gn_mem_struct_add_block} wrote the rows, {@code false}
	 *         when the Java row writer did (no native route, or a kernel refusal)
	 */
	boolean lastCreateWentThroughKernel() {
		return lastCreateWentThroughKernel;
	}

	/**
	 * C11 (A02): writes one block row and its sub rows with a single
	 * {@code gn_mem_struct_add_block} call, which also registers the block's own range in
	 * the {@code Address Map} table, publishes exactly one {@code GN_EV_MEM_BLOCK_ADDED}
	 * (11) fact and projects the range into the address index. A kernel refusal writes
	 * nothing, so the caller's Java row writer is a safe fallback.
	 * <p>
	 * The base rows the range needs are the caller's
	 * {@code updateAddressMapForAllAddresses} duty and must already exist. The object cache,
	 * the {@code SubMemoryBlock} list and the Buffer/FileBytes chains stay here: the
	 * sub-blocks are rebuilt from the rows the kernel wrote.
	 *
	 * @param name block name
	 * @param startAddress block start
	 * @param length block length
	 * @param flags block flags
	 * @param subs the sub rows tiling the block; their parent id is ignored
	 * @return the new block, or {@code null} when the native route is unavailable or the
	 *         kernel refused the add (nothing was written either way)
	 * @throws IOException if the kernel reported a row it wrote but the row cannot be read
	 */
	private MemoryBlockDB createBlockRowsThroughKernel(String name, Address startAddress,
			long length, int flags, NativeMemoryView.DecodedSubRow[] subs) throws IOException {
		NativeMemoryView view = nativeRowCodec();
		if (view == null) {
			return null;
		}
		long manager = dbHandle.getNativeBufferMgrHandle();
		long blocksTable = NativeMemoryView.nativeTableHandle(memBlockTable);
		long subsTable = NativeMemoryView.nativeTableHandle(subBlockTable);
		long addrMapTable =
			NativeMemoryView.nativeTableHandle(dbHandle.getTable(ADDRESS_MAP_TABLE_NAME));
		if (manager == 0 || blocksTable == 0 || subsTable == 0 || addrMapTable == 0) {
			return null;
		}
		byte[] snapshot;
		try {
			snapshot = addrMap.nativeSnapshotForMem();
		}
		catch (RuntimeException e) {
			Msg.debug(this, "C11: address map snapshot unavailable, writing rows in Java: " + e);
			return null;
		}
		bindNativeSources(manager, snapshot);
		NativeMemoryView.AddBlock added = view.addBlockNative(manager, blocksTable, subsTable,
			addrMapTable, snapshot, name, null, null, flags, addrMap.getKey(startAddress, true),
			length, getSegment(startAddress), subs);
		if (!added.ok()) {
			Msg.debug(this, "C11: gn_mem_struct_add_block refused, writing rows in Java: " +
				view.lastError());
			return null;
		}
		DBRecord blockRecord = memBlockTable.getRecord(added.blockId());
		if (blockRecord == null) {
			throw new IOException("C11: the kernel reported block " + added.blockId() +
				" but its row is not readable");
		}
		List<SubMemoryBlock> subBlocks = new ArrayList<>(added.subKeys().length);
		for (long key : added.subKeys()) {
			DBRecord subRecord = subBlockTable.getRecord(key);
			if (subRecord == null) {
				throw new IOException(
					"C11: the kernel reported sub row " + key + " but its row is not readable");
			}
			subBlocks.add(createSubBlock(subRecord));
		}
		MemoryBlockDB newBlock = new MemoryBlockDB(this, blockRecord, subBlocks);
		cacheNewBlock(newBlock);
		lastCreateWentThroughKernel = true;
		return newBlock;
	}

	/**
	 * Binds the sources the kernel resolves a row's address-space id through
	 * ({@code gn_mem_bind_sources}). The first block of a program is created before any
	 * image push, so nothing has bound them yet and the kernel would refuse the row with
	 * {@code -4}. The facts are the ones the first image push binds
	 * ({@code NativeImageSources}), and the call is idempotent.
	 * @param manager native buffer manager handle
	 * @param snapshot the address-map snapshot the row's start key was encoded with
	 */
	private void bindNativeSources(long manager, byte[] snapshot) {
		FileBytesAdapter fileBytes = memMap.getFileBytesAdapterForNativeSources();
		NativeMemBindings.bindSources(manager, nativeSubBlockTableRoot(),
			fileBytes == null ? -1 : fileBytes.getNativeTableRoot(), snapshot,
			addrMap.nativeSpaceIdsForMem(), addrMap.nativeSpecialIdsForMem());
	}

	private void removeCachedBlock(MemoryBlockDB deletedBlock) {
		int index = Collections.binarySearch(memoryBlocks, deletedBlock);
		if (index < 0) {  // should not find direct hit
			return;
		}
		memoryBlocks.remove(index);
	}

	@Override
	MemoryBlockDB createInitializedBlock(String name, Address startAddr, InputStream is,
			long length, int flags) throws AddressOverflowException, IOException {

		lastCreateWentThroughKernel = false;
		// TODO verify that it is necessary to pre-define all segments in the address map
		updateAddressMapForAllAddresses(startAddr, length);

		int numFullBlocks = (int) (length / maxSubBlockSize);
		int lastSubBlockSize = (int) (length % maxSubBlockSize);
		List<DBBuffer> buffers = new ArrayList<>();
		List<NativeMemoryView.DecodedSubRow> rows = new ArrayList<>();
		long blockOffset = 0;
		try {
			for (int i = 0; i < numFullBlocks; i++) {
				buffers.add(createBuffer(maxSubBlockSize, is));
				rows.add(new NativeMemoryView.DecodedSubRow(0, V3_SUB_TYPE_BUFFER, maxSubBlockSize,
					blockOffset, buffers.get(buffers.size() - 1).getId(), 0));
				blockOffset += maxSubBlockSize;
			}
			if (lastSubBlockSize > 0) {
				buffers.add(createBuffer(lastSubBlockSize, is));
				rows.add(new NativeMemoryView.DecodedSubRow(0, V3_SUB_TYPE_BUFFER,
					lastSubBlockSize, blockOffset, buffers.get(buffers.size() - 1).getId(), 0));
			}
		}
		catch (IOCancelledException e) {
			// clean up any created DBBuffers
			for (DBBuffer buffer : buffers) {
				buffer.delete();
			}
			throw e;
		}

		MemoryBlockDB kernelBlock = createBlockRowsThroughKernel(name, startAddr, length, flags,
			rows.toArray(new NativeMemoryView.DecodedSubRow[rows.size()]));
		if (kernelBlock != null) {
			return kernelBlock;
		}

		List<SubMemoryBlock> subBlocks = new ArrayList<>(buffers.size());
		DBRecord blockRecord = createMemoryBlockRecord(name, startAddr, length, flags);
		long key = blockRecord.getKey();
		for (int i = 0; i < buffers.size(); i++) {
			NativeMemoryView.DecodedSubRow row = rows.get(i);
			DBRecord subRecord = createSubBlockRecord(key, row.startOffset(), row.length(),
				V3_SUB_TYPE_BUFFER, buffers.get(i).getId(), 0);
			subBlocks.add(new BufferSubMemoryBlock(this, subRecord));
		}
		memBlockTable.putRecord(blockRecord);
		MemoryBlockDB newBlock = new MemoryBlockDB(this, blockRecord, subBlocks);
		cacheNewBlock(newBlock);
		return newBlock;
	}

	@Override
	MemoryBlockDB createBlock(MemoryBlockType blockType, String name, Address startAddr,
			long length, Address mappedAddress, boolean initializeBytes, int flags,
			int encodedMappingScheme) throws AddressOverflowException, IOException {

		if (blockType == MemoryBlockType.BIT_MAPPED) {
			return createBitMappedBlock(name, startAddr, length, mappedAddress, flags);
		}
		if (blockType == MemoryBlockType.BYTE_MAPPED) {
			return createByteMappedBlock(name, startAddr, length, mappedAddress, flags,
				encodedMappingScheme);
		}
		// DEFAULT block type
		if (initializeBytes) {
			return createInitializedBlock(name, startAddr, null, length, flags);
		}
		return createUninitializedBlock(name, startAddr, length, flags);
	}

	@Override
	MemoryBlockDB createInitializedBlock(String name, Address startAddr, DBBuffer buf, int flags)
			throws AddressOverflowException, IOException {
		lastCreateWentThroughKernel = false;
		updateAddressMapForAllAddresses(startAddr, buf.length());

		MemoryBlockDB kernelBlock =
			createBlockRowsThroughKernel(name, startAddr, buf.length(), flags,
				new NativeMemoryView.DecodedSubRow[] {
					new NativeMemoryView.DecodedSubRow(0, V3_SUB_TYPE_BUFFER, buf.length(), 0,
						buf.getId(), 0) });
		if (kernelBlock != null) {
			return kernelBlock;
		}

		List<SubMemoryBlock> subBlocks = new ArrayList<>();
		DBRecord blockRecord = createMemoryBlockRecord(name, startAddr, buf.length(), flags);
		long key = blockRecord.getKey();

		DBRecord subRecord =
			createSubBlockRecord(key, 0, buf.length(), V3_SUB_TYPE_BUFFER, buf.getId(), 0);
		subBlockTable.putRecord(subRecord);
		subBlocks.add(new BufferSubMemoryBlock(this, subRecord));

		memBlockTable.putRecord(blockRecord);
		MemoryBlockDB newBlock = new MemoryBlockDB(this, blockRecord, subBlocks);
		cacheNewBlock(newBlock);
		return newBlock;
	}

	MemoryBlockDB createUninitializedBlock(String name, Address startAddress, long length,
			int flags) throws IOException, AddressOverflowException {
		lastCreateWentThroughKernel = false;
		updateAddressMapForAllAddresses(startAddress, length);

		MemoryBlockDB kernelBlock =
			createBlockRowsThroughKernel(name, startAddress, length, flags,
				new NativeMemoryView.DecodedSubRow[] {
					new NativeMemoryView.DecodedSubRow(0, V3_SUB_TYPE_UNINITIALIZED, length, 0, 0,
						0) });
		if (kernelBlock != null) {
			return kernelBlock;
		}

		List<SubMemoryBlock> subBlocks = new ArrayList<>();
		DBRecord blockRecord = createMemoryBlockRecord(name, startAddress, length, flags);
		long key = blockRecord.getKey();

		DBRecord subRecord = createSubBlockRecord(key, 0, length, V3_SUB_TYPE_UNINITIALIZED, 0, 0);
		subBlocks.add(new UninitializedSubMemoryBlock(this, subRecord));

		memBlockTable.putRecord(blockRecord);
		MemoryBlockDB newBlock = new MemoryBlockDB(this, blockRecord, subBlocks);
		cacheNewBlock(newBlock);
		return newBlock;
	}

	/**
	 * Creates the block row of a block whose sub rows already exist (the split/clone shape:
	 * the sub-block objects carry their committed rows, and this call only rewrites their
	 * parent id and starting offset). {@code gn_mem_struct_add_block} cannot express it - it
	 * writes the sub rows itself and refuses keys that are already occupied - so the row is
	 * written here and {@link #lastCreateWentThroughKernel} stays {@code false}.
	 */
	MemoryBlockDB createBlockBody(String name, Address startAddress, long length, int flags,
			List<SubMemoryBlock> splitBlocks) throws IOException {
		lastCreateWentThroughKernel = false;
		DBRecord blockRecord = createMemoryBlockRecord(name, startAddress, length, flags);
		long key = blockRecord.getKey();

		long startingOffset = 0;
		for (SubMemoryBlock subMemoryBlock : splitBlocks) {
			subMemoryBlock.setParentIdAndStartingOffset(key, startingOffset);
			startingOffset += subMemoryBlock.subBlockLength;
		}

		memBlockTable.putRecord(blockRecord);
		MemoryBlockDB newBlock = new MemoryBlockDB(this, blockRecord, splitBlocks);
		cacheNewBlock(newBlock);
		return newBlock;
	}

	MemoryBlockDB createBitMappedBlock(String name, Address startAddress, long length,
			Address mappedAddress, int flags) throws IOException, AddressOverflowException {
		return createMappedBlock(V3_SUB_TYPE_BIT_MAPPED, name, startAddress, length, mappedAddress,
			flags, 0);
	}

	MemoryBlockDB createByteMappedBlock(String name, Address startAddress, long length,
			Address mappedAddress, int flags, int mappingScheme)
			throws IOException, AddressOverflowException {
		return createMappedBlock(V3_SUB_TYPE_BYTE_MAPPED, name, startAddress, length, mappedAddress,
			flags, mappingScheme);
	}

	MemoryBlockDB createFileBytesBlockBody(String name, Address startAddress, long length,
			FileBytes fileBytes, long offset, int flags)
			throws IOException, AddressOverflowException {

		lastCreateWentThroughKernel = false;
		updateAddressMapForAllAddresses(startAddress, length);

		MemoryBlockDB kernelBlock =
			createBlockRowsThroughKernel(name, startAddress, length, flags,
				new NativeMemoryView.DecodedSubRow[] {
					new NativeMemoryView.DecodedSubRow(0, V3_SUB_TYPE_FILE_BYTES, length, 0,
						(int) fileBytes.getId(), offset) });
		if (kernelBlock != null) {
			return kernelBlock;
		}

		List<SubMemoryBlock> subBlocks = new ArrayList<>();
		DBRecord blockRecord = createMemoryBlockRecord(name, startAddress, length, flags);
		long key = blockRecord.getKey();

		DBRecord subRecord = createSubBlockRecord(key, 0, length, V3_SUB_TYPE_FILE_BYTES,
			(int) fileBytes.getId(), offset);
		subBlocks.add(createSubBlock(subRecord));

		memBlockTable.putRecord(blockRecord);
		MemoryBlockDB newBlock = new MemoryBlockDB(this, blockRecord, subBlocks);
		cacheNewBlock(newBlock);
		return newBlock;
	}

	private MemoryBlockDB createMappedBlock(byte type, String name, Address startAddress,
			long length, Address mappedAddress, int flags, int mappingScheme)
			throws IOException, AddressOverflowException {
		// C8: the mapped creation path is restored byte for byte against upstream. The mapped
		// block's own range is pre-registered in the address map before the rows are written,
		// exactly as the initialized/uninitialized/file-bytes paths above do.
		lastCreateWentThroughKernel = false;
		updateAddressMapForAllAddresses(startAddress, length);

		long encoded = addrMap.getKey(mappedAddress, true);
		MemoryBlockDB kernelBlock =
			createBlockRowsThroughKernel(name, startAddress, length, flags,
				new NativeMemoryView.DecodedSubRow[] {
					new NativeMemoryView.DecodedSubRow(0, type, length, 0, mappingScheme,
						encoded) });
		if (kernelBlock != null) {
			return kernelBlock;
		}

		List<SubMemoryBlock> subBlocks = new ArrayList<>();
		DBRecord blockRecord = createMemoryBlockRecord(name, startAddress, length, flags);
		long key = blockRecord.getKey();

		DBRecord subRecord = createSubBlockRecord(key, 0, length, type, mappingScheme, encoded);
		subBlocks.add(createSubBlock(subRecord));

		memBlockTable.putRecord(blockRecord);
		MemoryBlockDB newBlock = new MemoryBlockDB(this, blockRecord, subBlocks);
		cacheNewBlock(newBlock);
		return newBlock;
	}

	@Override
	void deleteMemoryBlock(MemoryBlockDB block) throws IOException {
		removeCachedBlock(block);
		memBlockTable.deleteRecord(block.getID());
	}

	@Override
	void deleteSubBlock(long key) throws IOException {
		subBlockTable.deleteRecord(key);
	}

	@Override
	void updateBlockRecord(DBRecord record) throws IOException {
		NativeMemoryView view = nativeRowCodec();
		if (view != null) {
			verifyBlockRow(view, record);
		}
		memBlockTable.putRecord(record);
	}

	void updateSubBlockRecordBody(DBRecord record) throws IOException {
		NativeMemoryView view = nativeRowCodec();
		if (view != null) {
			verifySubBlockRow(view, record);
		}
		subBlockTable.putRecord(record);
	}

	/**
	 * The native row codec: the kernel is loaded in this build (C7 retired the switch), so a
	 * loaded codec is the only outcome; {@code null} below means the library itself is missing,
	 * which the memory map construction already rejects.
	 */
	private NativeMemoryView nativeRowCodec() {
		return NativeMemoryView.tryLoad();
	}

	/**
	 * T1 A02: the kernel decodes the V3 block row body and the shell compares the
	 * decoded columns with the row it holds.  A body the kernel refuses ({@code -14})
	 * becomes an {@link IOException}, the same failure timing as the oracle.
	 */
	private void verifyBlockRow(NativeMemoryView view, DBRecord record) throws IOException {
		byte[] body = NativeMemoryView.recordBody(V3_BLOCK_SCHEMA, record);
		NativeMemoryView.DecodedBlockRow d = view.decodeBlockRowV3(body);
		if (d == null) {
			throw new IOException("T1 A02 native Memory Blocks row decode failed: " +
				view.lastError());
		}
		if (!Objects.equals(record.getString(V3_NAME_COL), d.name())
				|| !Objects.equals(record.getString(V3_COMMENTS_COL), d.comments())
				|| !Objects.equals(record.getString(V3_SOURCE_COL), d.source())
				|| (record.getByteValue(V3_FLAGS_COL) & 0xff) != d.flags()
				|| record.getLongValue(V3_START_ADDR_COL) != d.startAddr()
				|| record.getLongValue(V3_LENGTH_COL) != d.length()
				|| record.getIntValue(V3_SEGMENT_COL) != d.segment()) {
			throw new IOException(
				"T1 A02 native Memory Blocks row disagrees with the table row");
		}
	}

	/**
	 * T1 A02: the kernel decodes the V3 sub-block row body and the shell compares
	 * the decoded columns with the row it holds.
	 */
	private void verifySubBlockRow(NativeMemoryView view, DBRecord record) throws IOException {
		byte[] body = NativeMemoryView.recordBody(V3_SUB_BLOCK_SCHEMA, record);
		NativeMemoryView.DecodedSubRow d = view.decodeSubRowV3(body);
		if (d == null) {
			throw new IOException("T1 A02 native Sub Memory Blocks row decode failed: " +
				view.lastError());
		}
		if (record.getLongValue(V3_SUB_PARENT_ID_COL) != d.parentId()
				|| (record.getByteValue(V3_SUB_TYPE_COL) & 0xff) != d.kind()
				|| record.getLongValue(V3_SUB_LENGTH_COL) != d.length()
				|| record.getLongValue(V3_SUB_START_OFFSET_COL) != d.startOffset()
				|| record.getIntValue(V3_SUB_INT_DATA1_COL) != d.data1()
				|| record.getLongValue(V3_SUB_LONG_DATA2_COL) != d.data2()) {
			throw new IOException(
				"T1 A02 native Sub Memory Blocks row disagrees with the table row");
		}
	}

	@Override
	DBBuffer getBuffer(int bufferID) throws IOException {
		if (bufferID >= 0) {
			return dbHandle.getBuffer(bufferID);
		}
		return null;
	}

	@Override
	MemoryMapDB getMemoryMap() {
		return memMap;
	}

	@Override
	DBRecord createSubBlockRecord(long parentKey, long startingOffset, long length, byte type,
			int data1, long data2) throws IOException {

		DBRecord record;
		NativeMemoryView view = nativeRowCodec();
		if (view != null) {
			byte[] body = view.encodeSubRowV3(parentKey, type & 0xff, length, startingOffset,
				data1, data2);
			if (body == null) {
				throw new IOException("T1 A02 native Sub Memory Blocks row encode failed: " +
					view.lastError());
			}
			record = NativeMemoryView.recordFromBody(V3_SUB_BLOCK_SCHEMA,
				subBlockTable.getKey(), body);
		}
		else {
			record = V3_SUB_BLOCK_SCHEMA.createRecord(subBlockTable.getKey());
			record.setLongValue(V3_SUB_PARENT_ID_COL, parentKey);
			record.setByteValue(V3_SUB_TYPE_COL, type);
			record.setLongValue(V3_SUB_LENGTH_COL, length);
			record.setLongValue(V3_SUB_START_OFFSET_COL, startingOffset);
			record.setIntValue(V3_SUB_INT_DATA1_COL, data1);
			record.setLongValue(V3_SUB_LONG_DATA2_COL, data2);
		}
		subBlockTable.putRecord(record);

		return record;
	}

	private DBRecord createMemoryBlockRecord(String name, Address startAddr, long length,
			int flags) throws IOException {
		long startAddrKey = addrMap.getKey(startAddr, true);
		int segment = getSegment(startAddr);
		NativeMemoryView view = nativeRowCodec();
		if (view != null) {
			byte[] body = view.encodeBlockRowV3(name, null, null, flags, startAddrKey, length,
				segment);
			if (body == null) {
				throw new IOException("T1 A02 native Memory Blocks row encode failed: " +
					view.lastError());
			}
			return NativeMemoryView.recordFromBody(V3_BLOCK_SCHEMA, memBlockTable.getKey(),
				body);
		}
		DBRecord record = V3_BLOCK_SCHEMA.createRecord(memBlockTable.getKey());
		record.setString(V3_NAME_COL, name);
		record.setLongValue(V3_START_ADDR_COL, startAddrKey);
		record.setLongValue(V3_LENGTH_COL, length);
		record.setByteValue(V3_FLAGS_COL, (byte) flags);
		record.setIntValue(V3_SEGMENT_COL, segment);
		return record;
	}

	private Map<Long, List<SubMemoryBlock>> getSubBlockMap() throws IOException {
		List<SubMemoryBlock> subBlocks = new ArrayList<>(subBlockTable.getRecordCount());
		NativeMemoryView view = nativeRowCodec();
		RecordIterator it = subBlockTable.iterator();
		while (it.hasNext()) {
			DBRecord record = it.next();
			if (view != null) {
				verifySubBlockRow(view, record);
			}
			subBlocks.add(createSubBlock(record));
		}
		return subBlocks.stream().collect(Collectors.groupingBy(SubMemoryBlock::getParentBlockID));
	}

	private int getSegment(Address addr) {
		if (addr instanceof SegmentedAddress) {
			return ((SegmentedAddress) addr).getSegment();
		}
		return 0;
	}

	private void updateAddressMapForAllAddresses(Address startAddress, long length)
			throws AddressOverflowException {
		AddressSet set = new AddressSet(startAddress, startAddress.addNoWrap(length - 1));
		addrMap.getKeyRanges(set, true);
	}

	private SubMemoryBlock createSubBlock(DBRecord record) throws IOException {
		byte byteValue = record.getByteValue(V3_SUB_TYPE_COL);

		switch (byteValue) {
			case V3_SUB_TYPE_BIT_MAPPED:
				return new BitMappedSubMemoryBlock(this, record);
			case V3_SUB_TYPE_BYTE_MAPPED:
				return new ByteMappedSubMemoryBlock(this, record);
			case V3_SUB_TYPE_BUFFER:
				return new BufferSubMemoryBlock(this, record);
			case V3_SUB_TYPE_UNINITIALIZED:
				return new UninitializedSubMemoryBlock(this, record);
			case V3_SUB_TYPE_FILE_BYTES:
				return new FileBytesSubMemoryBlock(this, record);
			default:
				throw new AssertException("Unhandled sub block type: " + byteValue);
		}
	}

	private DBBuffer createBuffer(long length, InputStream is) throws IOException {
		DBBuffer buf = dbHandle.createBuffer((int) length);
		if (is != null) {
			try {
				buf.fill(is);
			}
			catch (IOCancelledException e) {
				buf.delete();
				throw e;
			}
		}
		return buf;
	}

	@Override
	DBBuffer createBuffer(int length, byte initialValue) throws IOException {
		DBBuffer buffer = dbHandle.createBuffer(length);
		buffer.fill(0, length - 1, initialValue);
		return buffer;
	}

	@Override
	long nativeBlocksTableHandle() throws IOException {
		return NativeMemoryView.nativeTableHandle(memBlockTable);
	}

	@Override
	long nativeSubsTableHandle() throws IOException {
		return NativeMemoryView.nativeTableHandle(subBlockTable);
	}

	@Override
	int nativeSubBlockTableRoot() {
		return subBlockTable.getRootBufferIdForNative();
	}

	@Override
	long nextNativeBlockKey() {
		return memBlockTable.getKey();
	}

	@Override
	long nextNativeSubKey() {
		return subBlockTable.getKey();
	}

}
