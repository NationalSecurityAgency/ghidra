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

import java.io.File;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import db.buffers.BufferFile;
import db.buffers.BufferMgr;
import db.buffers.DataBuffer;
import db.buffers.DummyBufferFileMgr;
import db.buffers.LocalBufferFile;
import db.buffers.LocalManagedBufferFile;
import ghidra.util.UniversalIdGenerator;
import ghidra.util.datastruct.IntObjectHashtable;
import ghidra.util.task.TaskMonitor;

/**
 * Test-only physical B+ tree dump and invariant gate. The dump deliberately
 * includes node headers, keys/separators, leaf sibling links, record locations,
 * ChainedBuffer IDs/nodes, table metadata and secondary-index metadata. It is
 * used by the Task 12 cross-open runner in both Java and native reader JVMs.
 */
public final class BTreePhysicalDump {

	private static final int LONGKEY_INTERIOR_NODE = 0;
	private static final int LONGKEY_VAR_REC_NODE = 1;
	private static final int LONGKEY_FIXED_REC_NODE = 2;
	private static final int CHAINED_BUFFER_INDEX_NODE = 8;
	private static final int CHAINED_BUFFER_DATA_NODE = 9;
	private static final int INTERIOR_HEADER_SIZE = 5;
	private static final int LEAF_HEADER_SIZE = 13;
	private static final int VAR_ENTRY_SIZE = 13;
	private static final int CHAIN_INDEX_HEADER_SIZE = 9;
	private static final int INDEXED_DATA_HEADER_SIZE = 1;

	private BTreePhysicalDump() {
	}

	public static void main(String[] args) throws Exception {
		if (args.length != 4) {
			throw new IllegalArgumentException(
				"usage: BTreePhysicalDump <gbf-or-directory> <table> <java|native> <output.json>");
		}
		Path store = Path.of(args[0]);
		String tableName = args[1];
		boolean nativeMode;
		switch (args[2]) {
			case "native" -> nativeMode = true;
			case "java" -> nativeMode = false;
			default -> throw new IllegalArgumentException("reader mode must be java or native");
		}
		System.setProperty("ghidra.db.nativeBufferMgr.enabled", Boolean.toString(nativeMode));
		System.setProperty("ghidra.db.nativeManaged.enabled", Boolean.toString(nativeMode));
		System.setProperty("ghidra.db.nativeTable.enabled", Boolean.toString(nativeMode));
		UniversalIdGenerator.initialize();
		Path output = Path.of(args[3]).toAbsolutePath();
		Files.createDirectories(output.getParent());
		try (Session session = Session.open(store)) {
			Map<String, Object> dump = new Dumper(session.db, tableName, nativeMode).dump();
			Files.writeString(output, Json.write(dump) + System.lineSeparator(), StandardCharsets.UTF_8);
			int nodes = ((List<?>) dump.get("nodes")).size();
			int chains = ((List<?>) dump.get("chains")).size();
			System.out.println("BTREE_PHYSICAL PASS table=" + tableName + " impl=" +
				(nativeMode ? "NATIVE" : "JAVA") + " nodes=" + nodes + " chains=" + chains +
				" root=" + dump.get("root") + " count=" + dump.get("count") +
				" max=" + dump.get("max") + " output=" + output);
		}
	}

	private static final class Dumper {
		private final DBHandle db;
		private final Table table;
		private final boolean nativeMode;
		private final BufferMgr bmgr;
		private final int bufferSize;
		private final Schema schema;
		private final Map<Integer, Map<String, Object>> nodes = new LinkedHashMap<>();
		private final Map<Integer, Map<String, Object>> chains = new LinkedHashMap<>();
		private final Set<Integer> chainIds = new HashSet<>();
		private final Set<Integer> chainIndexIds = new HashSet<>();
		private final Set<Integer> chainDataIds = new HashSet<>();
		private final List<LeafInfo> leaves = new ArrayList<>();
		private final List<Map<String, Object>> semanticRecords = new ArrayList<>();
		private final List<String> invariants = new ArrayList<>();

		Dumper(DBHandle db, String tableName, boolean nativeMode) throws Exception {
			this.db = db;
			this.table = db.getTable(tableName);
			if (table == null) {
				throw new AssertionError("missing table " + tableName);
			}
			this.nativeMode = nativeMode;
			this.bmgr = db.getBufferMgr();
			this.bufferSize = bmgr.getBufferSize();
			this.schema = table.getSchema();
		}

		Map<String, Object> dump() throws Exception {
			table.hasRecord(Long.MIN_VALUE);
			if (table.hasNativeStorageForTest() != nativeMode) {
				throw new AssertionError("unexpected reader backend for " + table.getName());
			}
			if (!table.isConsistent(TaskMonitor.DUMMY)) {
				throw new AssertionError("table consistency failed for " + table.getName());
			}
			invariants.add("tableConsistency");
			int root = table.getRootBufferIdForTest();
			int count = table.getRecordCount();
			long max = table.getMaxKey();
			if (root >= 0) {
				visitNode(root, new HashSet<>());
			}
			else if (count != 0) {
				throw new AssertionError("nonempty table has no root");
			}
			validateLeaves();
			invariants.add("chainedBufferLengthsAndIds");
			int physicalCount = semanticRecords.size();
			if (physicalCount != count) {
				throw new AssertionError("physical record count " + physicalCount +
					" != metadata count " + count);
			}
			long physicalMax = leaves.isEmpty() ? Long.MIN_VALUE : leaves.get(leaves.size() - 1).maxKey;
			if (max < physicalMax) {
				throw new AssertionError("metadata max " + max + " is below physical max " + physicalMax);
			}
			invariants.add("rootCountMax");
			List<Map<String, Object>> indexMetadata = dumpIndexes();
			invariants.add("secondaryIndexes");
			Map<String, Object> result = map(
				"table", table.getName(),
				"reader", nativeMode ? "NATIVE" : "JAVA",
				"bufferSize", bufferSize,
				"root", root,
				"count", count,
				"max", max,
				"physicalCount", physicalCount,
				"physicalMax", physicalMax,
				"statistics", statistics(),
				"indexMetadata", indexMetadata,
				"nodes", sortedNodes(),
				"chains", sortedChains(),
				"invariants", invariants,
				"invariantsPass", true,
				"semantic", map(
					"table", table.getName(),
					"count", count,
					"max", max,
					"indexedColumns", longList(table.getIndexedColumns()),
					"records", semanticRecords,
					"indexes", indexMetadata));
			return result;
		}

		private KeyRange visitNode(int id, Set<Integer> active) throws Exception {
			if (id < 0) {
				throw new AssertionError("negative child buffer id");
			}
			if (!active.add(id)) {
				throw new AssertionError("cycle at buffer " + id);
			}
			if (nodes.containsKey(id)) {
				throw new AssertionError("buffer referenced by more than one tree edge: " + id);
			}
			byte[] bytes = readBuffer(id);
			int type = bytes[0] & 0xff;
			int keyCount = intAt(bytes, 1);
			if (keyCount < 0) {
				throw new AssertionError("negative keyCount at buffer " + id);
			}
			Map<String, Object> node = map(
				"id", id,
				"type", type,
				"keyCount", keyCount,
				"keys", new ArrayList<>(),
				"separators", new ArrayList<>(),
				"entries", new ArrayList<>(),
				"siblingLinks", map("prev", -1, "next", -1));
			nodes.put(id, node);
			try {
				if (type == LONGKEY_INTERIOR_NODE) {
					return visitInterior(id, bytes, keyCount, node, active);
				}
				if (type == LONGKEY_VAR_REC_NODE || type == LONGKEY_FIXED_REC_NODE) {
					return visitLeaf(id, bytes, type, keyCount, node);
				}
				throw new AssertionError("unexpected tree node type " + type + " at buffer " + id);
			}
			finally {
				active.remove(id);
			}
		}

		private KeyRange visitInterior(int id, byte[] bytes, int keyCount,
				Map<String, Object> node, Set<Integer> active) throws Exception {
			int capacity = (bufferSize - INTERIOR_HEADER_SIZE) / 12;
			if (keyCount < 2 || keyCount > capacity) {
				throw new AssertionError("invalid interior keyCount " + keyCount + " at " + id);
			}
			@SuppressWarnings("unchecked")
			List<Object> keys = (List<Object>) node.get("keys");
			@SuppressWarnings("unchecked")
			List<Object> separators = (List<Object>) node.get("separators");
			@SuppressWarnings("unchecked")
			List<Object> entries = (List<Object>) node.get("entries");
			long previousMax = Long.MIN_VALUE;
			long firstMin = Long.MIN_VALUE;
			long lastMax = Long.MIN_VALUE;
			for (int i = 0; i < keyCount; i++) {
				int at = INTERIOR_HEADER_SIZE + i * 12;
				long separator = longAt(bytes, at);
				int childId = intAt(bytes, at + 8);
				if (i > 0 && separator <= (Long) keys.get(i - 1)) {
					throw new AssertionError("non-increasing interior separators at " + id);
				}
				KeyRange child = visitNode(childId, active);
				if (separator != child.minKey) {
					throw new AssertionError("separator " + separator + " != child minimum " +
						child.minKey + " at " + id);
				}
				if (i > 0 && child.minKey <= previousMax) {
					throw new AssertionError("overlapping interior child ranges at " + id);
				}
				keys.add(separator);
				separators.add(separator);
				entries.add(map("separator", separator, "childId", childId));
				if (i == 0) {
					firstMin = child.minKey;
				}
				previousMax = child.maxKey;
				lastMax = child.maxKey;
			}
			invariants.add("interiorSeparators");
			return new KeyRange(firstMin, lastMax);
		}

		private KeyRange visitLeaf(int id, byte[] bytes, int type, int keyCount,
				Map<String, Object> node) throws Exception {
			boolean variable = type == LONGKEY_VAR_REC_NODE;
			if (variable != schema.isVariableLength()) {
				throw new AssertionError("leaf type does not match schema at " + id);
			}
			int capacity = variable ? (bufferSize - LEAF_HEADER_SIZE) / VAR_ENTRY_SIZE :
				(bufferSize - LEAF_HEADER_SIZE) / (8 + schema.getFixedLength());
			if (keyCount <= 0 || keyCount > capacity) {
				throw new AssertionError("invalid leaf keyCount " + keyCount + " at " + id);
			}
			int prev = intAt(bytes, 5);
			int next = intAt(bytes, 9);
			node.put("siblingLinks", map("prev", prev, "next", next));
			@SuppressWarnings("unchecked")
			List<Object> keys = (List<Object>) node.get("keys");
			@SuppressWarnings("unchecked")
			List<Object> entries = (List<Object>) node.get("entries");
			long previousKey = Long.MIN_VALUE;
			for (int i = 0; i < keyCount; i++) {
				int at = LEAF_HEADER_SIZE + i * (variable ? VAR_ENTRY_SIZE : 8 + schema.getFixedLength());
				long key = longAt(bytes, at);
				if (i > 0 && key <= previousKey) {
					throw new AssertionError("non-increasing leaf keys at " + id);
				}
				int recordOffset;
				boolean indirect;
				int chainId = -1;
				byte[] body;
				if (variable) {
					recordOffset = intAt(bytes, at + 8);
					indirect = (bytes[at + 12] & 0xff) != 0;
					if (indirect) {
						chainId = intAt(bytes, recordOffset);
						body = readChain(chainId, expectedBody(key));
					}
					else {
						int previousOffset = i == 0 ? bufferSize : intAt(bytes, at - VAR_ENTRY_SIZE + 8);
						int length = previousOffset - recordOffset;
						body = checkedSlice(bytes, recordOffset, length, id);
					}
				}
				else {
					recordOffset = at + 8;
					indirect = false;
					body = checkedSlice(bytes, recordOffset, schema.getFixedLength(), id);
				}
				byte[] expected = expectedBody(key);
				if (!Arrays.equals(expected, body)) {
					throw new AssertionError("physical body mismatch for key " + key + " at " + id);
				}
				String hash = sha256(body);
				keys.add(key);
				entries.add(map(
					"key", key,
					"bodyLength", body.length,
					"bodySha256", hash,
					"recordOffset", recordOffset,
					"indirect", indirect,
					"chainId", chainId));
				semanticRecords.add(map("key", key, "bodyLength", body.length, "bodySha256", hash));
				previousKey = key;
			}
			leaves.add(new LeafInfo(id, keys.get(0) instanceof Long first ? first : 0,
				previousKey, prev, next));
			invariants.add("leafKeysAndBodies");
			return new KeyRange((Long) keys.get(0), previousKey);
		}

		private void validateLeaves() {
			for (int i = 0; i < leaves.size(); i++) {
				LeafInfo leaf = leaves.get(i);
				int expectedPrev = i == 0 ? -1 : leaves.get(i - 1).id;
				int expectedNext = i == leaves.size() - 1 ? -1 : leaves.get(i + 1).id;
				if (leaf.prev != expectedPrev || leaf.next != expectedNext) {
					throw new AssertionError("sibling link mismatch at leaf " + leaf.id +
						" prev=" + leaf.prev + " expected=" + expectedPrev +
						" next=" + leaf.next + " expected=" + expectedNext);
				}
				if (i > 0 && leaf.minKey <= leaves.get(i - 1).maxKey) {
					throw new AssertionError("leaf key ranges are not strictly ordered");
				}
			}
			invariants.add("leafSiblingLinks");
		}

		private byte[] expectedBody(long key) throws Exception {
			DBRecord record = table.getRecord(key);
			if (record == null) {
				throw new AssertionError("physical key missing from table: " + key);
			}
			return DBRecordCodec.encode(schema, record);
		}

		private byte[] readChain(int chainId, byte[] expected) throws Exception {
			if (chainId < 0 || !chainIds.add(chainId)) {
				throw new AssertionError("invalid or duplicate ChainedBuffer id " + chainId);
			}
			byte[] first = readBuffer(chainId);
			int firstType = first[0] & 0xff;
			int length = intAt(first, 1) & 0x7fffffff;
			List<Map<String, Object>> chainNodes = new ArrayList<>();
			java.io.ByteArrayOutputStream actual = new java.io.ByteArrayOutputStream();
			if (firstType == CHAINED_BUFFER_DATA_NODE) {
				if (!chainDataIds.add(chainId)) {
					throw new AssertionError("duplicate ChainedBuffer data id " + chainId);
				}
				byte[] payload = checkedSlice(first, 5, length, chainId);
				actual.write(payload);
				chainNodes.add(chainNode(chainId, CHAINED_BUFFER_DATA_NODE, length, -1,
					new ArrayList<>(), payload));
			}
			else if (firstType == CHAINED_BUFFER_INDEX_NODE) {
				int indexId = chainId;
				int indexedDataSpace = bufferSize - INDEXED_DATA_HEADER_SIZE;
				int indexesPerBuffer = (bufferSize - CHAIN_INDEX_HEADER_SIZE) / 4;
				int requiredDataNodes = ((length - 1) / indexedDataSpace) + 1;
				int requiredIndexNodes = ((requiredDataNodes - 1) / indexesPerBuffer) + 1;
				int dataIndex = 0;
				for (int indexNode = 0; indexNode < requiredIndexNodes; indexNode++) {
					if (indexId < 0 || !chainIndexIds.add(indexId)) {
						throw new AssertionError("ChainedBuffer index cycle or missing id at " + indexId);
					}
					byte[] indexBytes = readBuffer(indexId);
					if ((indexBytes[0] & 0xff) != CHAINED_BUFFER_INDEX_NODE) {
						throw new AssertionError("ChainedBuffer index type mismatch at " + indexId);
					}
					int lengthField = intAt(indexBytes, 1);
					int indexLength = lengthField & 0x7fffffff;
					if (indexNode == 0 && indexLength != expected.length) {
						throw new AssertionError("ChainedBuffer logical length " + indexLength +
							" != record length " + expected.length);
					}
					int nextIndexId = intAt(indexBytes, 5);
					List<Integer> dataIds = new ArrayList<>();
					int slots = Math.min(indexesPerBuffer, requiredDataNodes - dataIndex);
					for (int i = 0; i < indexesPerBuffer; i++) {
						int dataId = intAt(indexBytes, CHAIN_INDEX_HEADER_SIZE + i * 4);
						dataIds.add(dataId);
						// Java's buildIndex reads only the slots implied by the logical
						// length. Unused slots and any trailing index chain are not payload.
						if (i >= slots) {
							continue;
						}
						if (dataId < 0) {
							throw new AssertionError("negative ChainedBuffer data id " + dataId +
								" at required data-buffer slot " + dataIndex);
						}
						if (!chainDataIds.add(dataId)) {
							throw new AssertionError("duplicate ChainedBuffer data id " + dataId +
								" at required data-buffer slot " + dataIndex);
						}
						byte[] dataBytes = readBuffer(dataId);
						if ((dataBytes[0] & 0xff) != CHAINED_BUFFER_DATA_NODE) {
							throw new AssertionError("ChainedBuffer data type mismatch at " + dataId);
						}
						int payloadLength = Math.min(indexedDataSpace, length - actual.size());
						byte[] payload = checkedSlice(dataBytes, INDEXED_DATA_HEADER_SIZE,
							payloadLength, dataId);
						actual.write(payload);
						dataIndex++;
						chainNodes.add(chainNode(dataId, CHAINED_BUFFER_DATA_NODE, payloadLength,
							-1, new ArrayList<>(), payload));
					}
					chainNodes.add(chainNode(indexId, CHAINED_BUFFER_INDEX_NODE, indexLength,
						nextIndexId, dataIds, new byte[0]));
					indexId = nextIndexId;
				}
			}
			else {
				throw new AssertionError("unexpected ChainedBuffer node type " + firstType +
					" at " + chainId);
			}
			byte[] actualBytes = actual.toByteArray();
			if (actualBytes.length != expected.length) {
				throw new AssertionError("ChainedBuffer reconstructed length " + actualBytes.length +
					" != logical length " + expected.length + " for chain " + chainId);
			}
			if (!Arrays.equals(actualBytes, expected)) {
				throw new AssertionError("ChainedBuffer payload mismatch for chain " + chainId);
			}
			chains.put(chainId, map("id", chainId, "nodes", chainNodes));
			return actualBytes;
		}

		private List<Map<String, Object>> dumpIndexes() throws Exception {
			Field field = Table.class.getDeclaredField("secondaryIndexes");
			field.setAccessible(true);
			IntObjectHashtable<?> indexes = (IntObjectHashtable<?>) field.get(table);
			List<Map<String, Object>> result = new ArrayList<>();
			int[] columns = table.getIndexedColumns();
			Arrays.sort(columns);
			for (int column : columns) {
				IndexTable index = (IndexTable) indexes.get(column);
				if (index == null) {
					throw new AssertionError("missing index metadata for column " + column);
				}
				Table backing = index.indexTable;
				List<Object> entryKeys = new ArrayList<>();
				RecordIterator iterator = backing.iterator();
				while (iterator.hasNext()) {
					DBRecord record = iterator.next();
					if (record != null) {
						IndexField indexField = (IndexField) record.getKeyField();
						entryKeys.add(map("index", indexField.getIndexedField().toString(),
							"primary", indexField.getPrimaryKey().toString()));
					}
				}
				result.add(map(
					"column", column,
					"tableNum", index.getTableNum(),
					"sparse", index.isSparseIndex,
					"name", backing.getName(),
					"root", backing.getRootBufferIdForTest(),
					"count", backing.getRecordCount(),
					"max", backing.getMaxKey(),
					"indexedColumns", longList(backing.getIndexedColumns()),
					"entryKeys", entryKeys));
			}
			return result;
		}

		private Map<String, Object> statistics() throws Exception {
			TableStatistics stats = table.getStatistics();
			return map(
				"bufferCount", stats.bufferCount,
				"size", stats.size,
				"interiorNodeCnt", stats.interiorNodeCnt,
				"recordNodeCnt", stats.recordNodeCnt,
				"chainedBufferCnt", stats.chainedBufferCnt);
		}

		private List<Map<String, Object>> sortedNodes() {
			List<Map<String, Object>> result = new ArrayList<>(nodes.values());
			result.sort(Comparator.comparingInt(node -> (Integer) node.get("id")));
			return result;
		}

		private List<Map<String, Object>> sortedChains() {
			List<Map<String, Object>> result = new ArrayList<>(chains.values());
			result.sort(Comparator.comparingInt(chain -> (Integer) chain.get("id")));
			return result;
		}

		private byte[] readBuffer(int id) throws Exception {
			DataBuffer buffer = bmgr.getBuffer(id);
			try {
				return buffer.get(0, buffer.length());
			}
			finally {
				bmgr.releaseBuffer(buffer);
			}
		}
	}

	private static Map<String, Object> chainNode(int id, int type, int length, int nextIndexId,
			List<Integer> dataBufferIds, byte[] payload) {
		return map(
			"id", id,
			"type", type,
			"length", length,
			"nextIndexId", nextIndexId,
			"dataBufferIds", new ArrayList<>(dataBufferIds),
			"payloadLength", payload.length,
			"payloadSha256", sha256(payload));
	}

	private static byte[] checkedSlice(byte[] bytes, int offset, int length, int id) {
		if (offset < 0 || length < 0 || offset > bytes.length - length) {
			throw new AssertionError("invalid slice in buffer " + id + " offset=" + offset +
				" length=" + length + " bufferSize=" + bytes.length);
		}
		return Arrays.copyOfRange(bytes, offset, offset + length);
	}

	private static int intAt(byte[] bytes, int offset) {
		return ByteBuffer.wrap(bytes).getInt(offset);
	}

	private static long longAt(byte[] bytes, int offset) {
		return ByteBuffer.wrap(bytes).getLong(offset);
	}

	private static String sha256(byte[] bytes) {
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
			StringBuilder text = new StringBuilder(digest.length * 2);
			for (byte value : digest) {
				text.append(Character.forDigit((value >>> 4) & 0xf, 16));
				text.append(Character.forDigit(value & 0xf, 16));
			}
			return text.toString();
		}
		catch (Exception e) {
			throw new IllegalStateException(e);
		}
	}

	private static List<Long> longList(int[] values) {
		List<Long> result = new ArrayList<>(values.length);
		for (int value : values) {
			result.add((long) value);
		}
		return result;
	}

	private static Map<String, Object> map(Object... pairs) {
		Map<String, Object> result = new LinkedHashMap<>();
		for (int i = 0; i < pairs.length; i += 2) {
			result.put((String) pairs[i], pairs[i + 1]);
		}
		return result;
	}

	private record KeyRange(long minKey, long maxKey) {
	}

	private record LeafInfo(int id, long minKey, long maxKey, int prev, int next) {
	}

	private static final class Session implements AutoCloseable {
		private final DBHandle db;
		private final BufferFile file;

		private Session(DBHandle db, BufferFile file) {
			this.db = db;
			this.file = file;
		}

		static Session open(Path path) throws Exception {
			if (Files.isRegularFile(path)) {
				LocalBufferFile file = new LocalBufferFile(path.toFile(), true);
				return new Session(new DBHandle(file), file);
			}
			StoreFiles files = new StoreFiles(path.toFile());
			LocalManagedBufferFile file = new LocalManagedBufferFile(files, true, -1, -1);
			return new Session(new DBHandle(file), file);
		}

		@Override
		public void close() throws Exception {
			try {
				db.close();
			}
			finally {
				file.close();
			}
		}
	}

	private static final class StoreFiles extends DummyBufferFileMgr {
		StoreFiles(File dir) {
			super(dir, "store", false, false);
		}

		@Override
		public int getCurrentVersion() {
			int latest = 0;
			File[] stores = dir.listFiles((d, name) -> name.matches("store\\d+\\.bf"));
			if (stores != null) {
				for (File store : stores) {
					latest = Math.max(latest, Integer.parseInt(
						store.getName().substring(5, store.getName().length() - 3)));
				}
			}
			return latest;
		}
	}

	private static final class Json {
		static String write(Object value) {
			StringBuilder out = new StringBuilder();
			write(value, out);
			return out.toString();
		}

		private static void write(Object value, StringBuilder out) {
			if (value == null) {
				out.append("null");
			}
			else if (value instanceof String text) {
				quote(text, out);
			}
			else if (value instanceof Boolean || value instanceof Number) {
				out.append(value);
			}
			else if (value instanceof Map<?, ?> map) {
				out.append('{');
				boolean first = true;
				for (Map.Entry<?, ?> entry : map.entrySet()) {
					if (!first) {
						out.append(',');
					}
					first = false;
					quote(String.valueOf(entry.getKey()), out);
					out.append(':');
					write(entry.getValue(), out);
				}
				out.append('}');
			}
			else if (value instanceof Iterable<?> iterable) {
				out.append('[');
				boolean first = true;
				for (Object item : iterable) {
					if (!first) {
						out.append(',');
					}
					first = false;
					write(item, out);
				}
				out.append(']');
			}
			else {
				throw new IllegalArgumentException("unsupported JSON value " + value.getClass());
			}
		}

		private static void quote(String value, StringBuilder out) {
			out.append('"');
			for (int i = 0; i < value.length(); i++) {
				char c = value.charAt(i);
				switch (c) {
					case '"' -> out.append("\\\"");
					case '\\' -> out.append("\\\\");
					case '\b' -> out.append("\\b");
					case '\f' -> out.append("\\f");
					case '\n' -> out.append("\\n");
					case '\r' -> out.append("\\r");
					case '\t' -> out.append("\\t");
					default -> {
						if (c < 0x20) {
							out.append(String.format("\\u%04x", (int) c));
						}
						else {
							out.append(c);
						}
					}
				}
			}
			out.append('"');
		}
	}
}
