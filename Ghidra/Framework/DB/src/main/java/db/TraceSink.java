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
package db;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;

/**
 * Row-level event trace, used to compare two storage engines against one another.
 * <p>
 * The trace is the equivalence instrument for a storage-engine swap: the same Java program
 * run twice, once with the kernel serving table rows and once with the Java engine serving
 * them, must produce the same sequence of row-level events. Byte-level checks cannot see
 * record numbering, deletion policy or transaction bracketing, and the stored file is not
 * byte-stable across runs (it carries per-run ids), so the event stream is what gets
 * compared.
 * <p>
 * Enable with the system property {@link #PROPERTY}. When it is absent every hook in
 * {@link Table} and {@link DBHandle} costs one read of a static field and nothing else: no
 * allocation, no branching into this class's state.
 * <p>
 * The sink is intentionally quiet. A trace that cannot be written must never fail the
 * operation being traced, so the first failure disables the sink for the rest of the
 * process instead of propagating.
 */
public final class TraceSink {

	/** System property naming the file to write; the trace is off when it is unset. */
	public static final String PROPERTY = "ghidra.db.trace";

	/** Key value used when an event has no single row key (rebuild, transaction). */
	public static final long NO_KEY = Long.MIN_VALUE;

	private static boolean enabled = System.getProperty(PROPERTY) != null;
	private static String target = System.getProperty(PROPERTY);
	private static BufferedWriter writer;
	private static boolean broken;
	private static long txn;

	private TraceSink() {
		// static only
	}

	/**
	 * Determine if tracing is on.
	 * @return true when a trace file is configured
	 */
	public static boolean isEnabled() {
		return enabled;
	}

	/**
	 * Record one event.
	 * @param type event name, e.g. {@code getKey}, {@code put}, {@code delete}
	 * @param table table name, or null for events that belong to the handle
	 * @param key row key, or {@link #NO_KEY}
	 * @param length payload length in bytes, or 0 when not applicable
	 */
	public static synchronized void event(String type, String table, long key, int length) {
		if (!enabled || broken) {
			return;
		}
		try {
			if (writer == null) {
				Path path = Paths.get(target);
				Path parent = path.getParent();
				if (parent != null) {
					Files.createDirectories(parent);
				}
				writer = Files.newBufferedWriter(path, StandardCharsets.UTF_8,
					StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
					StandardOpenOption.WRITE);
			}
			writer.write("{\"t\":\"");
			writer.write(type);
			writer.write("\",\"table\":");
			if (table == null) {
				writer.write("null");
			}
			else {
				writer.write('"');
				writer.write(escape(table));
				writer.write('"');
			}
			writer.write(",\"key\":");
			writer.write(key == NO_KEY ? "null" : Long.toString(key));
			writer.write(",\"len\":");
			writer.write(Integer.toString(length));
			writer.write(",\"txn\":");
			writer.write(Long.toString(txn));
			writer.write("}\n");
			writer.flush();
		}
		catch (IOException | RuntimeException e) {
			// tracing must never break the operation it observes
			broken = true;
		}
	}

	/**
	 * Record the start of a transaction.
	 */
	public static synchronized void beginTransaction() {
		txn++;
		event("txnBegin", null, NO_KEY, 0);
	}

	/**
	 * Record the end of a transaction.
	 * @param commit true when the transaction committed, false when it was rolled back
	 */
	public static synchronized void endTransaction(boolean commit) {
		event(commit ? "txnEnd" : "rollback", null, NO_KEY, 0);
	}

	/**
	 * Close the trace file, if one is open.
	 */
	public static synchronized void close() {
		if (writer == null) {
			return;
		}
		try {
			writer.close();
		}
		catch (IOException e) {
			// nothing useful to do while shutting down
		}
		finally {
			writer = null;
		}
	}

	/**
	 * Redirect the sink from a test in this package. The switch is normally read once from
	 * {@link #PROPERTY} at class initialization, which a test cannot influence after the
	 * class is loaded, so the package has to be able to move the target by hand.
	 * @param on true to enable
	 * @param path file to write, or null to disable
	 */
	static synchronized void configureForTest(boolean on, String path) {
		close();
		enabled = on && path != null;
		target = path;
		broken = false;
	}

	private static String escape(String value) {
		StringBuilder buffer = new StringBuilder(value.length() + 8);
		for (int i = 0; i < value.length(); i++) {
			char c = value.charAt(i);
			switch (c) {
				case '"' -> buffer.append("\\\"");
				case '\\' -> buffer.append("\\\\");
				case '\n' -> buffer.append("\\n");
				case '\r' -> buffer.append("\\r");
				case '\t' -> buffer.append("\\t");
				default -> buffer.append(c);
			}
		}
		return buffer.toString();
	}
}