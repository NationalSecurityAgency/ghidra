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

import java.util.concurrent.atomic.AtomicLong;

/**
 * Counters for the {@code File Bytes} write path, so that a probe can decide what
 * {@code LS-4} {@code M2} has to sink instead of guessing.
 * <p>
 * Nothing here changes behaviour: every hook is a single increment next to work that
 * already happens. The {@code L1-B1} line of {@code BufferMgr.dispose} prints the summary.
 */
public final class NativeWriteCounters {

	private static final AtomicLong CREATE_CALLS = new AtomicLong();
	private static final AtomicLong CREATE_BYTES = new AtomicLong();
	private static final AtomicLong CREATE_BUFFERS = new AtomicLong();
	private static final AtomicLong CREATE_LAYERED = new AtomicLong();
	private static final AtomicLong REFRESH_CALLS = new AtomicLong();
	private static final AtomicLong REFRESH_INVALIDATED = new AtomicLong();
	private static final AtomicLong DELETE_CALLS = new AtomicLong();

	private NativeWriteCounters() {
		// static only
	}

	/**
	 * One {@code createFileBytes} call.
	 * @param size bytes of the file-bytes row
	 * @param buffers plain buffers created for it
	 * @param layered layered buffers created for it
	 */
	public static void recordCreate(long size, int buffers, int layered) {
		CREATE_CALLS.incrementAndGet();
		CREATE_BYTES.addAndGet(size);
		CREATE_BUFFERS.addAndGet(buffers);
		CREATE_LAYERED.addAndGet(layered);
	}

	/** One {@code refresh} call. */
	public static void recordRefresh() {
		REFRESH_CALLS.incrementAndGet();
	}

	/** One {@code FileBytes} whose attributes changed during {@code refresh}. */
	public static void recordRefreshInvalidate() {
		REFRESH_INVALIDATED.incrementAndGet();
	}

	/** One {@code deleteFileBytes} call that removed a row. */
	public static void recordDelete() {
		DELETE_CALLS.incrementAndGet();
	}

	/** @return one line of {@code key=value} pairs */
	public static String summary() {
		return "fileBytesCreate=" + CREATE_CALLS.get() +
			" fileBytesBytes=" + CREATE_BYTES.get() +
			" fileBytesBuffers=" + CREATE_BUFFERS.get() +
			" fileBytesLayered=" + CREATE_LAYERED.get() +
			" fileBytesRefresh=" + REFRESH_CALLS.get() +
			" fileBytesInvalidated=" + REFRESH_INVALIDATED.get() +
			" fileBytesDelete=" + DELETE_CALLS.get();
	}
}
