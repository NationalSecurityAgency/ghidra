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
 * Process-wide counters for the objects the native path creates per access: a page segment view,
 * a {@code DataBuffer} wrapper, a b-tree node object on a cache miss.
 * <p>
 * They exist so "which of the three is actually hot" is a measurement instead of a guess. They
 * are counters only: nothing here changes behaviour, and a run that never touches the native
 * path leaves them at zero.
 */
public final class NativeAllocCounters {

	private static final AtomicLong SEGMENT_VIEWS = new AtomicLong();
	private static final AtomicLong BUFFER_WRAPPERS = new AtomicLong();
	private static final AtomicLong NODE_OBJECTS = new AtomicLong();

	private NativeAllocCounters() {
		// static access only
	}

	/** Count one page segment handed out by a pin or a create. */
	public static void countSegmentView() {
		SEGMENT_VIEWS.incrementAndGet();
	}

	/** Count one {@code DataBuffer} wrapper created over a pinned page. */
	public static void countBufferWrapper() {
		BUFFER_WRAPPERS.incrementAndGet();
	}

	/** Count one b-tree node object built because the node cache missed. */
	public static void countNodeObject() {
		NODE_OBJECTS.incrementAndGet();
	}

	/** @return page segments handed out so far */
	public static long segmentViews() {
		return SEGMENT_VIEWS.get();
	}

	/** @return {@code DataBuffer} wrappers created so far */
	public static long bufferWrappers() {
		return BUFFER_WRAPPERS.get();
	}

	/** @return b-tree node objects built on a cache miss so far */
	public static long nodeObjects() {
		return NODE_OBJECTS.get();
	}

	/** @return all three counters in log form */
	public static String summary() {
		return "segmentViews=" + segmentViews() + " bufferWrappers=" + bufferWrappers() +
			" nodeObjects=" + nodeObjects();
	}
}
