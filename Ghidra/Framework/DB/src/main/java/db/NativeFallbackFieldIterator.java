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

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Objects;

import ghidra.util.Msg;

/**
 * Consume-time fallback wrapper for a native index-row iterator (DA151).
 * <p>
 * DA150 prime() moved construction-time cursor-open failures back to
 * construction, where the Java B-tree fallback is still open. But the
 * parallel probe leg showed the same Locked-buffer failure resurfacing
 * later: prime opens and closes a cursor, and the first real advance
 * reopens it (position()) - if another thread holds the root page by
 * then, the failure lands in the caller's first hasNext()/next() and,
 * once dbError turns an IOException fatal, aborts the whole analysis
 * pass. This wrapper is the FieldIndexTable-layer answer: a native
 * iterator that fails mid-scan is abandoned whole and replaced by a
 * freshly built Java iterator for the same query. The native error is
 * never swallowed-and-continued on the torn stream, and dbError/fatal
 * semantics are untouched - only IOExceptions from the delegate are
 * intercepted here; RuntimeExceptions propagate unchanged.
 * <p>
 * Row continuity: the Java iterator restarts at the query origin, so
 * rows the native stream already handed out would repeat. The wrapper
 * therefore records every handed-out (direction, Field) event and, on
 * fallback, replays the events against the Java iterator in order,
 * verifying each replayed value with Field.equals. A mismatch (which
 * includes a Java iterator that exhausts early: null from an
 * IndexFieldIterator, or NoSuchElementException from a
 * PrimaryKeyIterator), a replay IOException, or a failure to even
 * build the Java iterator all rethrow the original native IOException
 * rather than guessing. The dominant real case - zero rows handed out,
 * failure on the very first advance - replays nothing and is trivially
 * continuous. Turnaround streams are the known imperfect corner: the
 * native iterators hand out the neighbour row after a direction turn
 * while IndexFieldIterator repeats the current row (see
 * NativeIndexRowStreamTest), so a fallback mid-turnaround likely
 * mismatches on replay and surfaces the original IOException instead
 * of silently continuing on a divergent stream.
 * <p>
 * Not thread-safe, matching the non-concurrent DBFieldIterator
 * contract. The fallback factory is invoked lazily, at most once, and
 * only on failure.
 */
final class NativeFallbackFieldIterator implements DBFieldIterator {

	/** Builds the Java replacement iterator for the same query. */
	@FunctionalInterface
	interface JavaFallbackFactory {
		DBFieldIterator get() throws IOException;
	}

	/** One row already handed to the caller: direction plus value (null at exhaustion). */
	private record HandedOut(boolean forward, Field value) {
	}

	private DBFieldIterator delegate;
	private final JavaFallbackFactory fallbackFactory;
	private boolean fellBack;
	private final List<HandedOut> handedOut = new ArrayList<>();

	NativeFallbackFieldIterator(DBFieldIterator nativeIterator,
			JavaFallbackFactory fallbackFactory) {
		this.delegate = Objects.requireNonNull(nativeIterator, "nativeIterator");
		this.fallbackFactory = Objects.requireNonNull(fallbackFactory, "fallbackFactory");
	}

	@Override
	public boolean hasNext() throws IOException {
		try {
			return delegate.hasNext();
		}
		catch (IOException e) {
			if (fellBack) {
				throw e;
			}
			fallBackToJava(e);
			return delegate.hasNext();
		}
	}

	@Override
	public boolean hasPrevious() throws IOException {
		try {
			return delegate.hasPrevious();
		}
		catch (IOException e) {
			if (fellBack) {
				throw e;
			}
			fallBackToJava(e);
			return delegate.hasPrevious();
		}
	}

	@Override
	public Field next() throws IOException {
		try {
			Field value = delegate.next();
			record(true, value);
			return value;
		}
		catch (IOException e) {
			if (fellBack) {
				throw e;
			}
			fallBackToJava(e);
			// Retry the same call once on the Java delegate; a failure
			// here propagates as-is (no second fallback, no loop).
			return delegate.next();
		}
	}

	@Override
	public Field previous() throws IOException {
		try {
			Field value = delegate.previous();
			record(false, value);
			return value;
		}
		catch (IOException e) {
			if (fellBack) {
				throw e;
			}
			fallBackToJava(e);
			return delegate.previous();
		}
	}

	@Override
	public boolean delete() throws IOException {
		// No fallback: the native index iterators refuse delete() with
		// UnsupportedOperationException and that stays. After a fallback
		// the Java delegate's lastKey was set by the replayed
		// next()/previous() calls, so its delete() targets the last
		// handed-out row, exactly as the native stream would have.
		return delegate.delete();
	}

	private void record(boolean forward, Field value) {
		if (!fellBack) {
			handedOut.add(new HandedOut(forward, value));
		}
	}

	/**
	 * Switch the delegate to a fresh Java iterator and replay the
	 * handed-out events onto it. Any failure - building the Java
	 * iterator, replay IO error, or a replayed value that does not equal
	 * what the native stream handed out - rethrows the original native
	 * IOException {@code e}.
	 */
	private void fallBackToJava(IOException e) throws IOException {
		fellBack = true;
		NativeIndexFieldIterator.recordFallback();
		Msg.warn(this,
			"native stream failed mid-scan, falling back to Java: " + e.getMessage());

		DBFieldIterator java;
		try {
			java = fallbackFactory.get();
		}
		catch (IOException factoryFailure) {
			throw e;
		}
		delegate = java;

		for (HandedOut event : handedOut) {
			Field replayed;
			try {
				replayed = event.forward() ? java.next() : java.previous();
			}
			catch (IOException | NoSuchElementException replayFailure) {
				throw e;
			}
			boolean equal = event.value() == null ? replayed == null
					: replayed != null && replayed.equals(event.value());
			if (!equal) {
				throw e;
			}
		}
	}
}
