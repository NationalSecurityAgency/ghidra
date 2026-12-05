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
package ghidra.app.util.importer;

import ghidra.util.task.TaskMonitor;
import ghidra.util.task.WrappingTaskMonitor;

/** Records phase counters even when a headless caller supplies a cancellation-only monitor. */
public final class AnalysisProgressMonitor extends WrappingTaskMonitor implements AutoCloseable {
	private static final java.util.concurrent.ScheduledThreadPoolExecutor HEARTBEATS =
		new java.util.concurrent.ScheduledThreadPoolExecutor(1,
			Thread.ofPlatform().daemon().name("Analysis progress").factory());
	static {
		HEARTBEATS.setRemoveOnCancelPolicy(true);
	}

	private final java.util.concurrent.ScheduledFuture<?> heartbeat;

	private long maximum;
	private long completed;
	private long started;
	private long lastChange;
	private String message = "";
	private boolean indeterminate;

	public AnalysisProgressMonitor(String name, TaskMonitor delegate) {
		super(delegate);
		lastChange = started = System.nanoTime();
		long launch = started;
		Thread worker = Thread.currentThread();
		heartbeat = HEARTBEATS.scheduleWithFixedDelay(() -> {
			StackTraceElement[] stack = worker.getStackTrace();
			if (stack.length > 0) {
				ghidra.util.Msg.info(this, "%s active for %.0fs, thread=%s, sampled at %s, %s"
						.formatted(name, (System.nanoTime() - launch) * 1e-9,
							worker.getState(), stack[0], snapshot()));
			}
		}, 10, 10, java.util.concurrent.TimeUnit.SECONDS);
	}

	@Override
	public void close() {
		heartbeat.cancel(false);
	}

	@Override
	public synchronized void initialize(long max) {
		super.initialize(max);
		maximum = max;
		completed = 0;
		indeterminate = false;
		lastChange = started = System.nanoTime();
	}

	@Override
	public synchronized void setMaximum(long max) {
		super.setMaximum(max);
		maximum = max;
		lastChange = started = System.nanoTime();
	}

	@Override
	public synchronized void setIndeterminate(boolean value) {
		super.setIndeterminate(value);
		indeterminate = value;
	}

	@Override
	public synchronized void setMessage(String value) {
		super.setMessage(value);
		message = value;
	}

	@Override
	public synchronized void setProgress(long value) {
		super.setProgress(value);
		if (value != completed) {
			lastChange = System.nanoTime();
			if (value < completed) {
				started = lastChange;
			}
			completed = value;
		}
	}

	@Override
	public synchronized void incrementProgress(long increment) {
		super.incrementProgress(increment);
		completed += increment;
		if (increment != 0) {
			lastChange = System.nanoTime();
		}
	}

	synchronized String snapshot() {
		long now = System.nanoTime();
		String progress = "phase progress unknown";
		if (!indeterminate && maximum > 0 && completed >= 0 && completed <= maximum) {
			progress = "phase %d/%d (%.1f%%)".formatted(completed, maximum,
				100.0 * completed / maximum);
			if (completed > 0 && now - lastChange < 15_000_000_000L) {
				progress += ", phase ETA %.1fs".formatted(
					(now - started) * 1e-9 * (maximum - completed) / completed);
			}
		}
		return "%s, %s, last counter change %.1fs ago".formatted(message, progress,
			(now - lastChange) * 1e-9);
	}
}
