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

import java.util.*;

/** Counts omitted thread-local instruction ticks, never gaps in packed snapshot keys. */
final class TtdEmulationGap {
	record Span(int streamId, long markerOffset, long progress, Long nextMajor,
			Long nextMarkerOffset, boolean complete) {}

	record Count(long ticks, boolean known, String status) {}

	private TtdEmulationGap() {
	}

	static Count count(int streamId, long startMajor, long startMinor, Long resumeMajor,
			long resumeMinor, Map<Long, Span> spans) {
		long ticks = 0;
		long major = startMajor;
		long firstMinor = startMinor;
		Long expectedMarker = null;
		Set<Long> visited = new HashSet<>();
		while (visited.add(major)) {
			if (resumeMajor != null && major == resumeMajor) {
				if (resumeMinor < firstMinor) {
					return new Count(ticks, false, "REVERSED_RESUME");
				}
				return new Count(Math.addExact(ticks, resumeMinor - firstMinor), true,
					"COUNTER_DERIVED");
			}
			Span span = spans.get(major);
			if (span == null || span.streamId() != streamId ||
				(expectedMarker != null && expectedMarker != span.markerOffset())) {
				return new Count(ticks, false, "MISSING_STREAM_INTERVAL");
			}
			if (span.progress() < firstMinor) {
				return new Count(ticks, false, "FAILURE_PAST_COUNTER_PROGRESS");
			}
			ticks = Math.addExact(ticks, span.progress() - firstMinor);
			if (!span.complete()) {
				return new Count(ticks, false, "UNSUPPORTED_COUNTER_SUFFIX");
			}
			if (span.nextMajor() == null || span.nextMarkerOffset() == null) {
				return new Count(ticks, false, "NO_RESUME_MARKER");
			}
			if (span.nextMajor() <= major ||
				(resumeMajor != null && span.nextMajor() > resumeMajor)) {
				return new Count(ticks, false, "RESUME_NOT_ON_STREAM_CHAIN");
			}
			major = span.nextMajor();
			expectedMarker = span.nextMarkerOffset();
			firstMinor = 0;
		}
		return new Count(ticks, false, "REPEATED_MAJOR");
	}
}
