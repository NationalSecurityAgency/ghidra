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
package db.buffers;

import java.io.File;
import java.io.IOException;

/**
 * Selection facade for the read-only version file chain.
 * <p>
 * The native handler is used only when both native switches are enabled and the
 * native library loaded ({@link NativeVersionBackend#tryLoad()}); that is backend
 * availability, not a per-request fallback decision. Once the native handler is
 * selected a failure while opening the chain is reported to the caller and is
 * never retried with the Java handler.
 * <p>
 * Null version file paths (a manager which does not use version files) keep the
 * pre-B3 behaviour and use the Java handler.
 */
final class VersionHandlers {

	private VersionHandlers() {
		// static factory
	}

	/**
	 * Open the version file chain which reconstructs version {@code origVer} of
	 * target version {@code targetVer}.
	 * @param bfMgr buffer file version manager
	 * @param targetFileId file ID of the buffer file the chain was applied to
	 * @param targetVer version of the target buffer file
	 * @param origVer older version to reconstruct
	 * @return handler for the chain
	 * @throws IOException if an IO error occurs or data is missing
	 */
	static VersionHandler open(BufferFileManager bfMgr, long targetFileId, int targetVer,
			int origVer) throws IOException {

		NativeVersionBackend backend = NativeVersionBackend.tryLoad();
		if (backend != null && targetVer > origVer) {
			String[] paths = new String[targetVer - origVer];
			boolean complete = true;
			for (int v = origVer; v < targetVer; v++) {
				File file = bfMgr.getVersionFile(v);
				if (file == null) {
					complete = false;
					break;
				}
				paths[v - origVer] = file.getAbsolutePath();
			}
			if (complete) {
				return new NativeVersionFileHandler(backend, paths, targetFileId, targetVer,
					origVer);
			}
		}
		return new VersionFileHandler(bfMgr, targetFileId, targetVer, origVer);
	}
}