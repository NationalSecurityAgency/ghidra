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

import db.NativeMemBindings;
import ghidra.program.database.map.AddressMapDB;

/**
 * C2h: hands the kernel the data sources it needs to derive FileBytes layer
 * records and mapped sub-block records itself (DA192).
 * <p>
 * This class only collects the roots and snapshot. The shell calls it before
 * an image is committed, because the kernel derives the mirror records at
 * commit time from these roots and the address-map snapshot.
 */
final class NativeImageSources {

	private NativeImageSources() {
	}

	static void bind(MemoryBlockDB block, long manager) {
		MemoryMapDB map = block.memMap;
		if (map == null) {
			return;
		}
		MemoryMapDBAdapter adapter = map.getMemoryMapAdapterForNativeSources();
		int subsRoot = adapter == null ? -1 : adapter.nativeSubBlockTableRoot();
		FileBytesAdapter fileBytes = map.getFileBytesAdapterForNativeSources();
		int fileBytesRoot = fileBytes == null ? -1 : fileBytes.getNativeTableRoot();
		AddressMapDB addrMap = map.getAddressMap();
		byte[] snapshot = null;
		int[] spaceIds = null;
		int[] specialIds = null;
		if (addrMap != null) {
			try {
				snapshot = addrMap.nativeSnapshotForMem();
				spaceIds = addrMap.nativeSpaceIdsForMem();
				specialIds = addrMap.nativeSpecialIdsForMem();
			}
			catch (RuntimeException e) {
				// The same best-effort contract as the old Java mirror push: a
				// snapshot that cannot be built leaves the kernel without a
				// mapped-source map, and the Java read path still answers.
				snapshot = null;
				spaceIds = null;
				specialIds = null;
			}
		}
		NativeMemBindings.bindSources(manager, subsRoot, fileBytesRoot, snapshot, spaceIds,
			specialIds);
	}
}
