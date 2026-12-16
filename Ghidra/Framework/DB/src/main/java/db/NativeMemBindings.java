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

import java.io.File;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;

/**
 * C2h: additive binding of the memory metadata sources the kernel needs to derive
 * FileBytes layer records and mapped sub-block records itself (DA192).
 * <p>
 * This class owns only the FFM details of the single new export, while
 * {@code MemoryBlockDB}'s shell keeps its pre-existing image push.
 */
public final class NativeMemBindings {

	private static final String DLL_NAME = "ghidra_native.dll";

	private static volatile MethodHandle memBindSources;
	private static volatile boolean loadAttempted;
	private static volatile Arena libraryArena;

	private NativeMemBindings() {
	}

	private static synchronized void ensureLoaded() {
		if (loadAttempted) {
			return;
		}
		loadAttempted = true;
		try {
			File dll = NativeDll.locate(DLL_NAME);
			if (dll == null) {
				return;
			}
			Arena arena = Arena.ofShared();
			Path path = dll.toPath();
			SymbolLookup symbols = SymbolLookup.libraryLookup(path, arena);
			FunctionDescriptor descriptor = FunctionDescriptor.of(ValueLayout.JAVA_INT,
				ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
				ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
				ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT);
			MethodHandle handle = NativeDll.bind(symbols, "gn_mem_bind_sources", descriptor);
			libraryArena = arena;
			memBindSources = handle;
		}
		catch (Throwable t) {
			// No binding means the kernel keeps its previous behaviour exactly:
			// no mirror records are derived.  The Java read path still answers.
		}
	}

	/**
	 * Binds the current metadata roots and address-map snapshot to the kernel
	 * for one native buffer manager.
	 *
	 * @param manager native buffer manager handle
	 * @param subsRoot root buffer id of the V3 sub-block table
	 * @param fileBytesRoot root buffer id of the File Bytes table, or -1
	 * @param addressSnapshot little-endian address-map snapshot, or null
	 * @param spaceIds rank-indexed Java address space ids
	 * @param specialIds the seven special-space ids the kernel's decode needs
	 * @return true if the kernel accepted the binding
	 */
	public static boolean bindSources(long manager, int subsRoot, int fileBytesRoot,
			byte[] addressSnapshot, int[] spaceIds, int[] specialIds) {
		ensureLoaded();
		MethodHandle handle = memBindSources;
		if (handle == null) {
			return false;
		}
		byte[] blob = addressSnapshot == null ? new byte[0] : addressSnapshot;
		int[] spaces = spaceIds == null ? new int[0] : spaceIds;
		int[] special = specialIds == null ? new int[0] : specialIds;
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment blobSeg = MemorySegment.NULL;
			if (blob.length != 0) {
				blobSeg = arena.allocate(blob.length);
				blobSeg.copyFrom(MemorySegment.ofArray(blob));
			}
			MemorySegment spacesSeg = MemorySegment.NULL;
			if (spaces.length != 0) {
				spacesSeg = arena.allocate(ValueLayout.JAVA_INT, spaces.length);
				spacesSeg.copyFrom(MemorySegment.ofArray(spaces));
			}
			MemorySegment specialSeg = MemorySegment.NULL;
			if (special.length != 0) {
				specialSeg = arena.allocate(ValueLayout.JAVA_INT, special.length);
				specialSeg.copyFrom(MemorySegment.ofArray(special));
			}
			int status = (int) handle.invokeExact(manager, subsRoot, fileBytesRoot, blobSeg,
				blob.length, spacesSeg, spaces.length, specialSeg, special.length);
			return status == 0;
		}
		catch (Throwable t) {
			return false;
		}
	}
}
