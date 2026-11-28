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

import java.io.IOException;

/**
 * Read-only view of the version file chain ({@code .ver.N.gbf}) used to
 * reconstruct an older buffer file version.
 * <p>
 * The original Java implementation is {@link VersionFileHandler}; the native
 * implementation is {@link NativeVersionFileHandler}. {@link VersionHandlers}
 * selects one per chain. The write side ({@link VersionFile}) is not part of
 * this interface.
 * <p>
 * All metadata accessors are cheap and repeatable: implementations determine the
 * original file id, buffer count, free list, parameters and forward mod map once
 * when the handler is constructed, exactly like the Java implementation parses
 * its first version file once.
 */
interface VersionHandler {

	/**
	 * Returns file ID associated with original buffer file.
	 * @return original file id
	 */
	long getOriginalFileID();

	/**
	 * Returns buffer count for original buffer file.
	 * @return original buffer count
	 */
	int getOriginalBufferCount();

	/**
	 * Returns the list of free indexes associated with the original buffer file.
	 * @return sorted free indexes
	 */
	int[] getFreeIndexList();

	/**
	 * Returns a list of parameters defined within the original buffer file, in the
	 * same order the Java implementation reports them.
	 * @return parameter names
	 */
	String[] getOldParameterNames();

	/**
	 * Get a parameter value associated with the original buffer file.
	 * @param name parameter name
	 * @return parameter value
	 * @throws java.util.NoSuchElementException if the parameter is absent
	 */
	int getOldParameter(String name);

	/**
	 * Get the original buffer associated with the specified storage index in the
	 * original file.
	 * @param buf target buffer; its data array is allocated when null and must
	 * otherwise have the original buffer size
	 * @param index storage index
	 * @return data buffer, or null if the buffer is not empty and has not been
	 * modified
	 * @throws IOException if an IO error occurs
	 */
	DataBuffer getOldBuffer(DataBuffer buf, int index) throws IOException;

	/**
	 * Returns a bit map corresponding to all buffers contained within the original
	 * version which have been modified during any revision up until the original
	 * version.
	 * @return forward mod map bytes
	 */
	byte[] getForwardModMapData();

	/**
	 * Close all file resources. Idempotent and never throws a checked exception.
	 */
	void close();

	/**
	 * Implementation label for gates and diagnostics: {@code "NATIVE"} or
	 * {@code "JAVA"}.
	 * @return implementation label
	 */
	String impl();

	/**
	 * Number of native downcalls performed by this handler; always 0 for the Java
	 * implementation.
	 * @return native call count
	 */
	long nativeCalls();
}