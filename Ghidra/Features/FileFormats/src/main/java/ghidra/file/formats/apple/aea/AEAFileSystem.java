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
package ghidra.file.formats.apple.aea;

import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.AbstractSinglePayloadFileSystem;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.annotations.FileSystemInfo;
import ghidra.formats.gfilesystem.fileinfo.FileAttributes;

/**
 * Placeholder for a single-file filesystem that will present the decrypted payload of an
 * Apple Encrypted Archive (.aea) file, such as the disk images found in newer Apple firmware
 * (ipsw) files.
 * <p>
 * Decryption is not implemented yet, see {@link AEAFileSystemFactory}.
 */
//@formatter:off
@FileSystemInfo(
	type = "aea",
	description = "Apple Encrypted Archive",
	factory = AEAFileSystemFactory.class,
	extensions = { "aea" }
)
//@formatter:on
public class AEAFileSystem extends AbstractSinglePayloadFileSystem {

	/**
	 * Creates a new filesystem instance.
	 *
	 * @param fsFSRL {@link FSRLRoot} of this filesystem
	 * @param payloadProvider {@link ByteProvider} containing the decrypted payload
	 * @param payloadFilename name of the payload file
	 * @param attrs {@link FileAttributes} of the payload file
	 */
	public AEAFileSystem(FSRLRoot fsFSRL, ByteProvider payloadProvider, String payloadFilename,
			FileAttributes attrs) {
		super(fsFSRL, payloadProvider, payloadFilename, attrs);
	}
}
