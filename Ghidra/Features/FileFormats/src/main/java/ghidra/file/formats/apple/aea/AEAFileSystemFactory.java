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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.*;
import ghidra.formats.gfilesystem.factory.GFileSystemFactoryByteProvider;
import ghidra.formats.gfilesystem.factory.GFileSystemProbeBytesOnly;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.CryptoException;
import ghidra.util.task.TaskMonitor;

/**
 * Detects Apple Encrypted Archive (AEA) files.
 * <p>
 * Opening them is not supported yet: {@link #create(FSRLRoot, ByteProvider, FileSystemService,
 * TaskMonitor) create()} always fails, so the user is told the file is an encrypted archive
 * instead of being told no filesystem was found.
 * <p>
 * An AEA file starts with the magic "AEA1", a uint32 profile (low 24 bits: profile id), and a
 * uint32 length of the key/value metadata ("auth data") that follows.  Archives in Apple
 * firmware (ipsw) files use the symmetric encryption profile (1), and their metadata includes
 * a wrapped copy of the key and the url of the key needed to unwrap it.
 */
public class AEAFileSystemFactory
		implements GFileSystemFactoryByteProvider<AEAFileSystem>, GFileSystemProbeBytesOnly {

	private static final byte[] AEA_MAGIC = "AEA1".getBytes(StandardCharsets.US_ASCII);

	@Override
	public int getBytesRequired() {
		return AEA_MAGIC.length;
	}

	@Override
	public boolean probeStartBytes(FSRL containerFSRL, byte[] startBytes) {
		return startBytes.length >= AEA_MAGIC.length &&
			Arrays.equals(startBytes, 0, AEA_MAGIC.length, AEA_MAGIC, 0, AEA_MAGIC.length);
	}

	@Override
	public AEAFileSystem create(FSRLRoot targetFSRL, ByteProvider provider,
			FileSystemService fsService, TaskMonitor monitor)
			throws IOException, CancelledException {
		// TODO: obtain the archive's key, decrypt the payload into the file cache and return
		// new AEAFileSystem(targetFSRL, payloadProvider, payloadFilename, attrs)
		throw new CryptoException(
			"Unable to open %s: Apple Encrypted Archive (AEA) files are not supported yet"
					.formatted(provider.getFSRL().getName()));
	}
}
