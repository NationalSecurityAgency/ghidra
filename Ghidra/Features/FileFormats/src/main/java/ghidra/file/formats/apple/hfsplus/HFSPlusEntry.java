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
package ghidra.file.formats.apple.hfsplus;

import ghidra.file.formats.apple.decmpfs.Decmpfs.Header;

/// Metadata about a file or directory stored in the [HFSPlusFileSystem] index.
///
/// @param volume the [HFSPlusVolume] the file is in
/// @param record the file's or folder's [HFSPlusCatalogRecord] (for a hard link, the record
/// of the link's target), or null if the entry is a volume's root folder
/// @param linkRecord the [HFSPlusCatalogRecord] of the hard link, or null if the entry
/// isn't a hard link
/// @param decmpfsHeader [decmpfs header][Header] if the file is compressed, otherwise null
public record HFSPlusEntry(HFSPlusVolume volume, HFSPlusCatalogRecord record,
		HFSPlusCatalogRecord linkRecord, Header decmpfsHeader) {

	/// {@return true if this entry is a volume's root folder}
	public boolean isVolumeRoot() {
		return record == null;
	}

	/// {@return true if this entry is a hard link}
	public boolean isHardLink() {
		return linkRecord != null;
	}

	/// {@return true if the file's contents are stored compressed}
	public boolean isCompressed() {
		return decmpfsHeader != null;
	}
}
