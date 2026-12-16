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
package ghidra.app.util.bin.format.golang.rtti;

import java.io.IOException;

import ghidra.app.util.bin.*;
import ghidra.app.util.bin.format.golang.GoVer;
import ghidra.app.util.bin.format.golang.GoVerRange;
import ghidra.app.util.bin.format.golang.structmapping.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Endian;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.BigEndianDataConverter;
import ghidra.util.LittleEndianDataConverter;
import ghidra.util.task.TaskMonitor;

/**
 * A low-level structure embedded in Go binaries that contains useful bootstrapping information.
 * <p>
 * Introduced in Go 1.16.
 * <p>
 * The magic value in this struct has occasionally changed as different versions of Go have been
 * released, allowing a source of low-resolution information about the possible version of a Go
 * binary.
 */
@StructureMapping(structureName = GoPcHeader.GO_STRUCTURE_NAME)
public class GoPcHeader {
	public static final String GO_STRUCTURE_NAME = "runtime.pcHeader";
	private static final String RUNTIME_PCLNTAB_SYMBOLNAME = "runtime.pclntab";
	private static final String GOPCLNTAB_SECTION_NAME = "gopclntab";

	private static final int MIN_HEADER_SIZE = 16;
	private static final int GO_1_2_MAGIC = 0xfffffffb;
	private static final int GO_1_16_MAGIC = 0xfffffffa;
	private static final int GO_1_18_MAGIC = 0xfffffff0;
	private static final int GO_1_20_MAGIC = 0xfffffff1;
	private static final GoVerRange GO_1_2_MAGIC_RANGE = GoVerRange.parse("1.2.0-1.15");
	private static final GoVerRange GO_1_16_MAGIC_RANGE = GoVerRange.parse("1.16.0-1.17");
	private static final GoVerRange GO_1_18_MAGIC_RANGE = GoVerRange.parse("1.18.0-1.19");
	private static final GoVerRange GO_1_20_MAGIC_RANGE =
		GoVerRange.parse("1.20.0-" + GoRttiMapper.SUPPORTED_VERSIONS.end());

	/**
	 * Returns the {@link Address} (if present) of the Go pclntab section or symbol.
	 *  
	 * @param program {@link Program}
	 * @return {@link Address} of Go pclntab, or null if not present
	 */
	public static Address getPcHeaderAddress(Program program) {
		MemoryBlock pclntabBlock = GoRttiMapper.getGoSection(program, GOPCLNTAB_SECTION_NAME);
		if (pclntabBlock != null) {
			return pclntabBlock.getStart();
		}
		// PE binaries have a symbol instead of a named section
		Symbol pclntabSymbol = GoRttiMapper.getGoSymbol(program, RUNTIME_PCLNTAB_SYMBOLNAME);
		return pclntabSymbol != null ? pclntabSymbol.getAddress() : null;
	}

	/**
	 * {@return the version range that this header instance could be found in, or EMPTY if not found}
	 * @param program {@link Program}
	 * @param addr {@link Address} of the struct
	 */
	public static GoVerRange getPcHeaderVersionRange(Program program, Address addr) {
		if (addr != null) {
			try (ByteProvider provider = new MemoryByteProvider(program.getMemory(), addr, true)) {
				if (isPcHeader(provider)) {
					return readMagic(provider).range;
				}
				return getLayoutVersionRange(program, provider);
			}
			catch (IOException e) {
				// fall thru
			}
		}
		return GoVerRange.EMPTY;
	}

	private static GoVerRange getLayoutVersionRange(Program program, ByteProvider provider)
			throws IOException {
		int ptrSize = program.getDefaultPointerSize();
		if (!hasValidHeader(provider) || provider.readByte(7) != ptrSize) {
			return GoVerRange.EMPTY;
		}

		BinaryReader reader = new BinaryReader(provider, !program.getMemory().isBigEndian());
		if (hasValidOffsets(reader, ptrSize, 8 + 3 * ptrSize)) {
			return new GoVerRange(GO_1_18_MAGIC_RANGE.start(), GO_1_20_MAGIC_RANGE.end());
		}
		return hasValidOffsets(reader, ptrSize, 8 + 2 * ptrSize)
				? GO_1_16_MAGIC_RANGE
				: GoVerRange.EMPTY;
	}

	private static boolean hasValidOffsets(BinaryReader reader, int ptrSize, int start)
			throws IOException {
		int end = start + 5 * ptrSize;
		if (reader.length() < end) {
			return false;
		}
		long previous = end - 1;
		for (int pos = start; pos < end; pos += ptrSize) {
			long offset = reader.readUnsignedValue(pos, ptrSize);
			if (offset <= previous || offset >= reader.length()) {
				return false;
			}
			previous = offset;
		}
		long nfunc = reader.readUnsignedValue(8, ptrSize);
		long tableSize = reader.length() - previous;
		return nfunc > 0 && nfunc <= tableSize / (2 * Integer.BYTES);
	}

	/**
	 * Searches (possibly slowly) for a pclntab/pcHeader structure in the specified memory range,
	 * which is typically necessary in stripped PE binaries.
	 * 
	 * @param program {@link Program} 
	 * @param range memory range to search (typically .rdata or .noptrdata sections)
	 * @param monitor {@link TaskMonitor} that will let the user cancel
	 * @return {@link Address} of the found pcHeader structure, or null if not found
	 * @throws IOException if error reading
	 */
	public static Address findPcHeaderAddress(Program program, AddressRange range,
			TaskMonitor monitor) throws IOException {
		if (range == null || range.getLength() < MIN_HEADER_SIZE) {
			return null;
		}
		byte[] searchBytes = { 0, 0, 0, 0, 0, 0, 0, (byte) program.getDefaultPointerSize() };
		byte[] searchMask = { 0, 0, 0, 0, -1, -1, (byte) 0xf8, -1 };
		Memory memory = program.getMemory();
		Address fallback = null;
		Address start = range.getMinAddress();
		Address last = range.getMaxAddress().subtract(MIN_HEADER_SIZE - 1);
		Address pcHeaderAddr;
		while ((pcHeaderAddr =
			memory.findBytes(start, last, searchBytes, searchMask, true, monitor)) != null) {
			try (MemoryByteProvider bp =
				new MemoryByteProvider(memory, pcHeaderAddr, range.getMaxAddress())) {
				if (isPcHeader(bp)) {
					return pcHeaderAddr;
				}
				if (fallback == null && !getLayoutVersionRange(program, bp).isEmpty()) {
					fallback = pcHeaderAddr;
				}
			}
			start = pcHeaderAddr.next();
		}
		return TaskMonitor.dummyIfNull(monitor).isCancelled() ? null : fallback;
	}

	/**
	 * Returns true if there is a pclntab at the current position of the specified ByteProvider.
	 * 
	 * @param provider {@link ByteProvider}
	 * @return boolean true if the byte provider has the magic signature of a pclntab
	 * @throws IOException if error reading
	 */
	public static boolean isPcHeader(ByteProvider provider) throws IOException {
		return hasValidHeader(provider) && readMagic(provider) != null;
	}

	private static boolean hasValidHeader(ByteProvider provider) throws IOException {
		if (provider.length() < MIN_HEADER_SIZE) {
			return false;
		}
		byte[] header = provider.readBytes(0, 8);
		return header[4] == 0 && header[5] == 0 &&
			(header[6] == 1 || header[6] == 2 || header[6] == 4) &&
			(header[7] == 4 || header[7] == 8);
	}

	public static Structure createArtificialGoPcHeaderStructure(CategoryPath cp,
			DataTypeManager dtm) {
		// this manually creates a minimal struct that matches the header of a <=1.15 pclntab
		// section
		StructureDataType struct = new StructureDataType(cp, GO_STRUCTURE_NAME, 0, dtm);
		struct.setDescription(
			"Artificial structure created by Ghidra to represent the header of the pclntable");
		struct.setPackingEnabled(true);
		struct.add(AbstractIntegerDataType.getUnsignedDataType(4, null), "magic", null);
		struct.add(AbstractIntegerDataType.getUnsignedDataType(1, null), "pad1", null);
		struct.add(AbstractIntegerDataType.getUnsignedDataType(1, null), "pad2", null);
		struct.add(AbstractIntegerDataType.getUnsignedDataType(1, null), "minLC", null);
		struct.add(AbstractIntegerDataType.getUnsignedDataType(1, null), "ptrSize", null);

		return struct;
	}

	@ContextField
	private GoRttiMapper programContext;

	@ContextField
	private StructureContext<GoPcHeader> context;

	@FieldMapping
	@EOLComment("getGoVersion")
	private int magic;

	@FieldMapping
	private byte minLC;

	@FieldMapping
	private byte ptrSize;

	@FieldMapping(presentWhen = "1.18-1.25")
	@MarkupReference
	private long textStart;	// should be same as offset of ".text"

	@FieldMapping(presentWhen = "1.16+")
	@MarkupReference("getFuncnameAddress")
	private long funcnameOffset;

	@FieldMapping(presentWhen = "1.16+")
	@MarkupReference("getCuAddress")
	private long cuOffset;

	@FieldMapping(presentWhen = "1.16+")
	@MarkupReference("getFiletabAddress")
	private long filetabOffset;

	@FieldMapping(presentWhen = "1.16+")
	@MarkupReference("getPctabAddress")
	private long pctabOffset;

	@FieldMapping(presentWhen = "1.16+")
	@MarkupReference("getPclnAddress")
	private long pclnOffset;

	public GoVer getGoVersion() {
		return magicToVerRange(magic).start();
	}

	public GoVerRange getGoVersionRange() {
		return magicToVerRange(magic);
	}

	/**
	 * {@return true if this pcln structure contains a textStart value (only present >= 1.18)}
	 */
	public boolean hasTextStart() {
		return textStart != 0;
	}

	/**
	 * {@return the address of where the text area starts}
	 */
	public Address getTextStart() {
		return textStart != 0 ? programContext.getDataAddress(textStart) : null;
	}

	/**
	 * {@return address of the func name slice}
	 */
	public Address getFuncnameAddress() {
		return funcnameOffset != 0
				? programContext.getDataAddress(context.getStructureStart() + funcnameOffset)
				: null;
	}

	/**
	 * Returns address of the cu tab slice, used by the cuOffset field's markup annotation.
	 * @return address of the cu tab slice
	 */
	public Address getCuAddress() {
		return cuOffset != 0
				? programContext.getDataAddress(context.getStructureStart() + cuOffset)
				: null;
	}

	/**
	 * Returns the address of the filetab slice, used by the filetabOffset field's markup annotation
	 * @return address of the filetab slice
	 */
	public Address getFiletabAddress() {
		return filetabOffset != 0
				? programContext.getDataAddress(context.getStructureStart() + filetabOffset)
				: null;
	}

	/**
	 * Returns the address of the pctab slice, used by the pctabOffset field's markup annotation
	 * @return address of the pctab slice
	 */
	public Address getPctabAddress() {
		return pctabOffset != 0
				? programContext.getDataAddress(context.getStructureStart() + pctabOffset)
				: null;
	}

	/**
	 * Returns the address of the pcln slice, used by the pclnOffset field's markup annotation
	 * @return address of the pcln slice
	 */
	public Address getPclnAddress() {
		return pclnOffset != 0
				? programContext.getDataAddress(context.getStructureStart() + pclnOffset)
				: null;
	}

	/**
	 * {@return the min lc, used as the GoPcValueEvaluator's pcquantum}
	 */
	public byte getMinLC() {
		return minLC;
	}

	/**
	 * {@return the pointer size}
	 */
	public byte getPtrSize() {
		return ptrSize;
	}

	public int getMagic() {
		return magic;
	}

	//--------------------------------------------------------------------------------------------
	record GoVerEndian(GoVerRange range, Endian endian) {
		GoVerEndian(GoVerRange range, boolean isLittleEndian) {
			this(range, isLittleEndian ? Endian.LITTLE : Endian.BIG);
		}
	}

	private static GoVerEndian readMagic(ByteProvider provider) throws IOException {
		BinaryReader reader = new BinaryReader(provider, true);
		
		int magicInt = reader.readInt(LittleEndianDataConverter.INSTANCE, 0);
		GoVerRange rng = magicToVerRange(magicInt);
		if (!rng.isEmpty()) {
			return new GoVerEndian(rng, Endian.LITTLE);
		}
		magicInt = reader.readInt(BigEndianDataConverter.INSTANCE, 0);
		rng = magicToVerRange(magicInt);
		if (!rng.isEmpty()) {
			return new GoVerEndian(rng, Endian.BIG);
		}
		return null;
	}
	
	private static GoVerRange magicToVerRange(int magicInt) {
		return switch ( magicInt ) {
			case GO_1_2_MAGIC -> GO_1_2_MAGIC_RANGE;
			case GO_1_16_MAGIC -> GO_1_16_MAGIC_RANGE;
			case GO_1_18_MAGIC -> GO_1_18_MAGIC_RANGE;
			case GO_1_20_MAGIC -> GO_1_20_MAGIC_RANGE;
			default -> GoVerRange.EMPTY;
		};
		
	}

}
