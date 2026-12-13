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

import static ghidra.app.util.opinion.TtdIndexReader.*;
import static ghidra.app.util.opinion.TtdPageFileReader.*;

import java.io.*;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.LongUnaryOperator;

import org.jdom2.JDOMException;

import db.Transaction;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.TtdModuleMemoryReader.Summary;
import ghidra.app.util.opinion.TtdModuleRecordReader.ModuleLoad;
import ghidra.app.util.opinion.TtdProcessPacketReader.ModuleUnload;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.*;
import ghidra.program.util.DefaultLanguageService;
import ghidra.trace.database.DBTrace;
import ghidra.trace.model.Lifespan;
import ghidra.trace.model.Trace;
import ghidra.trace.model.memory.TraceMemoryFlag;
import ghidra.trace.model.memory.TraceMemoryRegion;
import ghidra.trace.model.modules.TraceModule;
import ghidra.trace.model.stack.TraceStackFrame;
import ghidra.trace.model.target.TraceObject;
import ghidra.trace.model.target.TraceObject.ConflictResolution;
import ghidra.trace.model.target.TraceObjectManager;
import ghidra.trace.model.target.path.KeyPath;
import ghidra.trace.model.target.schema.TraceObjectSchema;
import ghidra.trace.model.target.schema.TraceObjectSchema.SchemaName;
import ghidra.trace.model.target.schema.XmlSchemaContext;
import ghidra.trace.model.thread.TraceThread;
import ghidra.trace.model.time.TraceSnapshot;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Shared catalogue, schema, and recorded-context support for the TTD loader. */
enum TtdTraceMetadata {
	;
	private static final int CAPTURE_PREVIEW_BYTES = 64;

	private static final class CapturePageIndex {
		final List<Long> offsets = new ArrayList<>();
		final List<Long> addresses = new ArrayList<>();
		final List<Integer> lengths = new ArrayList<>();
		boolean hasShortPreview;

		void add(TtdProcessPacketReader.MemoryPacket packet) {
			offsets.add(packet.fileOffset());
			addresses.add(packet.address());
			lengths.add(packet.bytes().length);
		}
	}

	private static final String CTX_XML =
		"""
				<context>
				    <schema name='TtdRecording' canonical='yes'>
				        <interface name='Aggregate'/>
				        <attribute name='Streams' schema='TtdStreams'/>
				        <attribute name='Threads' schema='TtdThreads'/>
				        <attribute name='Memory' schema='TtdMemory'/>
				        <attribute name='MemoryTimeline' schema='STRING'/>
				        <attribute name='RecordedCaptures' schema='TtdRecordedCaptures'/>
				        <attribute name='Replay' schema='TtdReplay'/>
				        <attribute name='Modules' schema='TtdModuleContainer'/>
				        <attribute name='ModuleTimeline' schema='STRING'/>
				        <attribute name='ProcessStreamWalk' schema='STRING'/>
				        <attribute name='ReplayMode' schema='STRING'/>
				        <attribute name='MajorStateFilter' schema='STRING'/>
				        <attribute name='RecoveredMajorCount' schema='LONG'/>
				        <attribute name='RunFile' schema='STRING'/>
				        <attribute name='EmulatorUsed' schema='BOOL'/>
				        <attribute name='TimelineStatus' schema='STRING'/>
				        <attribute name='PageSize' schema='LONG'/>
				        <attribute name='IndexVersion' schema='INT'/>
				        <attribute name='IndexAvailable' schema='BOOL'/>
				        <attribute name='HasSerializedSchedule' schema='BOOL'/>
				        <attribute-alias from='SerializedSchedule' to='HasSerializedSchedule'/>
				    </schema>
				    <schema name='TtdThreads' canonical='yes'>
				        <element schema='TtdThread'/>
				    </schema>
				    <schema name='TtdThread'>
				        <interface name='Aggregate'/>
				        <interface name='Thread'/>
				        <attribute name='Stack' schema='TtdStack'/>
				        <attribute name='RecordedContext' schema='TtdRecordedThreadContext'/>
				        <attribute name='StreamId' schema='INT'/>
				        <attribute name='ProcessId' schema='LONG'/>
				        <attribute name='ThreadId' schema='LONG'/>
				        <attribute name='LifetimeKnown' schema='BOOL'/>
				        <attribute name='ContextSnap' schema='LONG'/>
				    </schema>
				    <schema name='TtdRecordedThreadContext' canonical='yes'>
				        <attribute name='PacketOffset' schema='LONG'/>
				        <attribute name='MajorCandidate' schema='LONG'/>
				        <attribute name='ContextSnap' schema='LONG'/>
				        <attribute name='PositionKnown' schema='BOOL'/>
				        <attribute name='RIP' schema='LONG'/>
				        <attribute name='RFLAGS' schema='LONG'/>
				    </schema>
				    <schema name='TtdStack' canonical='yes'>
				        <interface name='Aggregate'/>
				        <interface name='Stack'/>
				        <element schema='TtdFrame'/>
				    </schema>
				    <schema name='TtdFrame'>
				        <interface name='Aggregate'/>
				        <interface name='StackFrame'/>
				        <attribute name='Registers' schema='TtdRegisters'/>
				    </schema>
				    <schema name='TtdRegisters'>
				        <interface name='RegisterContainer'/>
				        <element schema='TtdRegister'/>
				    </schema>
				    <schema name='TtdRegister'>
				        <interface name='Register'/>
				    </schema>
				    <schema name='TtdMemory' canonical='yes'>
				        <interface name='Memory'/>
				        <element schema='TtdMemoryRegion'/>
				    </schema>
				    <schema name='TtdMemoryRegion'>
				        <interface name='MemoryRegion'/>
				        <attribute name='Base' schema='LONG'/>
				        <attribute name='Range' schema='RANGE'/>
				        <attribute-alias from='_range' to='Range'/>
				        <attribute name='_readable' schema='BOOL'/>
				        <attribute name='_writable' schema='BOOL'/>
				        <attribute name='_executable' schema='BOOL'/>
				        <attribute name='SourceModule' schema='STRING'/>
				        <attribute name='CapturedPages' schema='LONG'/>
				        <attribute name='PeHeaderMatches' schema='BOOL'/>
				        <attribute name='TimingKnown' schema='BOOL'/>
				        <attribute name='PermissionsKnown' schema='BOOL'/>
				    </schema>
				    <schema name='TtdRecordedCaptures' canonical='yes'>
				        <attribute name='Pages' schema='TtdCapturePages'/>
				        <attribute name='Previews' schema='TtdCapturePreviews'/>
				        <attribute name='WalkComplete' schema='BOOL'/>
				        <attribute name='Count' schema='LONG'/>
				        <attribute name='PreviewCount' schema='LONG'/>
				        <attribute name='PreviewLimit' schema='INT'/>
				        <attribute name='SourceFile' schema='STRING'/>
				        <attribute name='Description' schema='STRING'/>
				    </schema>
				    <schema name='TtdReplay' canonical='yes'>
				        <attribute name='EmulationGaps' schema='TtdEmulationGaps'/>
				        <attribute name='EmulationFailures' schema='TtdEmulationFailures'/>
				        <attribute name='MemoryOutputs' schema='TtdMemoryOutputs'/>
				        <attribute name='Instructions' schema='TtdRecordedInstructions'/>
				        <attribute name='HardCheckpoints' schema='TtdHardCheckpoints'/>
				        <attribute name='CounterUpdates' schema='TtdCounterUpdates'/>
				        <attribute name='SnapshotEncoding' schema='STRING'/>
				        <attribute name='Majors' schema='TtdReplayMajors'/>
				        <attribute name='EntryRuns' schema='TtdReplayEntryRuns'/>
				        <attribute name='MajorLimit' schema='INT'/>
				        <attribute name='IndexedMajors' schema='INT'/>
				        <attribute name='Truncated' schema='BOOL'/>
				        <attribute name='Description' schema='STRING'/>
				    </schema>
				    <schema name='TtdReplayMajors' canonical='yes'>
				        <element schema='TtdReplayMajor'/>
				    </schema>
				    <schema name='TtdReplayMajor'>
				        <attribute name='TimelineSuppressed' schema='BOOL'/>
				        <attribute name='CoreRegistersComplete' schema='BOOL'/>
				        <attribute name='SummaryVisible' schema='BOOL'/>
				        <attribute name='CounterComplete' schema='BOOL'/>
				        <attribute name='CounterStatus' schema='STRING'/>
				        <attribute name='CounterProgress' schema='LONG'/>
				        <attribute name='CounterNextMajor' schema='LONG'/>
				        <attribute name='CounterStopOffset' schema='LONG'/>
				        <attribute name='Snapshot' schema='LONG'/>
				        <attribute name='StateStatus' schema='STRING'/>
				        <attribute name='BoundaryRule' schema='STRING'/>
				        <attribute name='RegisterNames' schema='STRING'/>
				        <attribute name='RegisterValues' schema='LONG_ARR'/>
				        <attribute name='RegisterPacketOffset' schema='LONG'/>
				        <attribute name='RegisterProvenance' schema='STRING'/>
				        <attribute name='StateDetail' schema='STRING'/>
				        <attribute name='ThreadIdGuess' schema='LONG'/>
				        <attribute name='Major' schema='LONG'/>
				        <attribute name='MarkerOffsets' schema='LONG_ARR'/>
				        <attribute name='StreamIds' schema='INT_ARR'/>
				        <attribute name='OwnerStreamGuess' schema='INT'/>
				        <attribute name='OwnerKnown' schema='BOOL'/>
				        <attribute name='MinorZeroAssumed' schema='BOOL'/>
				        <attribute name='MinorCountKnown' schema='BOOL'/>
				    </schema>
				    <schema name='TtdReplayEntryRuns' canonical='yes'>
				        <element schema='TtdReplayEntryRun'/>
				    </schema>
				    <schema name='TtdCounterUpdates' canonical='yes'>
				        <element schema='TtdCounterUpdate'/>
				    </schema>
				    <schema name='TtdCounterUpdate'>
				        <attribute name='TimelineSuppressed' schema='BOOL'/>
				        <attribute name='XMM2' schema='BYTE_ARR'/>
				        <attribute name='XMM3' schema='BYTE_ARR'/>
				        <attribute name='XMM4' schema='BYTE_ARR'/>
				        <attribute name='XMM5' schema='BYTE_ARR'/>
				        <attribute name='XMM6' schema='BYTE_ARR'/>
				        <attribute name='XMM7' schema='BYTE_ARR'/>
				        <attribute name='XMM9' schema='BYTE_ARR'/>
				        <attribute name='DataEncoding' schema='STRING'/>
				        <attribute name='TimestampBasePacketOffset' schema='LONG'/>
				        <attribute name='XMM0' schema='BYTE_ARR'/>
				        <attribute name='XMM1' schema='BYTE_ARR'/>
				        <attribute name='Major' schema='LONG'/>
				        <attribute name='Minor' schema='LONG'/>
				        <attribute name='StreamId' schema='INT'/>
				        <attribute name='PacketOffsets' schema='LONG_ARR'/>
				        <attribute name='RegisterNames' schema='STRING'/>
				        <attribute name='RegisterValues' schema='LONG_ARR'/>
				        <attribute name='Snapshot' schema='LONG'/>
				        <attribute name='StateInstalled' schema='BOOL'/>
				        <attribute name='StateProvenance' schema='STRING'/>
				        <attribute name='Status' schema='STRING'/>
				        <attribute name='PositionKnown' schema='BOOL'/>
				    </schema>
				    <schema name='TtdReplayEntryRun'>
				        <attribute name='PersistentFromMajor' schema='LONG'/>
				        <attribute name='IntervalComplete' schema='BOOL'/>
				        <attribute name='SpecialInstructionOffsets' schema='LONG_ARR'/>
				        <attribute name='SpecialResultOffsets' schema='LONG_ARR'/>
				        <attribute name='SpecialMinors' schema='INT_ARR'/>
				        <attribute name='SpecialKinds' schema='STRING'/>
				        <attribute name='StepPCs' schema='LONG_ARR'/>
				        <attribute name='StepSnapshots' schema='LONG_ARR'/>
				        <attribute name='StateProvenance' schema='STRING'/>
				        <attribute name='LockMarkerCount' schema='INT'/>
				        <attribute name='LockElideMinors' schema='LONG_ARR'/>
				        <attribute name='EmulationFailureCount' schema='INT'/>
				        <attribute name='InputPolicy' schema='STRING'/>
				        <attribute name='CounterInputOffsets' schema='LONG_ARR'/>
				        <attribute name='CounterInputMinors' schema='LONG_ARR'/>
				        <attribute name='CounterInputTypes' schema='INT_ARR'/>
				        <attribute name='CounterInputAddresses' schema='LONG_ARR'/>
				        <attribute name='StopPacketOffset' schema='LONG'/>
				        <attribute name='StackLineOffset' schema='LONG'/>
				        <attribute name='CodeLineCount' schema='INT'/>
				        <attribute name='StepLimit' schema='INT'/>
				        <attribute name='StopDetail' schema='STRING'/>
				        <attribute name='NextPC' schema='LONG'/>
				        <attribute name='MissingAddress' schema='LONG'/>
				        <attribute name='StateInstalled' schema='BOOL'/>
				        <attribute name='StreamId' schema='INT'/>
				        <attribute name='InitialMajor' schema='LONG'/>
				        <attribute name='SelectedMajor' schema='LONG'/>
				        <attribute name='SelectedMarkerOffset' schema='LONG'/>
				        <attribute name='StepCount' schema='INT'/>
				        <attribute name='StopReason' schema='STRING'/>
				        <attribute name='EntryPacketOffset' schema='LONG'/>
				    </schema>
				    <schema name='TtdHardCheckpoints' canonical='yes'>
				        <element schema='TtdHardCheckpoint'/>
				    </schema>
				    <schema name='TtdMemoryOutputs' canonical='yes'>
				        <element schema='TtdMemoryOutput'/>
				    </schema>
				    <schema name='TtdMemoryOutput'>
				        <attribute name='TimelineSuppressed' schema='BOOL'/>
				        <attribute name='Snapshot' schema='LONG'/>
				        <attribute name='Major' schema='LONG'/>
				        <attribute name='Minor' schema='LONG'/>
				        <attribute name='PacketOffset' schema='LONG'/>
				        <attribute name='InstructionPacketOffset' schema='LONG'/>
				        <attribute name='Address' schema='LONG'/>
				        <attribute name='Bytes' schema='BYTE_ARR'/>
				        <attribute name='PositionKnown' schema='BOOL'/>
				    </schema>
				    <schema name='TtdRecordedInstructions' canonical='yes'>
				        <element schema='TtdRecordedInstruction'/>
				    </schema>
				    <schema name='TtdRecordedInstruction'>
				        <attribute name='TimelineSuppressed' schema='BOOL'/>
				        <attribute name='Snapshot' schema='LONG'/>
				        <attribute name='Major' schema='LONG'/>
				        <attribute name='Minor' schema='LONG'/>
				        <attribute name='PC' schema='LONG'/>
				        <attribute name='Bytes' schema='BYTE_ARR'/>
				        <attribute name='Disassembly' schema='STRING'/>
				        <attribute name='FlowType' schema='STRING'/>
				        <attribute name='CodePacketOffsets' schema='LONG_ARR'/>
				        <attribute name='PositionKnown' schema='BOOL'/>
				    </schema>
				    <schema name='TtdHardCheckpoint'>
				        <attribute name='TimelineSuppressed' schema='BOOL'/>
				        <attribute name='XMM2' schema='BYTE_ARR'/>
				        <attribute name='XMM3' schema='BYTE_ARR'/>
				        <attribute name='XMM4' schema='BYTE_ARR'/>
				        <attribute name='XMM5' schema='BYTE_ARR'/>
				        <attribute name='XMM6' schema='BYTE_ARR'/>
				        <attribute name='XMM7' schema='BYTE_ARR'/>
				        <attribute name='XMM9' schema='BYTE_ARR'/>
				        <attribute name='SourceMajor' schema='LONG'/>
				        <attribute name='SourceMinor' schema='LONG'/>
				        <attribute name='HardMajor' schema='LONG'/>
				        <attribute name='ResumeMajor' schema='LONG'/>
				        <attribute name='StreamId' schema='INT'/>
				        <attribute name='RegisterPacketOffset' schema='LONG'/>
				        <attribute name='HardMarkerOffset' schema='LONG'/>
				        <attribute name='ResumeMarkerOffset' schema='LONG'/>
				        <attribute name='RegisterNames' schema='STRING'/>
				        <attribute name='RegisterValues' schema='LONG_ARR'/>
				        <attribute name='XMM0' schema='BYTE_ARR'/>
				        <attribute name='XMM1' schema='BYTE_ARR'/>
				        <attribute name='Snapshot' schema='LONG'/>
				        <attribute name='StateInstalled' schema='BOOL'/>
				        <attribute name='StateProvenance' schema='STRING'/>
				        <attribute name='Status' schema='STRING'/>
				        <attribute name='PositionKnown' schema='BOOL'/>
				    </schema>
				    <schema name='TtdCapturePages' canonical='yes'>
				        <element schema='TtdCapturePage'/>
				    </schema>
				    <schema name='TtdCapturePage'>
				        <attribute name='FilePageIndex' schema='LONG'/>
				        <attribute name='Count' schema='INT'/>
				        <attribute name='PacketOffsets' schema='LONG_ARR'/>
				        <attribute name='GuestAddresses' schema='LONG_ARR'/>
				        <attribute name='Lengths' schema='INT_ARR'/>
				    </schema>
				    <schema name='TtdCapturePreviews' canonical='yes'>
				        <element schema='TtdRecordedCapture'/>
				    </schema>
				    <schema name='TtdRecordedCapture'>
				        <attribute name='PacketOffset' schema='LONG'/>
				        <attribute name='Address' schema='ADDRESS'/>
				        <attribute name='Length' schema='INT'/>
				        <attribute name='Preview' schema='BYTE_ARR'/>
				        <attribute name='FullBytesInPreview' schema='BOOL'/>
				        <attribute name='ReplayTimeKnown' schema='BOOL'/>
				    </schema>
				    <schema name='TtdModuleContainer' canonical='yes'>
				        <element schema='TtdModule'/>
				    </schema>
				    <schema name='TtdEmulationFailures' canonical='yes'>
				        <element schema='TtdEmulationFailure'/>
				    </schema>
				    <schema name='TtdEmulationGaps' canonical='yes'>
				        <element schema='TtdEmulationGap'/>
				    </schema>
				    <schema name='TtdEmulationGap'>
				        <attribute name='RecordedMemorySnapshotsRetained' schema='INT'/>
				        <attribute name='StreamId' schema='INT'/>
				        <attribute name='StartMajor' schema='LONG'/>
				        <attribute name='StartMinor' schema='INT'/>
				        <attribute name='FailurePC' schema='LONG'/>
				        <attribute name='Reason' schema='STRING'/>
				        <attribute name='Detail' schema='STRING'/>
				        <attribute name='ResumeFound' schema='BOOL'/>
				        <attribute name='ResumeSnapshot' schema='LONG'/>
				        <attribute name='ResumeMajor' schema='LONG'/>
				        <attribute name='ResumeMinor' schema='LONG'/>
				        <attribute name='MissedTicksKnown' schema='BOOL'/>
				        <attribute name='MissedMinorTicks' schema='LONG'/>
				        <attribute name='CountedMissingTicks' schema='LONG'/>
				        <attribute name='CountStatus' schema='STRING'/>
				        <attribute name='SuppressedSnapshots' schema='INT'/>
				    </schema>
				    <schema name='TtdEmulationFailure'>
				        <attribute name='Major' schema='LONG'/>
				        <attribute name='Minor' schema='INT'/>
				        <attribute name='StreamId' schema='INT'/>
				        <attribute name='PC' schema='LONG'/>
				        <attribute name='Action' schema='STRING'/>
				        <attribute name='Detail' schema='STRING'/>
				    </schema>
				    <schema name='TtdModule'>
				        <interface name='Module'/>
				        <attribute name='Name' schema='STRING'/>
				        <attribute-alias from='_module_name' to='Name'/>
				        <attribute name='Range' schema='RANGE'/>
				        <attribute-alias from='_range' to='Range'/>
				        <attribute name='SourcePath' schema='STRING'/>
				        <attribute name='LoadSequence' schema='LONG'/>
				        <attribute name='RecordOffset' schema='LONG'/>
				        <attribute name='PacketOffset' schema='LONG'/>
				        <attribute name='Checksum' schema='LONG'/>
				        <attribute name='Timestamp' schema='LONG'/>
				        <attribute name='AuxiliaryId' schema='LONG'/>
				        <attribute name='LifetimeKnown' schema='BOOL'/>
				        <attribute name='CapturedPages' schema='LONG'/>
				        <attribute name='UniqueCapturedPages' schema='LONG'/>
				        <attribute name='CapturedBaseOffset' schema='LONG'/>
				        <attribute name='PeHeaderMatches' schema='BOOL'/>
				        <attribute name='UnloadPosition' schema='STRING'/>
				        <attribute name='UnloadMajor' schema='LONG'/>
				        <attribute name='UnloadPacketOffset' schema='LONG'/>
				        <attribute name='UnloadAuxiliaryId' schema='LONG'/>
				        <attribute name='UnloadSynthetic' schema='BOOL'/>
				    </schema>
				    <schema name='TtdStreams' canonical='yes'>
				        <element schema='TtdStream'/>
				    </schema>
				    <schema name='TtdStream'>
				        <attribute name='Id' schema='INT'/>
				        <attribute name='PageCount' schema='LONG'/>
				        <attribute name='PacketCount' schema='LONG'/>
				        <attribute name='Pages' schema='TtdPages'/>
				    </schema>
				    <schema name='TtdPages' canonical='yes'>
				        <element schema='TtdPage'/>
				    </schema>
				    <schema name='TtdPage'>
				        <attribute name='IndexInStream' schema='LONG'/>
				        <attribute name='IndexInFile' schema='LONG'/>
				        <attribute name='NextIndexInFile' schema='LONG'/>
				        <attribute name='PacketCount' schema='LONG'/>
				        <attribute name='UsedBytes' schema='LONG'/>
				        <attribute name='FileOffset' schema='LONG'/>
				    </schema>
				</context>
				""";
	static final TraceObjectSchema ROOT_SCHEMA;
	static {
		try {
			ROOT_SCHEMA = XmlSchemaContext.deserialize(CTX_XML)
					.getSchema(new SchemaName("TtdRecording"));
		}
		catch (JDOMException e) {
			throw new AssertionError(e);
		}
	}

	record Recording(File run, File index) {}

	/** Find the paired .run/.idx files selected through either member. */
	static Recording findRecording(ByteProvider provider) {
		File selected = provider.getFile();
		if (selected == null || !selected.isFile()) {
			return null;
		}
		String name = selected.getName();
		if (name.length() < 5) {
			return null;
		}
		String suffix = name.substring(name.length() - 4).toLowerCase(Locale.ROOT);
		if (!suffix.equals(".run") && !suffix.equals(".idx")) {
			return null;
		}
		File parent = selected.getParentFile();
		if (parent == null) {
			return null;
		}
		String base = name.substring(0, name.length() - 4);
		File run = suffix.equals(".run") ? selected : new File(parent, base + ".run");
		File index = suffix.equals(".idx") ? selected : new File(parent, base + ".idx");
		if (!run.isFile() || !index.isFile()) {
			return null;
		}
		try {
			if (!hasMagic(run, RUN_MAGIC) || !hasMagic(index, INDEX_MAGIC) ||
				!hasSupportedIndexHeader(index)) {
				return null;
			}
			if (!Arrays.equals(readBytes(run, RUN_ID_OFFSET, 16),
				readBytes(index, INDEX_RUN_ID_OFFSET, 16))) {
				return null;
			}
			if (!hasSupportedRunHeader(run)) {
				return null;
			}
			// A plausible first page is not enough: subsequent pages must form complete streams.
			try (TtdPageFileReader reader = new TtdPageFileReader(run)) {
				if (reader.readStreams().isEmpty()) {
					return null;
				}
			}
			return new Recording(run, index);
		}
		catch (IOException e) {
			return null;
		}
	}

	/**
	 * Validate the part of the .run page-file layout confirmed against TTDReplay.dll's reader.
	 * The first page contains the file header; subsequent pages begin with the Page marker.
	 */
	static boolean hasSupportedRunHeader(File run) throws IOException {
		byte[] header = readBytes(run, 0, RUN_HEADER_SIZE);
		int shift = Byte.toUnsignedInt(header[RUN_PAGE_SHIFT_OFFSET]);
		if (Byte.toUnsignedInt(header[RUN_FILE_TYPE_OFFSET]) != 1 ||
			Byte.toUnsignedInt(header[RUN_REVISION_OFFSET]) != 0 ||
			shift < MIN_PAGE_SHIFT || shift > MAX_PAGE_SHIFT) {
			return false;
		}
		long pageSize = 1L << shift;
		int openInfoSize = Short.toUnsignedInt(ByteBuffer.wrap(header)
				.order(ByteOrder.LITTLE_ENDIAN)
				.getShort(RUN_OPEN_INFO_SIZE_OFFSET));
		if (pageSize <= RUN_HEADER_SIZE + openInfoSize || run.length() < pageSize * 2 ||
			run.length() % pageSize != 0) {
			return false;
		}
		byte[] firstPage = readBytes(run, pageSize, PAGE_HEADER_SIZE);
		if (!"Page".equals(new String(firstPage, 0, 4, StandardCharsets.US_ASCII))) {
			return false;
		}
		ByteBuffer page = ByteBuffer.wrap(firstPage).order(ByteOrder.LITTLE_ENDIAN);
		int streamId = page.getInt(4);
		long inFile = Integer.toUnsignedLong(page.getInt(12));
		long used = Integer.toUnsignedLong(page.getInt(24));
		return streamId > 0 && inFile == 1 && used <= pageSize - PAGE_HEADER_SIZE;
	}

	private static boolean hasSupportedIndexHeader(File index) throws IOException {
		byte[] header = readBytes(index, 0, INDEX_HEADER_SIZE);
		ByteBuffer data = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
		// Both version 12 (cmd01) and version 13 (notepad01) occur in the supplied samples.
		// Keep the format check; do not infer replay semantics from the index version.
		int version = data.getInt(0x10);
		return (version == 12 || version == 13) && data.getInt(0x14) == 1;
	}

	private static boolean hasMagic(File file, String magic) throws IOException {
		return magic.equals(new String(readBytes(file, 0, magic.length()),
			StandardCharsets.US_ASCII));
	}

	private static byte[] readBytes(File file, long offset, int size) throws IOException {
		if (file.length() < offset + size) {
			throw new IOException("Truncated TTD recording file: " + file);
		}
		byte[] bytes = new byte[size];
		try (RandomAccessFile input = new RandomAccessFile(file, "r")) {
			input.seek(offset);
			input.readFully(bytes);
		}
		return bytes;
	}

	static void importRecordedThreadContexts(Trace trace,
			List<TtdThreadContextReader.ThreadContext> contexts, TaskMonitor monitor)
			throws Exception {
		importRecordedThreadContexts(trace, contexts, monitor, false);
	}

	static void importRecordedThreadContexts(Trace trace,
			List<TtdThreadContextReader.ThreadContext> contexts, TaskMonitor monitor,
			boolean majorIndexed) throws Exception {
		importRecordedThreadContexts(trace, contexts, monitor,
			majorIndexed ? LongUnaryOperator.identity() : null);
	}

	static void importRecordedThreadContexts(Trace trace,
			List<TtdThreadContextReader.ThreadContext> contexts, TaskMonitor monitor,
			LongUnaryOperator majorToSnap) throws Exception {
		if (contexts.isEmpty()) {
			return;
		}
		List<TtdThreadContextReader.ThreadContext> ordered = new ArrayList<>(contexts);
		ordered.sort(
			Comparator.comparingLong(TtdThreadContextReader.ThreadContext::majorCandidate));
		try (Transaction tx = trace.openTransaction("Import recorded TTD thread contexts")) {
			for (TtdThreadContextReader.ThreadContext context : ordered) {
				monitor.checkCancelled();
				importRecordedContext(trace, context, majorToSnap);
			}
		}
	}

	private static void importRecordedContext(Trace trace,
			TtdThreadContextReader.ThreadContext context, LongUnaryOperator majorToSnap)
			throws Exception {
		String path = "Threads[stream-" + context.streamId() + "]";
		TraceThread thread = trace.getThreadManager()
				.getThreadsByPath(path)
				.stream()
				.findFirst()
				.orElse(null);
		if (thread == null) {
			throw new IOException("Recorded TTD context has no thread: " + path);
		}
		var recorded = createRecordedContext(trace.getObjectManager(), context, path);
		var snapshot = createContextSnapshot(trace, context, majorToSnap);
		long snap = snapshot.getKey();
		recorded.setValue(Lifespan.ALL, "ContextSnap", snap);
		recorded.setValue(Lifespan.ALL, "PositionKnown", false);
		if (majorToSnap == null) {
			snapshot.setEventThread(thread);
		}
		thread.getObject().setValue(Lifespan.ALL, "ContextSnap", snap);
		installContextRegisters(trace, context, thread, snap);
	}

	private static TraceObject createRecordedContext(TraceObjectManager objects,
			TtdThreadContextReader.ThreadContext context, String path) {
		TraceObject recorded =
			objects.createObject(KeyPath.parse(path + ".RecordedContext"));
		recorded.insert(Lifespan.ALL, ConflictResolution.DENY);
		recorded.setValue(Lifespan.ALL, "PacketOffset", context.packetOffset());
		recorded.setValue(Lifespan.ALL, "MajorCandidate", context.majorCandidate());
		for (Map.Entry<String, Long> entry : context.registers().entrySet()) {
			recorded.setValue(Lifespan.ALL, entry.getKey(), entry.getValue());
		}
		return recorded;
	}

	private static TraceSnapshot createContextSnapshot(Trace trace,
			TtdThreadContextReader.ThreadContext context, LongUnaryOperator majorToSnap) {
		return majorToSnap != null
				? trace.getTimeManager()
						.getSnapshot(majorToSnap.applyAsLong(context.majorCandidate()),
							true)
				: trace.getTimeManager()
						.createSnapshot(
							"RECORDED entry context: stream " + context.streamId() +
								" (major candidate " +
								Long.toHexString(context.majorCandidate()) +
								"; not a scheduled replay position)");
	}

	private static void installContextRegisters(Trace trace,
			TtdThreadContextReader.ThreadContext context, TraceThread thread, long snap)
			throws Exception {
		var objects = trace.getObjectManager();
		var language = trace.getBaseLanguage();
		var space = trace.getBaseAddressFactory().getDefaultAddressSpace();
		long rip = context.registers().get("RIP");
		TraceStackFrame frame = trace.getStackManager()
				.getStack(thread, snap, true)
				.getFrame(snap, 0, true);
		frame.setProgramCounter(Lifespan.at(snap), space.getAddress(rip));
		var registers = trace.getMemoryManager().getMemoryRegisterSpace(frame, true);
		if (registers == null) {
			objects.createObject(frame.getObject().getCanonicalPath().extend("Registers"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			registers = trace.getMemoryManager().getMemoryRegisterSpace(frame, true);
		}
		for (Map.Entry<String, Long> entry : context.registers().entrySet()) {
			String name = entry.getKey().equals("RFLAGS") ? "rflags" : entry.getKey();
			Register reg = language.getRegister(name);
			if (reg != null) {
				registers.setValue(snap, new RegisterValue(reg,
					new BigInteger(Long.toUnsignedString(entry.getValue()))));
			}
		}
		long flags = context.registers().get("RFLAGS");
		for (Map.Entry<String, Integer> flag : TtdThreadContextReader.FLAG_BITS
				.entrySet()) {
			Register reg = language.getRegister(flag.getKey());
			if (reg != null) {
				registers.setValue(snap, new RegisterValue(reg,
					BigInteger.valueOf((flags >>> flag.getValue()) & 1)));
			}
		}
	}

	/** The snapshot represents metadata visibility only; no replay position is decoded. */
	static Trace importStreamInformation(File run, File index, String name, Object consumer,
			TaskMonitor monitor) throws IOException, CancelledException, LoadException {
		return new CatalogueImporter(run, index, name, consumer, monitor).load();
	}

	/** Imports untimed evidence before execution snapshots are created. */
	private static final class CatalogueImporter {
		private final File run;
		private final File index;
		private final String name;
		private final Object consumer;
		private final TaskMonitor monitor;
		private final Map<Long, TtdProcessPacketReader.ModulePacket> framedModules =
			new HashMap<>();
		private final Map<ModuleLoad, ModuleUnload> matchedUnloads =
			new HashMap<>();
		private final Map<ModuleLoad, Summary> moduleMemory =
			new HashMap<>();
		private final Map<Long, CapturePageIndex> capturePages = new LinkedHashMap<>();
		private final List<TtdProcessPacketReader.MemoryPacket> previews = new ArrayList<>();
		private List<TtdPageFileReader.Stream> streams;
		private List<TtdPageFileReader.ThreadStream> threadStreams;
		private List<TtdModuleRecordReader.ModuleLoad> moduleLoads;
		private TtdProcessPacketReader.WalkResult processWalk;
		private String processWalkStatus =
			"No validated module-load anchor; process-stream prologue and " +
				"lifecycle events are not decoded.";
		private long pageSize;
		private long captureCount;
		private int indexVersion;
		private boolean hasSchedule;
		private Trace trace;
		private TraceObjectManager objects;
		private AddressSpace addressSpace;

		CatalogueImporter(File run, File index, String name, Object consumer, TaskMonitor monitor) {
			this.run = run;
			this.index = index;
			this.name = name;
			this.consumer = consumer;
			this.monitor = monitor;
		}

		Trace load() throws IOException, CancelledException, LoadException {
			readInputs();
			trace = new DBTrace(name, getLanguage().getDefaultCompilerSpec(), consumer);
			try (Transaction tx = trace.openTransaction("Import TTD stream information: " + name)) {
				objects = trace.getObjectManager();
				addressSpace = trace.getBaseAddressFactory().getDefaultAddressSpace();
				initializeCatalogue();
				importCaptures();
				importModules();
				importThreads();
				importStreams();
			}
			catch (Exception e) {
				trace.release(consumer);
				if (e instanceof CancelledException cancelled) {
					throw cancelled;
				}
				throw new LoadException(
					"Could not import TTD stream information: " + e.getMessage(), e);
			}
			return trace;
		}

		private void readInputs() throws IOException, CancelledException {
			moduleLoads = TtdModuleRecordReader.read(run, monitor);
			readProcessWalk();
			matchModuleEvents();
			for (var memory : TtdModuleMemoryReader.read(run, moduleLoads, monitor)) {
				moduleMemory.put(memory.module(), memory);
			}
			try (TtdPageFileReader reader = new TtdPageFileReader(run)) {
				pageSize = reader.pageSize();
				streams = reader.readStreams();
				threadStreams = reader.readThreadStreams(streams);
			}
			indexVersion = index == null ? 0
					: ByteBuffer.wrap(readBytes(index, 0x10, 4))
							.order(ByteOrder.LITTLE_ENDIAN)
							.getInt();
			hasSchedule = index != null && TtdIndexReader.hasSerializedSchedule(index);
		}

		private void readProcessWalk() throws CancelledException {
			if (!moduleLoads.isEmpty()) {
				try {
					processWalk = TtdProcessPacketReader.read(run, moduleLoads, monitor);
					processWalkStatus = "Walked process stream from first module packet: " +
						processWalk.modules().size() + " framed module loads; " +
						processWalk.moduleUnloads().size() + " framed module unloads. " +
						"No separate thread lifecycle packet in walked suffix. " +
						"First-page prologue unparsed; " +
						"lifetimes remain unknown.";
				}
				catch (IOException e) {
					// Later format revisions may contain an unsupported lifecycle packet. Preserve
					// the existing catalogue, but never claim a complete walk or infer an unload.
					processWalkStatus = "Process-stream walk incomplete: " + e.getMessage();
				}
			}
		}

		private void matchModuleEvents() {
			if (processWalk != null) {
				for (TtdProcessPacketReader.ModulePacket packet : processWalk.modules()) {
					framedModules.put(packet.fileOffset(), packet);
				}
			}
			if (processWalk != null) {
				for (TtdProcessPacketReader.ModuleUnload unload : processWalk.moduleUnloads()) {
					List<TtdModuleRecordReader.ModuleLoad> candidates = moduleLoads.stream()
							.filter(load -> load.base() == unload.base() &&
								load.major() < unload.major() && !matchedUnloads.containsKey(load))
							.toList();
					if (candidates.size() == 1) {
						matchedUnloads.put(candidates.get(0), unload);
					}
				}
				processWalkStatus += " " + matchedUnloads.size() + " unloads uniquely matched " +
					"to earlier module loads by base.";
			}
		}

		private Language getLanguage() throws LoadException {
			try {
				return DefaultLanguageService.getLanguageService()
						.getLanguage(new LanguageID("x86:LE:64:default"));
			}
			catch (Exception e) {
				throw new LoadException("Ghidra x86-64 language is not installed", e);
			}
		}

		private void initializeCatalogue() {
			trace.getTimeManager()
					.createSnapshot(
						"CATALOGUE: TTD stream metadata (not a replay position)");
			objects.createRootObject(ROOT_SCHEMA);
			TraceObject root = objects.getRootObject();
			root.setValue(Lifespan.ALL, "PageSize", pageSize);
			root.setValue(Lifespan.ALL, "IndexVersion", indexVersion);
			root.setValue(Lifespan.ALL, "IndexAvailable", index != null);
			root.setValue(Lifespan.ALL, "HasSerializedSchedule", hasSchedule);
			root.setValue(Lifespan.ALL, "ProcessStreamWalk", processWalkStatus);
			root.setValue(Lifespan.ALL, "ReplayMode", "RECORDED_EVIDENCE_ONLY");
			root.setValue(Lifespan.ALL, "EmulatorUsed", false);
			root.setValue(Lifespan.ALL, "TimelineStatus",
				"Snapshots contain catalogue metadata and recorded entry contexts only; " +
					"their order is NOT TTD execution order. No guest instructions are replayed " +
					"or emulated by the loader. Entry majors are candidates. Recorded module " +
					"load/unload majors determine module visibility.");
			objects.createObject(KeyPath.parse("Streams"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			objects.createObject(KeyPath.parse("Threads"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			initializeModuleCatalogue();
		}

		private void initializeModuleCatalogue() {
			objects.getRootObject()
					.setValue(Lifespan.ALL, "ModuleTimeline",
						"Module visibility begins at each recorded load major and ends before a " +
							"uniquely matched recorded unload major. An absent unload leaves the " +
							"module visible with an unknown end; no synthetic unload is created.");
			objects.createObject(KeyPath.parse("Modules"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			objects.getRootObject()
					.setValue(Lifespan.ALL, "MemoryTimeline",
						"Module ranges are cross-checked against lm and captured PE pages. " +
							"Range permissions and memory-capture replay times are not decoded. " +
							"Untimed process 0x11 captures are catalogued separately " +
							"as evidence; " +
							"they are not replay memory at any snapshot.");
			objects.createObject(KeyPath.parse("Memory"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
		}

		private void importCaptures() throws IOException, CancelledException {
			TraceObject captures = objects.createObject(KeyPath.parse("RecordedCaptures"));
			captures.insert(Lifespan.ALL, ConflictResolution.DENY);
			captures.setValue(Lifespan.ALL, "WalkComplete", processWalk != null);
			captures.setValue(Lifespan.ALL, "PreviewLimit", CAPTURE_PREVIEW_BYTES);
			captures.setValue(Lifespan.ALL, "SourceFile", run.getAbsolutePath());
			captures.setValue(Lifespan.ALL, "Description",
				"Evidence only; no replay times. Each page has aligned offset/address/length " +
					"arrays for all captures. Previews are selected examples, " +
					"not the full index. " +
					"Read full bytes by exact packet offset from the original .run file.");
			objects.createObject(KeyPath.parse("RecordedCaptures.Pages"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			objects.createObject(KeyPath.parse("RecordedCaptures.Previews"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			readCaptureIndex();
			importCapturePages();
			importCapturePreviews();
			captures.setValue(Lifespan.ALL, "Count", captureCount);
			captures.setValue(Lifespan.ALL, "PreviewCount", (long) previews.size());
		}

		private void readCaptureIndex() throws IOException, CancelledException {
			if (processWalk != null) {
				TtdProcessPacketReader.forEachMemoryPacket(run, moduleLoads, packet -> {
					long filePage = packet.fileOffset() / pageSize;
					CapturePageIndex page = capturePages.computeIfAbsent(filePage,
						ignored -> new CapturePageIndex());
					boolean first = page.offsets.isEmpty();
					page.add(packet);
					boolean shortCapture = packet.bytes().length <= CAPTURE_PREVIEW_BYTES;
					if (first || (shortCapture && !page.hasShortPreview)) {
						previews.add(packet);
					}
					page.hasShortPreview |= shortCapture;
					captureCount++;
				}, monitor);
				if (captureCount != processWalk.packetTypes()
						.getOrDefault(TtdExecutionPacketReader.TYPE_MEMORY_CAPTURE, 0L)) {
					throw new IOException(
						"TTD process capture catalogue count disagrees with walk");
				}
			}
		}

		private void importCapturePages() throws CancelledException {
			for (Map.Entry<Long, CapturePageIndex> entry : capturePages.entrySet()) {
				monitor.checkCancelled();
				CapturePageIndex page = entry.getValue();
				TraceObject indexedPage = objects.createObject(KeyPath.parse(
					"RecordedCaptures.Pages[" + Long.toHexString(entry.getKey()) + "]"));
				indexedPage.insert(Lifespan.ALL, ConflictResolution.DENY);
				indexedPage.setValue(Lifespan.ALL, "FilePageIndex", entry.getKey());
				indexedPage.setValue(Lifespan.ALL, "Count", page.offsets.size());
				indexedPage.setValue(Lifespan.ALL, "PacketOffsets",
					page.offsets.stream().mapToLong(Long::longValue).toArray());
				indexedPage.setValue(Lifespan.ALL, "GuestAddresses",
					page.addresses.stream().mapToLong(Long::longValue).toArray());
				indexedPage.setValue(Lifespan.ALL, "Lengths",
					page.lengths.stream().mapToInt(Integer::intValue).toArray());
			}
		}

		private void importCapturePreviews() throws CancelledException {
			for (TtdProcessPacketReader.MemoryPacket packet : previews) {
				monitor.checkCancelled();
				TraceObject preview = objects.createObject(KeyPath.parse(
					"RecordedCaptures.Previews[" + Long.toHexString(packet.fileOffset()) + "]"));
				preview.insert(Lifespan.ALL, ConflictResolution.DENY);
				preview.setValue(Lifespan.ALL, "PacketOffset", packet.fileOffset());
				preview.setValue(Lifespan.ALL, "Address",
					addressSpace.getAddress(packet.address()));
				preview.setValue(Lifespan.ALL, "Length", packet.bytes().length);
				preview.setValue(Lifespan.ALL, "Preview", Arrays.copyOf(packet.bytes(),
					Math.min(packet.bytes().length, CAPTURE_PREVIEW_BYTES)));
				preview.setValue(Lifespan.ALL, "FullBytesInPreview",
					packet.bytes().length <= CAPTURE_PREVIEW_BYTES);
				preview.setValue(Lifespan.ALL, "ReplayTimeKnown", false);
			}
		}

		private void importModules() throws Exception {
			for (TtdModuleRecordReader.ModuleLoad load : moduleLoads) {
				monitor.checkCancelled();
				importModule(load);
			}
		}

		private void importModule(TtdModuleRecordReader.ModuleLoad load) throws Exception {
			String path = "Modules[" + Long.toHexString(load.major()) + "-" +
				Long.toHexString(load.fileOffset()) + "]";
			String moduleName = load.path().substring(load.path().lastIndexOf('\\') + 1);
			var unload = matchedUnloads.get(load);
			Lifespan lifespan = moduleLifespan(load, unload);
			TraceModule module = trace.getModuleManager()
					.addModule(path, moduleName,
						new AddressRangeImpl(addressSpace.getAddress(load.base()), load.size()),
						lifespan);
			TraceObject object = module.getObject();
			object.setValue(lifespan, "SourcePath", load.path());
			object.setValue(lifespan, "LoadSequence", load.major());
			object.setValue(lifespan, "RecordOffset", load.fileOffset());
			if (framedModules.containsKey(load.fileOffset() + 4)) {
				object.setValue(lifespan, "PacketOffset", load.fileOffset() + 4);
			}
			object.setValue(lifespan, "Checksum", load.checksum());
			object.setValue(lifespan, "Timestamp", load.timestamp());
			object.setValue(lifespan, "AuxiliaryId", load.auxiliaryId());
			object.setValue(lifespan, "LifetimeKnown", unload != null);
			importUnload(object, unload, lifespan);
			var memory = moduleMemory.get(load);
			importModuleMemory(object, memory, lifespan);
			importModuleRegion(load, path, memory, lifespan);
		}

		private Lifespan moduleLifespan(TtdModuleRecordReader.ModuleLoad load,
				TtdProcessPacketReader.ModuleUnload unload) {
			long loadSnap = TtdTraceLoader.snapshotKey(load.major(), 0);
			if (unload == null) {
				return Lifespan.nowOn(loadSnap);
			}
			long unloadSnap = TtdTraceLoader.snapshotKey(unload.major(), 0);
			if (unloadSnap <= loadSnap) {
				throw new IllegalArgumentException("TTD module unload does not follow its load");
			}
			return Lifespan.span(loadSnap, unloadSnap - 1);
		}

		private void importUnload(TraceObject object, TtdProcessPacketReader.ModuleUnload unload,
				Lifespan lifespan) {
			if (unload != null) {
				object.setValue(lifespan, "UnloadMajor", unload.major());
				object.setValue(lifespan, "UnloadPacketOffset", unload.fileOffset());
				object.setValue(lifespan, "UnloadAuxiliaryId", unload.auxiliaryId());
				object.setValue(lifespan, "UnloadPosition",
					Long.toHexString(unload.major()).toUpperCase(Locale.ROOT) + ":0");
				object.setValue(lifespan, "UnloadSynthetic", false);
			}
		}

		private void importModuleMemory(TraceObject object,
				Summary memory, Lifespan lifespan) {
			if (memory != null) {
				object.setValue(lifespan, "CapturedPages", memory.captureCount());
				object.setValue(lifespan, "UniqueCapturedPages", memory.uniquePageCount());
				if (memory.baseCaptureOffset() != null) {
					object.setValue(lifespan, "CapturedBaseOffset",
						memory.baseCaptureOffset());
					object.setValue(lifespan, "PeHeaderMatches", memory.peHeaderMatches());
				}
			}
		}

		private void importModuleRegion(TtdModuleRecordReader.ModuleLoad load, String path,
				Summary memory, Lifespan lifespan) throws Exception {
			var moduleRange = new AddressRangeImpl(addressSpace.getAddress(load.base()),
				load.size());
			if (trace.getMemoryManager()
					.getRegionsIntersecting(lifespan, moduleRange)
					.isEmpty()) {
				TraceMemoryRegion region = trace.getMemoryManager()
						.addRegion("Memory[module-" + Long.toHexString(load.base()) + "-" +
							Long.toHexString(load.fileOffset()) + "]", lifespan,
							moduleRange, TraceMemoryFlag.READ, TraceMemoryFlag.EXECUTE);
				TraceObject regionObject = region.getObject();
				regionObject.setValue(lifespan, "Base", load.base());
				regionObject.setValue(lifespan, "SourceModule", path);
				regionObject.setValue(lifespan, "TimingKnown", true);
				regionObject.setValue(lifespan, "PermissionsKnown", false);
				if (memory != null) {
					regionObject.setValue(lifespan, "CapturedPages",
						memory.captureCount());
					if (memory.baseCaptureOffset() != null) {
						regionObject.setValue(lifespan, "PeHeaderMatches",
							memory.peHeaderMatches());
					}
				}
			}
		}

		private void importThreads() throws Exception {
			for (TtdPageFileReader.ThreadStream candidate : threadStreams) {
				monitor.checkCancelled();
				String path = "Threads[stream-" + candidate.streamId() + "]";
				String display = "TID 0x" + Long.toHexString(candidate.threadId()) +
					" (stream " + candidate.streamId() + ")";
				TraceThread thread = trace.getThreadManager().createThread(path, display, 0);
				TraceObject object = thread.getObject();
				object.setValue(Lifespan.ALL, "StreamId", candidate.streamId());
				object.setValue(Lifespan.ALL, "ProcessId", candidate.processId());
				object.setValue(Lifespan.ALL, "ThreadId", candidate.threadId());
				object.setValue(Lifespan.ALL, "LifetimeKnown", false);
				object.setValue(Lifespan.ALL, TraceThread.KEY_TID, candidate.threadId());
			}
		}

		private void importStreams() throws CancelledException {
			for (TtdPageFileReader.Stream stream : streams) {
				monitor.checkCancelled();
				String streamPath = "Streams[" + stream.id() + "]";
				TraceObject streamObject = objects.createObject(KeyPath.parse(streamPath));
				streamObject.insert(Lifespan.ALL, ConflictResolution.DENY);
				streamObject.setValue(Lifespan.ALL, "Id", stream.id());
				streamObject.setValue(Lifespan.ALL, "PageCount", (long) stream.pages().size());
				streamObject.setValue(Lifespan.ALL, "PacketCount", stream.packetCount());
				objects.createObject(KeyPath.parse(streamPath + ".Pages"))
						.insert(Lifespan.ALL, ConflictResolution.DENY);
				importStreamPages(stream, streamPath);
			}
		}

		private void importStreamPages(TtdPageFileReader.Stream stream, String streamPath)
				throws CancelledException {
			for (TtdPageFileReader.Page page : stream.pages()) {
				monitor.checkCancelled();
				TraceObject pageObject = objects.createObject(KeyPath.parse(
					streamPath + ".Pages[" + page.indexInStream() + "]"));
				pageObject.insert(Lifespan.ALL, ConflictResolution.DENY);
				pageObject.setValue(Lifespan.ALL, "IndexInStream", page.indexInStream());
				pageObject.setValue(Lifespan.ALL, "IndexInFile", page.indexInFile());
				pageObject.setValue(Lifespan.ALL, "NextIndexInFile", page.nextIndexInFile());
				pageObject.setValue(Lifespan.ALL, "PacketCount", page.packetCount());
				pageObject.setValue(Lifespan.ALL, "UsedBytes", page.usedBytes());
				pageObject.setValue(Lifespan.ALL, "FileOffset", page.indexInFile() * pageSize);
			}
		}
	}

}
