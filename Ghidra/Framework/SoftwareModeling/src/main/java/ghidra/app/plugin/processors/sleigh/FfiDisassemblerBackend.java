/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
// FfiDisassemblerBackend.java — Ghidra Disassembly FFI backend (Java 25 FFM, JEP 454)
// -----------------------------------------------------------------------------
// Wave 3 (s7-java-ffi2) reference source copy.
//
// This file is a DELIVERABLE COPY, NOT a compiled product class. It lives under
// docs/disassembly/impl/java-ffi/ and is intended to be moved into the Ghidra
// package ghidra.app.plugin.processors.sleigh by a later integration step. It
// therefore imports Ghidra product types (MemBuffer, ProcessorContext, ...) and
// is not expected to compile from this docs directory alone.
//
// ABI source of truth: docs/disassembly/design/batch-abi-freeze.md
//   §2 (BatchRequest), §3 (DecodedInstruction / PcodeOpRawFlat / ContextDelta),
//   §4.1 (5 extern "C" signatures), §6 (status codes).
// Java mount: docs/disassembly/design/java-mount-design.md.
// Bridge decisions: docs/disassembly/da7-java-native-bridge.md (Java 25 FFM,
//   explicit SymbolLookup.libraryLookup("ghidra_disasm.dll", arena); no JVM flag
//   required; defaultLookup() cannot find kernel32 on Windows).
// -----------------------------------------------------------------------------

package ghidra.app.plugin.processors.sleigh;

// ---- Java 25 Foreign Function & Memory API (JEP 454) ----------------------
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

// ---- Ghidra product types (provided at integration time) ------------------
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.ProcessorContext;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.Msg;

/**
 * FFI backend for the Sleigh disassembler.
 *
 * <p>Loads {@code ghidra_disasm.dll} through the Java 25 Foreign Function &amp;
 * Memory API (JEP 454). No JVM flags are required; the library is resolved via an
 * explicit {@link SymbolLookup#libraryLookup(String, Arena)} rather than the
 * default lookup (which does not expose {@code kernel32} on Windows).</p>
 *
 * <p>All native calls are wrapped in try/catch. On any failure {@link #available}
 * is cleared and {@link #lastError} records the cause, so the caller
 * ({@link SleighLanguage#parse}) can fall through to the pure-Java Sleigh path.</p>
 *
 * <p><b>Status codes</b> (batch-abi-freeze.md §3.5 / §6):
 * 0=OK, 1=UnknownInstruction, 2=InsufficientBytes, 3=NestedDelaySlot,
 * 4=OtherDecodeError.</p>
 */
public final class FfiDisassemblerBackend implements AutoCloseable {

	// ---- System properties -------------------------------------------------

	/**
	 * Master enable flag: default off; {@code -Dghidra.disassembly.ffiBackend.enabled=true}
	 * opts in. Native C++ SLEIGH is a transitional/experimental backend, so the
	 * pure-Java Sleigh path remains the production default.
	 */
	public static final String ENABLE_PROP = "ghidra.disassembly.ffiBackend.enabled";

	/** Comma-separated architecture whitelist: {@code LANG:ENDIAN:SIZE:VAR}. */
	public static final String ARCH_LIST_PROP = "ghidra.disassembly.ffiBackend.archList";

	/** Absolute path fallback for the DLL when Application.getOSFile cannot locate it. */
	public static final String DLL_PATH_PROP = "ghidra.disassembly.ffiBackend.dll";

	// ---- Shared arena / library / downcall handles ------------------------

	private final Arena arena = Arena.ofShared();
	private SymbolLookup lib;
	private MethodHandle init;
	private MethodHandle batchDecode;
	private MethodHandle batchFree;
	private MethodHandle shutdown;
	private MethodHandle lastErrorMH;

	/** Session handle returned by {@code ghidra_disasm_init}; null means none. */
	private MemorySegment session;

	/** Whether the backend is loaded and usable. */
	public volatile boolean available;

	/** Last error message recorded by the backend (diagnostics only; not thread-safe). */
	public volatile String lastError;

	/** Set once shutdown has run so it is idempotent. */
	private final AtomicBoolean shutDown = new AtomicBoolean(false);

	// ---- Struct layouts (must match the C++ side field-by-field) -----------
	// NOTE: These layouts are an explicit, documented ASSUMPTION about the C++
	// struct layout. They MUST be re-checked against the C++ headers when the
	// native side lands. See README "Known simplifications".
	//
	// Native struct layouts. Java's structLayout() does NOT auto-insert padding,
	// so the x64 tail padding after a uint4 before a uintb/pointer is declared
	// explicitly (paddingLayout(4)). Verified against OpenJDK 25.0.5 via jshell:
	// structLayout(INT a, padding(4), LONG b, INT c) -> byteSize 20, bOff 8, cOff 16.
	//
	// BatchRequest (batch-abi-freeze.md §2.1):
	//   uint4 address_space_id; [pad 4]; uintb start; uintb end;
	//   const char* arch_id; const char* sla_path;
	//   const uint8_t* bytes; size_t bytes_len; uintb bytes_base_addr;
	//   const uint4* initial_context_words; uint4 context_word_count; uint4 flags;
	private static final StructLayout BATCH_REQUEST = MemoryLayout.structLayout(
		ValueLayout.JAVA_INT.withName("address_space_id"),
		MemoryLayout.paddingLayout(4),
		ValueLayout.JAVA_LONG.withName("start"),
		ValueLayout.JAVA_LONG.withName("end"),
		ValueLayout.ADDRESS.withName("arch_id"),
		ValueLayout.ADDRESS.withName("sla_path"),
		ValueLayout.ADDRESS.withName("bytes"),
		ValueLayout.JAVA_LONG.withName("bytes_len"),
		ValueLayout.JAVA_LONG.withName("bytes_base_addr"),
		ValueLayout.ADDRESS.withName("initial_context_words"),
		ValueLayout.JAVA_INT.withName("context_word_count"),
		ValueLayout.JAVA_INT.withName("flags"));

	// DecodedInstruction fixed-prefix offsets (byte offsets into the record).
	// Matches docs/disassembly/impl/cpp-dll/ghidra_disasm.h (batch-abi-freeze.md §3.1):
	//   uintb address(0,8); uint4 length(8,4); const char* mnemonic(16,8) [12-15 padding];
	//   uint4 flow_type(24,4); const uintb* flows(32,8) [28-31 padding];
	//   uint4 flow_count(40,4); uint4 delay_slot_byte_count(44,4);
	//   uint4 delay_slot_depth(48,4); uint1 has_delay_slots(52,1);
	//   uint1 is_in_delay_slot(53,1) [54-55 padding]; uintb fall_through(56,8);
	//   const PcodeOpRawFlat* pcode_ops(64,8) [60-63 padding];
	//   uint4 pcode_count(72,4) [76-79 padding];
	//   const ContextDelta* context_deltas(80,8); uint4 context_delta_count(88,4);
	//   uint4 status(92,4); => fixed prefix = 96 bytes (sizeof DecodedInstruction).
	private static final int DI_ADDR_OFF        = 0;
	private static final int DI_LEN_OFF         = 8;
	private static final int DI_MNEMONIC_OFF    = 16;
	private static final int DI_FLOW_TYPE_OFF   = 24;
	private static final int DI_FLOWS_OFF       = 32;
	private static final int DI_FLOW_COUNT_OFF  = 40;
	private static final int DI_DSB_OFF         = 44;
	private static final int DI_DSD_OFF         = 48;
	private static final int DI_HAS_DS_OFF      = 52;
	private static final int DI_IS_IN_DS_OFF    = 53;
	private static final int DI_FALLTHROUGH_OFF = 56;
	private static final int DI_PCODE_OFF       = 64;
	private static final int DI_PCODE_COUNT_OFF = 72;
	private static final int DI_DELTA_OFF       = 80;
	private static final int DI_DELTA_COUNT_OFF = 88;
	private static final int DI_STATUS_OFF      = 92;

	// ContextDelta (batch-abi-freeze.md §3.3):
	//   uint4 addr_space(0,4) + pad + uintb addr_offset(8,8) + uint4 num(16,4)
	//   + uint4 mask(20,4) + uint4 value(24,4) => 28 bytes.
	private static final int CD_SPACE_OFF  = 0;
	private static final int CD_OFFSET_OFF = 8;
	private static final int CD_NUM_OFF    = 16;
	private static final int CD_MASK_OFF   = 20;
	private static final int CD_VALUE_OFF  = 24;
	private static final int CD_BYTES      = 28;

	// PcodeOpRawFlat (batch-abi-freeze.md §3.2):
	//   uint4 opcode(0,4)+pad; uintb seq_offset(8,8); uint4 seq_index(16,4)+pad;
	//   VarnodeFlat* output(24,8); uint4 inputs_count(32,4)+pad;
	//   const VarnodeFlat* inputs(40,8) => 48 bytes.
	private static final int PO_OPCODE_OFF   = 0;
	private static final int PO_SEQ_OFF_OFF  = 8;
	private static final int PO_SEQ_IDX_OFF  = 16;
	private static final int PO_OUTPUT_OFF   = 24;
	private static final int PO_IN_COUNT_OFF = 32;
	private static final int PO_INPUTS_OFF   = 40;
	private static final int PO_BYTES        = 48;

	// VarnodeFlat (space_id, offset, size):
	//   uint4 space_id(0,4)+pad; uintb offset(8,8); uint4 size(16,4) => 24 bytes.
	private static final int VN_SPACE_OFF  = 0;
	private static final int VN_OFFSET_OFF = 8;
	private static final int VN_SIZE_OFF   = 16;
	private static final int VN_BYTES      = 24;

	// ---- over-read margin and batch capacity ------------------------------

	/** Extra bytes appended past {@code end} to cover variable-length insns + one delay slot. */
	private static final int OVER_READ_BYTES = 16;

	/** Upper bound on bytes read from a MemBuffer for one decode (MemBuffer has no length()). */
	private static final int MAX_INSN_BYTES = 64;

	/** Hard cap on instructions per batch (batch-abi-freeze.md §3.5 suggestion). */
	private static final int MAX_INSN_PER_BATCH = 4096;

	// ---- Construction / library load --------------------------------------

	/**
	 * Load the native library and resolve all downcall handles. Never throws:
	 * on any failure this backend is marked unavailable and the caller falls
	 * back to the Java Sleigh path.
	 *
	 * @param exePath reserved for a future DLL search relative to an exe; may be null
	 * @return a backend instance whose {@link #available} / {@link #lastError}
	 *         reflect the load outcome
	 */
	public static FfiDisassemblerBackend load(String exePath) {
		FfiDisassemblerBackend b = new FfiDisassemblerBackend();
		b.initialize();
		return b;
	}

	private void initialize() {
		String v = System.getProperty(ENABLE_PROP, "false");
		boolean enabled = Boolean.parseBoolean(v.trim());
		if (!enabled) {
			this.lastError = "disabled; set -D" + ENABLE_PROP + "=true to opt in";
			this.available = false;
			return;
		}

		try {
			// 1) Load the DLL. Try Application.getOSFile first (SymZ3 precedent),
			//    then the -D...dll absolute-path fallback, then defaultLookup.
			java.io.File dllFile = null;
			try {
				dllFile = Application.getOSFile("ghidra_disasm.dll");
			}
			catch (Throwable t) {
				// ignore; fall through to property-based path
			}
			if (dllFile != null && dllFile.isFile()) {
				this.lib = SymbolLookup.libraryLookup(dllFile.getAbsolutePath(), arena);
			}
			if (this.lib == null) {
				String propPath = System.getProperty(DLL_PATH_PROP);
				if (propPath != null && !propPath.isBlank()) {
					this.lib = SymbolLookup.libraryLookup(propPath, arena);
				}
			}
			if (this.lib == null) {
				// Last-resort fallback. Per da7 this will NOT find our own DLL on
				// Windows, but keeps a chance on platforms where it is on the
				// default search path.
				this.lib = SymbolLookup.loaderLookup();
				this.lastError = "loaded via defaultLookup (may not find ghidra_disasm.dll)";
			}

			// 2) Resolve the 5 extern "C" symbols (batch-abi-freeze.md §4.1).
			this.init = Linker.nativeLinker().downcallHandle(
				lib.find("ghidra_disasm_init").orElseThrow(),
				FunctionDescriptor.of(ValueLayout.JAVA_INT,
					ValueLayout.JAVA_INT,        // int argc
					ValueLayout.ADDRESS,         // char **argv
					ValueLayout.ADDRESS));       // GhidraDisasmSession **out_session

			this.batchDecode = Linker.nativeLinker().downcallHandle(
				lib.find("ghidra_disasm_batch_decode").orElseThrow(),
				FunctionDescriptor.of(ValueLayout.JAVA_INT,
					ValueLayout.ADDRESS,         // GhidraDisasmSession *session
					ValueLayout.ADDRESS,         // const BatchRequest *request
					ValueLayout.ADDRESS,         // DecodedInstruction **out_results
					ValueLayout.ADDRESS));       // uint4 *out_count

			this.batchFree = Linker.nativeLinker().downcallHandle(
				lib.find("ghidra_disasm_batch_free").orElseThrow(),
				FunctionDescriptor.ofVoid(
					ValueLayout.ADDRESS,         // GhidraDisasmSession *session
					ValueLayout.ADDRESS));       // DecodedInstruction *results

			this.shutdown = Linker.nativeLinker().downcallHandle(
				lib.find("ghidra_disasm_shutdown").orElseThrow(),
				FunctionDescriptor.ofVoid(
					ValueLayout.ADDRESS));       // GhidraDisasmSession *session

			this.lastErrorMH = Linker.nativeLinker().downcallHandle(
				lib.find("ghidra_disasm_last_error").orElseThrow(),
				FunctionDescriptor.of(ValueLayout.ADDRESS)); // const char *

			// 3) init(argc, argv, &session). argv may be NULL for now.
			MemorySegment outSession = arena.allocate(ValueLayout.ADDRESS);
			outSession.set(ValueLayout.JAVA_LONG, 0, 0L); // *out_session = NULL
			int rc;
			try {
				rc = (int) this.init.invoke(0, MemorySegment.NULL, outSession);
			}
			catch (Throwable t) {
				this.lastError = "ghidra_disasm_init threw: " + t;
				this.available = false;
				return;
			}
			if (rc != 0) {
				this.lastError = "ghidra_disasm_init returned " + rc + ": " + nativeLastError();
				this.available = false;
				return;
			}
			MemorySegment s = outSession.get(ValueLayout.JAVA_LONG, 0) == 0
					? null : outSession.get(ValueLayout.ADDRESS, 0);
			if (s == null || s.equals(MemorySegment.NULL)) {
				this.lastError = "ghidra_disasm_init returned 0 but session is NULL";
				this.available = false;
				return;
			}
			this.session = s;
			this.available = true;

			// 4) Idempotent shutdown hook (java-mount-design.md §3.1).
			Runtime.getRuntime().addShutdownHook(new Thread(this::shutdown, "ghidra-ffi-shutdown"));
		}
		catch (Throwable t) {
			this.available = false;
			this.lastError = "FFI backend init failed: " + t;
			Msg.warn(this, "FfiDisassemblerBackend disabled; falling back to Java Sleigh", t);
		}
	}

	// ---- Public API -------------------------------------------------------

	/** Whether the backend is loaded and may be used. */
	public boolean isEnabled() {
		boolean enabled = available && session != null;
		return enabled;
	}

	/**
	 * Whether {@code archId} is in the configured whitelist (ARCH_LIST_PROP).
	 * Default whitelist is {@code x86:LE:32:default} when the property is unset.
	 */
	public boolean matchesArch(String archId) {
		if (archId == null) {
			return false;
		}
		String list = System.getProperty(ARCH_LIST_PROP, "x86:LE:32:default");
		if (list.isBlank()) {
			return false;
		}
		for (String entry : list.split(",")) {
			String trimmed = entry.trim();
			if (trimmed.isEmpty()) {
				continue;
			}
			// archList entries are LANG:ENDIAN:SIZE:VAR; accept an exact full archId
			// or a language prefix (LANG) that matches this archId's language.
			int colon = trimmed.indexOf(':');
			String lang = colon >= 0 ? trimmed.substring(0, colon) : trimmed;
			if (archId.equalsIgnoreCase(trimmed) || archId.toLowerCase().startsWith(lang.toLowerCase() + ":")) {
				return true;
			}
		}
		return false;
	}

	/** Last recorded error, or {@code null}. */
	public String getLastError() {
		return lastError;
	}

	/** Idempotent shutdown; also invoked by the JVM shutdown hook. */
	@Override
	public void close() {
		shutdown();
	}

	public void shutdown() {
		if (shutDown.getAndSet(true)) {
			return;
		}
		if (shutdown == null || session == null) {
			return;
		}
		try {
			shutdown.invoke(session);
		}
		catch (Throwable t) {
			// best effort during shutdown
		}
		session = null;
	}

	// ---- decodeOne: single-instruction FFI decode -------------------------

	/**
	 * Decode one instruction at the buffer's current address via the native
	 * backend. Legacy entry point: the {@code context} argument is intentionally
	 * not introspected here; callers that need exact semantics must export the
	 * processor context words themselves and use {@link #decodeOneWithContext}.
	 *
	 * @return a decoded result, or {@code null} on any failure (caller falls back)
	 */
	public FfiDecodedResult decodeOne(MemBuffer buf, ProcessorContext context,
			boolean inDelaySlot, String archId, String slaPath) {
		List<FfiDecodedResult> all = decodeManyImpl(buf, null, inDelaySlot, archId, slaPath, 16);
		return (all == null || all.isEmpty()) ? null : all.get(0);
	}

	/**
	 * Decode all instructions starting at {@code buf}'s address with an
	 * explicit uint32 context blob. Returns every decoded instruction when
	 * the native batch reports {@code count > 1}, or {@code null} on failure.
	 * Used by the oracle capture hook so FFI and Java export the same span.
	 */
	public List<FfiDecodedResult> decodeManyWithContext(MemBuffer buf, int[] contextWords,
			boolean inDelaySlot, String archId, String slaPath) {
		return decodeManyImpl(buf, contextWords, inDelaySlot, archId, slaPath, 16);
	}

	/**
	 * Same as {@link #decodeManyWithContext(MemBuffer, int[], boolean, String, String)}
	 * but reads up to {@code maxBytes} from the memory buffer. The oracle hook
	 * passes its 64-byte snapshot length so the FFI window matches the Java
	 * baseline's exported span exactly.
	 */
	public List<FfiDecodedResult> decodeManyWithContext(MemBuffer buf, int[] contextWords,
			boolean inDelaySlot, String archId, String slaPath, int maxBytes) {
		return decodeManyImpl(buf, contextWords, inDelaySlot, archId, slaPath, maxBytes);
	}

	public FfiDecodedResult decodeOneWithContext(MemBuffer buf, int[] contextWords,
			boolean inDelaySlot, String archId, String slaPath) {
		List<FfiDecodedResult> all = decodeManyImpl(buf, contextWords, inDelaySlot, archId, slaPath, 16);
		return (all == null || all.isEmpty()) ? null : all.get(0);
	}

	private List<FfiDecodedResult> decodeManyImpl(MemBuffer buf, int[] contextWords,
			boolean inDelaySlot, String archId, String slaPath, int maxBytes) {
		if (!isEnabled()) {
			return null;
		}
		MemorySegment outResults = null;
		try {
			Address addr = buf.getAddress();

			// --- 1) Copy bytes into a native snapshot -----------------------
			// First version assumes a single contiguous block starting at the
			// buffer address; cross-block requests are a TODO.
			// MemBuffer has no getLength(); read up to maxBytes (oracle hook
			// passes 64 so FFI covers the same window as the Java baseline).
			int bufLen = buf.getBytes(new byte[maxBytes], 0);
			if (bufLen <= 0) {
				return null;
			}
			long addrOffset = addr.getOffset();
			byte[] bytes = new byte[bufLen];
			for (int i = 0; i < bufLen; i++) {
				bytes[i] = buf.getByte(i); // throws MemoryAccessException on unmapped
			}
			MemorySegment bytesSeg = arena.allocate(ValueLayout.JAVA_BYTE, bytes.length);
			MemorySegment.copy(bytes, 0, bytesSeg, ValueLayout.JAVA_BYTE, 0, bytes.length);

			// --- 2) Pack context words --------------------------------------
			// Word i is installed by the native shim via
			// ContextDatabase::setContextChangePoint(addr, i, 0xffffffff, word[i]).
			// A null/empty array passes a single zero word (legacy 16-bit default).
			int wordCount = (contextWords != null && contextWords.length > 0)
					? contextWords.length : 1;
			MemorySegment contextWordsSeg = arena.allocate(ValueLayout.JAVA_INT, wordCount);
			if (contextWords != null && contextWords.length > 0) {
				for (int w = 0; w < contextWords.length; w++) {
					contextWordsSeg.setAtIndex(ValueLayout.JAVA_INT, w, contextWords[w]);
				}
			}
			else {
				contextWordsSeg.setAtIndex(ValueLayout.JAVA_INT, 0, 0);
			}

			// --- 3) Assemble BatchRequest ----------------------------------
			MemorySegment request = arena.allocate(BATCH_REQUEST);
			request.setAtIndex(ValueLayout.JAVA_INT, 0, 0);                 // address_space_id = 0 (ram)
			request.setAtIndex(ValueLayout.JAVA_LONG, 1, addrOffset);       // start
			request.setAtIndex(ValueLayout.JAVA_LONG, 2, addrOffset + bytes.length); // end
			request.setAtIndex(ValueLayout.ADDRESS, 3,
				arena.allocateFrom(archId != null ? archId : ""));    // arch_id
			request.setAtIndex(ValueLayout.ADDRESS, 4,
				arena.allocateFrom(slaPath != null ? slaPath : ""));  // sla_path
			request.setAtIndex(ValueLayout.ADDRESS, 5, bytesSeg);           // bytes
			request.setAtIndex(ValueLayout.JAVA_LONG, 6, (long) bytes.length); // bytes_len
			request.setAtIndex(ValueLayout.JAVA_LONG, 7, addrOffset);       // bytes_base_addr
			request.setAtIndex(ValueLayout.ADDRESS, 8, contextWordsSeg);       // initial_context_words
			request.set(ValueLayout.JAVA_INT, 72, wordCount);             // context_word_count @72
			request.set(ValueLayout.JAVA_INT, 76, inDelaySlot ? 1 : 0); // flags @76

			// --- 4) Invoke ghidra_disasm_batch_decode ----------------------
			outResults = arena.allocate(ValueLayout.ADDRESS);
			MemorySegment outCount = arena.allocate(ValueLayout.JAVA_INT);
			outResults.set(ValueLayout.JAVA_LONG, 0, 0L);
			outCount.setAtIndex(ValueLayout.JAVA_INT, 0, 0);

			int rc;
			try {
				rc = (int) batchDecode.invoke(session, request, outResults, outCount);
			}
			catch (Throwable t) {
				lastError = "batch_decode threw: " + t;
				return null;
			}
			if (rc != 0) {
				lastError = "batch_decode returned " + rc + ": " + nativeLastError();
				return null;
			}

			int count = outCount.getAtIndex(ValueLayout.JAVA_INT, 0);
			if (count <= 0 || count > MAX_INSN_PER_BATCH) {
				if (count > MAX_INSN_PER_BATCH) {
					lastError = "batch_decode returned count=" + count + " > cap";
				}
				return null; // empty range / over cap -> fall back
			}

			MemorySegment resultsBase = outResults.get(ValueLayout.JAVA_LONG, 0) == 0
					? null : outResults.get(ValueLayout.ADDRESS, 0);
			if (resultsBase == null || resultsBase.equals(MemorySegment.NULL)) {
				lastError = "batch_decode returned count>0 but results is NULL";
				return null;
			}

			// Oracle capture needs every instruction in the window: the Java
			// baseline exports the same span, so both sides must pair by
			// start/end/bytesSha256. DecodedInstruction records are 96 bytes.
			List<FfiDecodedResult> all = new ArrayList<>();
			MemorySegment table = resultsBase.reinterpret((long) count * 96);
			for (int i = 0; i < count; i++) {
				// inDelaySlot applies only to the instruction at request.start.
				FfiDecodedResult r = readDecodedInstruction(table.asSlice(i * 96L, 96),
						i == 0 && inDelaySlot);
				if (r == null) {
					return null;
				}
				all.add(r);
			}
			return all;
		}
		catch (Throwable t) {
			lastError = "decodeMany failed: " + t;
			return null;
		}
		finally {
			// --- 5) Release native output (NULL-safe per §4.1) -------------
			if (outResults != null) {
				try {
					MemorySegment resultsBase = outResults.get(ValueLayout.JAVA_LONG, 0) == 0
							? null : outResults.get(ValueLayout.ADDRESS, 0);
					if (resultsBase != null && !resultsBase.equals(MemorySegment.NULL)) {
						batchFree.invoke(session, resultsBase);
					}
				}
				catch (Throwable t) {
					// best-effort free
				}
			}
		}
	}

	// ---- DecodedInstruction reader ---------------------------------------

	private FfiDecodedResult readDecodedInstruction(MemorySegment di, boolean inDelaySlot) {
		try {
			long address   = di.getAtIndex(ValueLayout.JAVA_LONG, DI_ADDR_OFF / 8);
			int length     = di.getAtIndex(ValueLayout.JAVA_INT, DI_LEN_OFF / 4);
			int flowType   = di.getAtIndex(ValueLayout.JAVA_INT, DI_FLOW_TYPE_OFF / 4);
			int dsb        = di.getAtIndex(ValueLayout.JAVA_INT, DI_DSB_OFF / 4);
			int dsd        = di.getAtIndex(ValueLayout.JAVA_INT, DI_DSD_OFF / 4);
			byte hasDS     = di.getAtIndex(ValueLayout.JAVA_BYTE, DI_HAS_DS_OFF);
			byte isInDS    = di.getAtIndex(ValueLayout.JAVA_BYTE, DI_IS_IN_DS_OFF);
			long fallThrough = di.getAtIndex(ValueLayout.JAVA_LONG, DI_FALLTHROUGH_OFF / 8);
			int status     = di.getAtIndex(ValueLayout.JAVA_INT, DI_STATUS_OFF / 4);

			// mnemonic (const char*) -> String
			String mnemonic = "";
			try {
				MemorySegment p = di.getAtIndex(ValueLayout.ADDRESS, DI_MNEMONIC_OFF / 8);
				if (p != null && !p.equals(MemorySegment.NULL)) {
					mnemonic = p.reinterpret(1 << 20).getString(0);
				}
			}
			catch (Throwable ignore) {
				mnemonic = "";
			}

			// flows (const uintb* + flow_count)
			List<Long> flows = new ArrayList<>();
			try {
				int flowCount = di.getAtIndex(ValueLayout.JAVA_INT, DI_FLOW_COUNT_OFF / 4);
				MemorySegment flowsPtr = di.getAtIndex(ValueLayout.ADDRESS, DI_FLOWS_OFF / 8);
				if (flowCount > 0 && flowsPtr != null && !flowsPtr.equals(MemorySegment.NULL)) {
					for (int i = 0; i < flowCount; i++) {
						flows.add(flowsPtr.getAtIndex(ValueLayout.JAVA_LONG, i));
					}
				}
			}
			catch (Throwable ignore) {
				// flows are best-effort
			}

			// pcode_ops (const PcodeOpRawFlat* + pcode_count)
			List<FfiPcodeOp> pcode = new ArrayList<>();
			try {
				int pcodeCount = di.getAtIndex(ValueLayout.JAVA_INT, DI_PCODE_COUNT_OFF / 4);
				MemorySegment pcodePtr = di.getAtIndex(ValueLayout.ADDRESS, DI_PCODE_OFF / 8);
				if (pcodeCount > 0 && pcodePtr != null && !pcodePtr.equals(MemorySegment.NULL)) {
					MemorySegment pcodeArr = pcodePtr.reinterpret(pcodeCount * PO_BYTES);
					for (int i = 0; i < pcodeCount; i++) {
						MemorySegment op = pcodeArr.asSlice(i * PO_BYTES, PO_BYTES);
						int opcode = op.getAtIndex(ValueLayout.JAVA_INT, PO_OPCODE_OFF / 4);
						long seqOffset = op.getAtIndex(ValueLayout.JAVA_LONG, PO_SEQ_OFF_OFF / 8);
						int seqIndex = op.getAtIndex(ValueLayout.JAVA_INT, PO_SEQ_IDX_OFF / 4);
						int inCount = op.getAtIndex(ValueLayout.JAVA_INT, PO_IN_COUNT_OFF / 4);
						List<FfiVarnode> inputs = new ArrayList<>(Math.max(0, inCount));
						MemorySegment inputsPtr =
							op.getAtIndex(ValueLayout.ADDRESS, PO_INPUTS_OFF / 8);
						if (inCount > 0 && inputsPtr != null
								&& !inputsPtr.equals(MemorySegment.NULL)) {
							MemorySegment inputsArr = inputsPtr.reinterpret(inCount * VN_BYTES);
							for (int j = 0; j < inCount; j++) {
								MemorySegment vn = inputsArr.asSlice(j * VN_BYTES, VN_BYTES);
								inputs.add(new FfiVarnode(
									vn.getAtIndex(ValueLayout.JAVA_INT, VN_SPACE_OFF / 4),
									vn.getAtIndex(ValueLayout.JAVA_LONG, VN_OFFSET_OFF / 8),
									vn.getAtIndex(ValueLayout.JAVA_INT, VN_SIZE_OFF / 4)));
							}
						}
						FfiVarnode output = null;
						MemorySegment outPtr =
							op.getAtIndex(ValueLayout.ADDRESS, PO_OUTPUT_OFF / 8);
						if (outPtr != null && !outPtr.equals(MemorySegment.NULL)) {
							MemorySegment outView = outPtr.reinterpret(VN_BYTES);
							output = new FfiVarnode(
								outView.getAtIndex(ValueLayout.JAVA_INT, VN_SPACE_OFF / 4),
								outView.getAtIndex(ValueLayout.JAVA_LONG, VN_OFFSET_OFF / 8),
								outView.getAtIndex(ValueLayout.JAVA_INT, VN_SIZE_OFF / 4));
						}
						pcode.add(new FfiPcodeOp(opcode, seqOffset, seqIndex, output, inputs));
					}
				}
			}
			catch (Throwable ignore) {
				// pcode is best-effort
			}

			// context_deltas (const ContextDelta* + context_delta_count)
			List<FfiContextDelta> deltas = new ArrayList<>();
			try {
				int deltaCount = di.getAtIndex(ValueLayout.JAVA_INT, DI_DELTA_COUNT_OFF / 4);
				MemorySegment deltaPtr = di.getAtIndex(ValueLayout.ADDRESS, DI_DELTA_OFF / 8);
				if (deltaCount > 0 && deltaPtr != null
						&& !deltaPtr.equals(MemorySegment.NULL)) {
					MemorySegment deltaArr = deltaPtr.reinterpret(deltaCount * CD_BYTES);
					for (int i = 0; i < deltaCount; i++) {
						MemorySegment cd = deltaArr.asSlice(i * CD_BYTES, CD_BYTES);
						deltas.add(new FfiContextDelta(
							cd.getAtIndex(ValueLayout.JAVA_INT, CD_SPACE_OFF / 4),
							cd.getAtIndex(ValueLayout.JAVA_LONG, CD_OFFSET_OFF / 8),
							cd.getAtIndex(ValueLayout.JAVA_INT, CD_NUM_OFF / 4),
							cd.getAtIndex(ValueLayout.JAVA_INT, CD_MASK_OFF / 4),
							cd.getAtIndex(ValueLayout.JAVA_INT, CD_VALUE_OFF / 4)));
					}
				}
			}
			catch (Throwable ignore) {
				// deltas are best-effort
			}

			return new FfiDecodedResult(
				address, length, mnemonic, flowType, flows,
				dsb, dsd, hasDS != 0, isInDS != 0,
				fallThrough, pcode, deltas, status, inDelaySlot);
		}
		catch (Throwable t) {
			lastError = "readDecodedInstruction failed: " + t;
			return null;
		}
	}

	// ---- native helpers ---------------------------------------------------

	private String nativeLastError() {
		if (lastErrorMH == null) {
			return "";
		}
		try {
			MemorySegment p = (MemorySegment) lastErrorMH.invoke(session);
			if (p == null || p.equals(MemorySegment.NULL)) {
				return "";
			}
			return p.reinterpret(4096).getString(0);
		}
		catch (Throwable t) {
			return "<last_error unavailable: " + t + ">";
		}
	}

	// =====================================================================
	// Result DTOs (flat, self-contained; the integration layer maps these onto
	// SleighInstructionPrototype fields — see SleighLanguage.patch.md §4).
	// =====================================================================

	/** One decoded instruction as delivered by the native batch. */
	public static final class FfiDecodedResult {
		public final long address;
		public final int length;
		public final String mnemonic;
		public final int flowType;
		public final List<Long> flows;
		public final int delaySlotByteCount;
		public final int delaySlotDepth;
		public final boolean hasDelaySlots;
		public final boolean isInDelaySlot;
		public final long fallThrough;
		public final List<FfiPcodeOp> pcode;
		public final List<FfiContextDelta> contextDeltas;
		public final int status;        // 0=OK,1=Unknown,2=Insufficient,3=NestedDelaySlot,4=Other
		public final boolean inDelaySlot;

		public FfiDecodedResult(long address, int length, String mnemonic, int flowType,
				List<Long> flows, int delaySlotByteCount, int delaySlotDepth,
				boolean hasDelaySlots, boolean isInDelaySlot, long fallThrough,
				List<FfiPcodeOp> pcode, List<FfiContextDelta> contextDeltas,
				int status, boolean inDelaySlot) {
			this.address = address;
			this.length = length;
			this.mnemonic = mnemonic;
			this.flowType = flowType;
			this.flows = flows;
			this.delaySlotByteCount = delaySlotByteCount;
			this.delaySlotDepth = delaySlotDepth;
			this.hasDelaySlots = hasDelaySlots;
			this.isInDelaySlot = isInDelaySlot;
			this.fallThrough = fallThrough;
			this.pcode = pcode;
			this.contextDeltas = contextDeltas;
			this.status = status;
			this.inDelaySlot = inDelaySlot;
		}

		public boolean isOk()               { return status == 0; }
		public boolean isNestedDelaySlot()  { return status == 3; }
		public boolean isUnknown()          { return status == 1; }
	}

	/** Varnode triple (space_id, offset, size) — mirrors pcoderaw.hh VarnodeData. */
	public static final class FfiVarnode {
		public final int spaceId;
		public final long offset;
		public final int size;

		public FfiVarnode(int spaceId, long offset, int size) {
			this.spaceId = spaceId;
			this.offset = offset;
			this.size = size;
		}
	}

	/** Flat p-code op — mirrors pcoderaw.hh PcodeOpRawFlat. */
	public static final class FfiPcodeOp {
		public final int opcode;          // PCODE_MAX = 75, values 0..74
		public final long seqOffset;
		public final int seqIndex;
		public final FfiVarnode output;   // may be null
		public final List<FfiVarnode> inputs;

		public FfiPcodeOp(int opcode, long seqOffset, int seqIndex,
				FfiVarnode output, List<FfiVarnode> inputs) {
			this.opcode = opcode;
			this.seqOffset = seqOffset;
			this.seqIndex = seqIndex;
			this.output = output;
			this.inputs = inputs;
		}
	}

	/** Context commit delta — mirrors SleighParserContext ContextSet (batch-abi-freeze.md §3.3). */
	public static final class FfiContextDelta {
		public final int addrSpace;
		public final long addrOffset;
		public final int num;
		public final int mask;
		public final int value;

		public FfiContextDelta(int addrSpace, long addrOffset, int num, int mask, int value) {
			this.addrSpace = addrSpace;
			this.addrOffset = addrOffset;
			this.num = num;
			this.mask = mask;
			this.value = value;
		}
	}
}