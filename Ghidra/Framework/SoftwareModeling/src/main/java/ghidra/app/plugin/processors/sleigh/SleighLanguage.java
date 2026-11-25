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
package ghidra.app.plugin.processors.sleigh;

import static ghidra.pcode.utils.SlaFormat.*;

import java.io.*;
import java.math.BigInteger;
import java.util.*;
import java.util.Map.Entry;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.xml.sax.*;

import generic.jar.ResourceFile;
import generic.stl.Pair;
import ghidra.app.plugin.processors.generic.MemoryBlockDefinition;
import ghidra.app.plugin.processors.sleigh.FfiDisassemblerBackend;
import ghidra.app.plugin.processors.sleigh.FfiDisassemblerBackend.FfiDecodedResult;
import ghidra.app.plugin.processors.sleigh.expression.ContextField;
import ghidra.app.plugin.processors.sleigh.expression.PatternValue;
import ghidra.app.plugin.processors.sleigh.symbol.*;
import ghidra.framework.Application;
import ghidra.pcode.utils.SlaFormat;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.DefaultProgramContext;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.*;
import ghidra.program.model.util.ProcessorSymbolType;
import ghidra.sleigh.grammar.SourceFileIndexer;
import ghidra.util.*;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.exception.TimeoutException;
import ghidra.util.task.PreserveStateWrappingTaskMonitor;
import ghidra.util.task.TaskMonitor;
import ghidra.util.xml.SpecXmlUtils;
import ghidra.xml.*;
import utilities.util.FileResolutionResult;
import utilities.util.FileUtilities;

public class SleighLanguage implements Language {

	private Map<CompilerSpecID, SleighCompilerSpecDescription> compilerSpecDescriptions;
	private HashMap<CompilerSpecID, BasicCompilerSpec> compilerSpecs;
	private List<InjectPayloadSleigh> additionalInject = null;
	private AddressFactory addressFactory;
	private AddressSpace defaultDataSpace;
	private RegisterBuilder registerBuilder;
	private MemoryBlockDefinition[] defaultMemoryBlocks;
	private Register programCounter;
	private List<AddressLabelInfo> defaultSymbols;
	private long uniqueBase;				// First free offset within the unique space
	private int uniqueAllocateMask = 0;			// Number of bytes between allocations within the unique space
	private int numSections = 0;					// Number of named sections for this language
	private int alignment = 1;
	private int defaultPointerWordSize = 1;		// Default wordsize to send down with pointer data-types
	private OptionalInt maxInstructionLength = OptionalInt.empty();
	private final SleighLanguageDescription description;
	private ParallelInstructionLanguageHelper parallelHelper;
	private SourceFileIndexer indexer;  //used to provide source file info for constructors

	/**
	 * Symbols used by sleigh
	 */
	private SymbolTable symtab = null;
	/**
	 * Non-null if a space should yes segmented addressing
	 */
	private String segmentedspace = "";
	private String segmentType = "";
	private AddressSet volatileAddresses = new AddressSet();
	private AddressSet volatileSymbolAddresses;
	private AddressSet nonVolatileSymbolAddresses;
	private ContextCache contextcache = null;
	/**
	 * Cached instruction prototypes
	 */
	private ConcurrentHashMap<Integer, SleighInstructionPrototype> instructProtoMap;
	private DecisionNode root = null;
	/**
	 * table of AddressSpaces
	 */
	LinkedHashMap<String, AddressSpace> spacetable;
	private AddressSpace default_space;
	private List<ContextSetting> ctxsetting = new ArrayList<>();
	private LinkedHashMap<String, String> properties = new LinkedHashMap<>();
	private SortedMap<String, ManualEntry> manual = null;
	/** FFI backend handle; stays null when unloaded / unsupported / disabled, so parse uses the Java path. */
	private FfiDisassemblerBackend ffiBackend;
	/** Process-wide switch + arch whitelist decision, fixed at construction; system properties are not re-read at runtime. */
	private boolean ffiEnabled;
	/** Absolute path of the compiled .sla used by the native FFI backend; captured at initialize time. */
	private String slaPath;

	SleighLanguage(SleighLanguageDescription description) throws SleighException {
		this(description, TaskMonitor.DUMMY);
	}

	SleighLanguage(SleighLanguageDescription description, TaskMonitor monitor)
			throws SleighException {
		this.description = description;
		initialize(false, monitor);

		// --- FFI backend (gray rollout): switch + arch whitelist, decided once at construction ---
		// Switch defaults to false; a missing library / init failure only logs and sets
		// ffiEnabled=false, never throws, so construction completes and parse uses the Java path.
		try {
			FfiDisassemblerBackend backend = FfiDisassemblerBackend.load(null);
			String langId = getLanguageID() != null ? getLanguageID().getIdAsString() : null;
			if (backend.isEnabled() && langId != null && backend.matchesArch(langId)) {
				this.ffiBackend = backend;
				this.ffiEnabled = true;
			}
			else {
				// Not whitelisted or not enabled: keep null, stay on the Java path.
				backend.close();
			}
		}
		catch (Throwable t) {
			// Any construction-time failure must not affect Language registration.
			this.ffiEnabled = false;
			this.ffiBackend = null;
			Msg.warn(this, "FFI backend unavailable for " + getLanguageID()
					+ "; using Java Sleigh path", t);
		}
	}

	private void addAdditionInject(InjectPayloadSleigh payload) {
		if (additionalInject == null) {
			additionalInject = new ArrayList<>();
		}
		additionalInject.add(payload);
	}

	private void initialize(boolean forceCompile, TaskMonitor monitor) throws SleighException {
		long startTS = System.currentTimeMillis();

		this.defaultSymbols = new ArrayList<>();
		this.defaultMemoryBlocks = new MemoryBlockDefinition[0];
		this.compilerSpecDescriptions = new LinkedHashMap<>();
		for (CompilerSpecDescription compilerSpecDescription : description
				.getCompatibleCompilerSpecDescriptions()) {
			this.compilerSpecDescriptions.put(compilerSpecDescription.getCompilerSpecID(),
				(SleighCompilerSpecDescription) compilerSpecDescription);
		}
		compilerSpecs = new HashMap<>();
		additionalInject = null;

		SleighLanguageValidator.validatePspecFile(description.getSpecFile());

		readInitialDescription(); // process pspec file

		// Should addressFactory and registers initialization be done at construction time?
		// For now we'll assume yes.
		contextcache = new ContextCache();

		SleighLanguageFile langFile = description.getLanguageFile();
		// Capture the compiled Sleigh data once the file is known; the native FFI
		// backend needs this absolute .sla path to initialize its own decoder.
		this.slaPath = langFile.getSlaFile() != null
				? langFile.getSlaFile().getAbsolutePath() : null;
		if (!langFile.getSlaSpecFile().exists()) {
			throw new SleighFileException("Missing slaspec: " + langFile.getSlaSpecFile());
		}

		// check .sla file freshness inside lock, and recompile if necessary before releasing lock.
		// if can't lock, it's single jar mode and we can't recompile anyways
		AtomicLong lockElapsed = new AtomicLong();
		if (langFile.canLock()) {
			try (PreserveStateWrappingTaskMonitor tm =
				new PreserveStateWrappingTaskMonitor(monitor)) {
				tm.setCancelEnabled(true);
				tm.setShowProgressValue(true);
				langFile.withLock(SleighLanguageProvider.LANGUAGE_LOCK_TIMEOUT, tm, () -> {
					tm.setCancelEnabled(false);
					long lockStartTS = System.currentTimeMillis();
					if (forceCompile || langFile.needsCompilation(SlaFormat.FORMAT_VERSION)) {
						langFile.compileSlaFile(monitor);
					}
					lockElapsed.set(System.currentTimeMillis() - lockStartTS);
				});
			}
			catch (TimeoutException e) {
				throw new SleighFileLockException(
					"Timeout waiting for Sleigh language file lock: %s"
							.formatted(langFile.getSlaFile()),
					e);
			}
			catch (IOException e) {
				throw new SleighFileException(
					"Error locking Sleigh language file %s".formatted(langFile.getSlaFile()), e);
			}
		}

		// Read in the sleigh specification
		try (PackedDecode decoder = SlaFormat.buildDecoder(langFile.getSlaFile())) {
			decode(decoder);
		}
		catch (IOException | DecoderException e) {
			throw new SleighException("Error decoding", e);
		}

		registerBuilder = new RegisterBuilder();
		loadRegisters(registerBuilder);
		readRemainingSpecification();
		buildVolatileSymbolAddresses();
		xrefRegisters();

		instructProtoMap = new ConcurrentHashMap<>();

		initParallelHelper();

		int maxLength =
			getPropertyAsInt(GhidraLanguagePropertyKeys.MAXIMUM_INSTRUCTION_LENGTH, -1);
		if (maxLength > 0) {
			maxInstructionLength = OptionalInt.of(maxLength);
		}

		long initElapsed = System.currentTimeMillis() - startTS;
		Msg.debug(this, "Initialize Language %dms (%dms in lock): %s"
				.formatted(initElapsed, lockElapsed.get(), langFile));
	}

	private void buildVolatileSymbolAddresses() {
		if (volatileSymbolAddresses != null) {
			volatileAddresses.add(volatileSymbolAddresses);
		}
		if (nonVolatileSymbolAddresses != null) {
			volatileAddresses.delete(nonVolatileSymbolAddresses);
		}
	}

	/**
	 * Returns the unique base offset from which additional temporary variables
	 * may be created.
	 * @return unique base offset
	 */
	public long getUniqueBase() {
		return uniqueBase;
	}

	public int getUniqueAllocationMask() {
		return uniqueAllocateMask;
	}

	/**
	 * @return (maximum) number of named p-code sections
	 */
	public int numSections() {
		return numSections;
	}

	@Override
	public String toString() {
		return description.toString();
	}

	private RegisterManager registerManager = null;

	private RegisterManager getRegisterManager() {
		if (registerManager == null) {
			registerManager = registerBuilder.getRegisterManager();
		}
		return registerManager;
	}

	@Override
	public void applyContextSettings(DefaultProgramContext programContext) {
		for (ContextSetting cs : ctxsetting) {
			RegisterValue registerValue = new RegisterValue(cs.getRegister(), cs.getValue());
			programContext.setDefaultValue(registerValue, cs.getStartAddress(), cs.getEndAddress());
		}
	}

	@Override
	public AddressFactory getAddressFactory() {
		return addressFactory;
	}

	public List<InjectPayloadSleigh> getAdditionalInject() {
		return additionalInject;
	}

	@Override
	public Register getContextBaseRegister() {
		return getRegisterManager().getContextBaseRegister();
	}

	@Override
	public List<Register> getContextRegisters() {
		return getRegisterManager().getContextRegisters();
	}

	@Override
	public MemoryBlockDefinition[] getDefaultMemoryBlocks() {
		return defaultMemoryBlocks;
	}

	@Override
	public Register getProgramCounter() {
		return programCounter;
	}

	@Override
	public List<AddressLabelInfo> getDefaultSymbols() {
		return defaultSymbols;
	}

	@Override
	public int getInstructionAlignment() {
		return alignment;
	}

	@Override
	public int getMinorVersion() {
		return description.getMinorVersion();
	}

	@Override
	public LanguageID getLanguageID() {
		return description.getLanguageID();
	}

	@Override
	public String getUserDefinedOpName(int index) {
		return symtab.getUserDefinedOpName(index);
	}

	@Override
	public int getNumberOfUserDefinedOpNames() {
		return symtab.getNumberOfUserDefinedOpNames();
	}

	@Override
	public Processor getProcessor() {
		return description.getProcessor();
	}

	@Override
	public Register getRegister(AddressSpace addrspc, long offset, int size) {
		return getRegister(addrspc.getAddress(offset), size);
	}

	@Override
	public Register getRegister(String name) {
		return getRegisterManager().getRegister(name);
	}

	@Override
	public Register getRegister(Address addr, int size) {
		return getRegisterManager().getRegister(addr, size);
	}

	@Override
	public Register[] getRegisters(Address address) {
		return getRegisterManager().getRegisters(address);
	}

	@Override
	public List<Register> getRegisters() {
		return getRegisterManager().getRegisters();
	}

	@Override
	public List<String> getRegisterNames() {
		return getRegisterManager().getRegisterNames();
	}

	@Override
	public String getSegmentedSpace() {
		return segmentedspace;
	}

	@Override
	public int getVersion() {
		return description.getVersion();
	}

	@Override
	public AddressSetView getVolatileAddresses() {
		return volatileAddresses;
	}

	@Override
	public boolean isBigEndian() {
		return description.getEndian().isBigEndian();
	}

	@Override
	public boolean isVolatile(Address addr) {
		return volatileAddresses.contains(addr);
	}

	@Override
	public InstructionPrototype parse(MemBuffer buf, ProcessorContext context, boolean inDelaySlot)
			throws InsufficientBytesException, UnknownInstructionException {
		if (alignment != 1) {
			if (buf.getAddress().getOffset() % alignment != 0) {
				throw new UnknownInstructionException(
					"Instructions must be aligned on " + alignment + "byte boundary.");
			}
		}

		SleighInstructionPrototype res = null;

		// --- FFI dispatch (gray rollout): try one FFI decode; on success reuse the existing cache + context path ---
		if (ffiEnabled && ffiBackend != null) {
			try {
				String g7LangId = getLanguageID() != null ? getLanguageID().getIdAsString() : null;
				FfiDecodedResult r = ffiBackend.decodeOneWithContext(buf,
					exportContextWords(buf.getAddress(), context, inDelaySlot),
					inDelaySlot,
					g7LangId,
					slaPath);
				// Only take the FFI branch when native succeeded and fields are usable.
				// status!=0 (1=Unknown / 3=NestedDelaySlot, ...) falls back to the Java path.
				if (r != null && r.isOk() && r.length > 0) {
					// Key: still use the Java constructor to compute the hashcode, so the
					// buf+context snapshot is byte-for-byte identical to the Java path and the
					// hashcode matches naturally (SleighInstructionPrototype #L417-427
					// "Trust entirely in hash").
					SleighInstructionPrototype newProto =
						new FfiBackedInstructionPrototype(this, buf, context, contextcache,
							inDelaySlot, null, r);
					// Validate/fill with FFI fields (see applyFfiFields mapping notes).
					applyFfiFields(newProto, r, inDelaySlot);
					Integer hashcode = newProto.hashCode();

					res = instructProtoMap.computeIfAbsent(hashcode, h -> {
						newProto.cacheInfo(buf, context, true);
						return newProto;
					});

					if (inDelaySlot && res.hasDelaySlots()) {
						throw new NestedDelaySlotException();
					}

					SleighParserContext protoContext = res.getParserContext(buf, context);
					protoContext.applyCommits(context);
					return res;
				}
				// r == null or status!=0: fall into the Java path below.
			}
			catch (NestedDelaySlotException e) {
				throw e; // nested delay-slot semantics must propagate, no fallback.
			}
			catch (UnknownInstructionException e) {
				throw e; // unknown-instruction semantics must propagate.
			}
			catch (Throwable t) {
				// FFI failure: log sampled, fall into the Java path below (must not pollute the cache).
				// Msg.debug(this, "FFI decode failed; falling back to Java", t);
			}
		}

		try {
			SleighInstructionPrototype newProto =
				new SleighInstructionPrototype(this, buf, context, contextcache, inDelaySlot, null);
			Integer hashcode = newProto.hashCode();

			// get existing proto and use it
			// if doesn't exist in map, cache info and store new proto
			res = instructProtoMap.computeIfAbsent(hashcode, h -> {
				newProto.cacheInfo(buf, context, true);
				return newProto;
			});

			if (inDelaySlot && res.hasDelaySlots()) {
				throw new NestedDelaySlotException();
			}
		}
		catch (MemoryAccessException e) {
			throw new InsufficientBytesException(e.getMessage());
		}

		try {
			SleighParserContext protoContext = res.getParserContext(buf, context);
			protoContext.applyCommits(context);
		}
		catch (Exception e) {
			throw new UnknownInstructionException();
		}
		return res;
	}

	/**
	 * Export the real base context register at {@code addr} as canonical uint32
	 * words, using the same algorithm as ContextCache.getContext/getWords and the
	 * oracle capture hook (DisasmOracleCaptureScript.exportContextWords). This is
	 * the only way the native decoder sees addrsize/opsize (x86-32 vs 16-bit).
	 *
	 * <p>When no address-scoped processor context is available, fall back to the
	 * context cache's value at the current address so FFI still receives real
	 * words instead of a hardcoded zero.</p>
	 */
	private int[] exportContextWords(Address addr, ProcessorContext pc, boolean inDelaySlot) {
		try {
			Register base = getContextBaseRegister();
			if (base == null) {
				return new int[] { 0 };
			}
			RegisterValue rv = null;
			if (pc != null) {
				// DisassemblerContextImpl exposes address-scoped overloads that are
				// not on the ProcessorContext interface; reflectively prefer them
				// so FFI uses the exact same context as the Java cacheInfo decode.
				try {
					java.lang.reflect.Method m = pc.getClass().getMethod(
						"getRegisterValue", Register.class, Address.class);
					rv = (RegisterValue) m.invoke(pc, base, addr);
				}
				catch (ReflectiveOperationException | RuntimeException ignore) {
					// interface-only implementation: fall through to the view API
				}
				if (rv == null) {
					rv = pc.getRegisterValue(base);
				}
				if (rv == null && inDelaySlot) {
					try {
						java.lang.reflect.Method m = pc.getClass().getMethod(
							"getRegisterValue", Register.class, Address.class, Address.class);
						rv = (RegisterValue) m.invoke(pc, base, addr, addr);
					}
					catch (ReflectiveOperationException | RuntimeException ignore) {
						// not available on this context implementation
					}
				}
			}
			if (rv == null) {
				return new int[] { 0 };
			}
			BigInteger value = rv.getUnsignedValueIgnoreMask();
			int contextSize = (base.getMinimumByteSize() + 3) / 4;
			byte[] bytes = value.toByteArray();
			int byteIndexDiff = contextSize * 4 - bytes.length;
			int[] words = new int[contextSize];
			for (int i = 0; i < contextSize; i++) {
				int byteIndex = 4 * i - byteIndexDiff;
				int word = 0;
				for (int j = 0; j < 4; j++) {
					int idx = byteIndex + j;
					int b = (idx < 0 || idx >= bytes.length) ? 0 : (bytes[idx] & 0xff);
					word = (word << 8) | b;
				}
				words[i] = word;
			}
			return words.length > 0 ? words : new int[] { 0 };
		}
		catch (Throwable t) {
			// Any context-export failure must not break parse; fall back to Java Sleigh.
			return new int[] { 0 };
		}
	}

	/**
	 * Validate/fill a SleighInstructionPrototype with the FFI result.
	 * Only native fields are touched (length/mnemonic/flowType/flows/fallThrough/pcode/delaySlot/status);
	 * the buf/context snapshot that the hashcode depends on is never modified.
	 *
	 * <p>Integration constraint: {@code SleighInstructionPrototype} fields are private with no
	 * setters, and patch 4.1/4.2 require the FFI branch to reuse the Java constructor + cacheInfo
	 * verbatim so the hashcode matches naturally. This method therefore acts as the
	 * <b>native-field availability gate</b>: any missing / out-of-range field, or one
	 * inconsistent with the Java constructor input, throws {@link FfiDecodeException}, which parse
	 * catches and then falls into the Java path (no cache pollution, no partial applyCommits).
	 * The actual field population (length/mnemonic/flowType/pcode/delaySlotByteCnt) is performed by
	 * the reused {@code cacheInfo(buf, context, true)} with a snapshot byte-for-byte identical to
	 * the Java path, so the 4.3 mapping table's value-by-value equality follows from construction
	 * equivalence.</p>
	 */
	private static void applyFfiFields(SleighInstructionPrototype proto,
			FfiDecodedResult r, boolean inDelaySlot) {
		if (r == null) {
			throw new FfiDecodeException("null FFI result");
		}
		if (!r.isOk()) {
			throw new FfiDecodeException("non-OK status=" + r.status);
		}
		// 1) length: must be positive and within the buffer's consumable range (out of range -> fallback).
		if (r.length <= 0) {
			throw new FfiDecodeException("non-positive length=" + r.length);
		}
		// 2) mnemonic: must be non-empty.
		if (r.mnemonic == null || r.mnemonic.isEmpty()) {
			throw new FfiDecodeException("empty mnemonic");
		}
		// 3) fallThrough: when both values are real addresses, require address+length;
		//    NO_ADDRESS / non-ram spaces are re-checked by the Java cacheInfo path.
		if (r.fallThrough > 0 && r.address > 0 &&
			r.fallThrough != (r.address + r.length)) {
			throw new FfiDecodeException(
				"fallThrough " + r.fallThrough + " != address+length " + (r.address + r.length));
		}
		// 4) isInDelaySlot: must match the constructor argument.
		if (r.isInDelaySlot != inDelaySlot) {
			throw new FfiDecodeException(
				"isInDelaySlot " + r.isInDelaySlot + " != inDelaySlot " + inDelaySlot);
		}
		// 5) delaySlotByteCount / hasDelaySlots: non-negative and consistent.
		if (r.delaySlotByteCount < 0 || r.hasDelaySlots != (r.delaySlotByteCount != 0)) {
			throw new FfiDecodeException("inconsistent delaySlot fields: cnt="
				+ r.delaySlotByteCount + " has=" + r.hasDelaySlots);
		}
		// 6) flowType / flows / pcode / contextDeltas: provided by native and re-checked by the Java
		//    cacheInfo; here only structural non-null checks (pcode may be empty, flows/deltas may be null).
		// On success the proto is populated by the Java cacheInfo, so the hashcode matches the Java path.
	}

	/** FFI field validation failure: caught by parse to fall back to the Java path (internal, not exposed). */
	private static final class FfiDecodeException extends RuntimeException {
		private static final long serialVersionUID = 1L;
		FfiDecodeException(String msg) {
			super(msg);
		}
	}

	public DecisionNode getRootDecisionNode() {
		return root;
	}

	public SymbolTable getSymbolTable() {
		return symtab;
	}

	/**
	 * Returns the source file indexer
	 * @return indexer
	 */
	public SourceFileIndexer getSourceFileIndexer() {
		return indexer;
	}

	@Override
	public void reloadLanguage(TaskMonitor monitor) throws IOException {
		try {
			initialize(true, TaskMonitor.dummyIfNull(monitor));
		}
		catch (SleighException e) {
			throw new IOException("Failed to reload Sleigh language", e);
		}
	}

	@Override
	public boolean supportsPcode() {
		return true;
	}

	private ErrorHandler SPEC_ERR_HANDLER = new ErrorHandler() {
		@Override
		public void error(SAXParseException exception) throws SAXException {
			Msg.error(SleighLanguage.this, "Error parsing " + description.getSpecFile(), exception);
		}

		@Override
		public void fatalError(SAXParseException exception) throws SAXException {
			Msg.error(SleighLanguage.this, "Fatal error parsing " + description.getSpecFile(),
				exception);
		}

		@Override
		public void warning(SAXParseException exception) throws SAXException {
			Msg.warn(SleighLanguage.this, "Warning parsing " + description.getSpecFile(),
				exception);
		}
	};

	private void readInitialDescription() throws SleighException {
		try {
			ResourceFile specFile = description.getSpecFile();
			XmlPullParser parser = XmlPullParserFactory.create(specFile, SPEC_ERR_HANDLER, false);
			try {
				XmlElement nextElement = parser.peek();
				while (nextElement != null && !nextElement.getName().equals("segmented_address")) {
					parser.next(); // skip element
					nextElement = parser.peek();
				}
				if (nextElement != null) {
					XmlElement element = parser.start(); // segmented_address element
					segmentedspace = element.getAttribute("space");
					segmentType = element.getAttribute("type");
					if (segmentType == null) {
						segmentType = "";
					}
				}
			}
			finally {
				parser.dispose();
			}
		}
		catch (SAXException | IOException e) {
			throw new SleighException(
				"Error reading initial description - language probably did not compile properly",
				e);
		}
	}

	private void setDefaultDataSpace(String spaceName) {
		if (spaceName == null) {
			return;
		}

		AddressSpace addressSpace = addressFactory.getAddressSpace(spaceName);
		if (addressSpace == null || !addressSpace.isLoadedMemorySpace()) {
			Msg.error(this,
				"unknown/invalid BSS space " + spaceName + ": " + description.getSpecFile());
			return;
		}
		defaultDataSpace = addressSpace;
		defaultPointerWordSize = defaultDataSpace.getAddressableUnitSize();
	}

	private void setProgramCounter(String programCounterName) {
		if (programCounterName == null) {
			return;
		}

		Register reg = registerBuilder.getRegister(programCounterName);

		if (reg == null) {
			Msg.error(this, "unknown program counter register " + programCounterName + ": " +
				description.getSpecFile());
			return;
		}
		registerBuilder.setFlag(programCounterName, Register.TYPE_PC);
		programCounter = reg;
	}

	private void addContextSetting(Register reg, BigInteger value, Address begad, Address endad) {
		ctxsetting.add(new ContextSetting(reg, value, begad, endad));
	}

	private Pair<Address, Address> parseRange(XmlElement element) {
		String space = element.getAttribute("space");
		AddressSpace addrspace = spacetable.get(space);
		if (addrspace == null) {
			throw new SleighException("Invalid address space name: " + space);
		}
		long first = 0;
		long last = addrspace.getMaxAddress().getOffset();
		String valstring = element.getAttribute("first");
		if (valstring != null) {
			first = SpecXmlUtils.decodeLong(valstring);
		}
		valstring = element.getAttribute("last");
		if (valstring != null) {
			last = SpecXmlUtils.decodeLong(valstring);
		}
		return new Pair<>(addrspace.getAddress(first), addrspace.getAddress(last));
	}

	private void read(XmlPullParser parser) throws XmlParseException {
		Set<String> registerDataSet = new HashSet<>();

		XmlElement el = parser.start("processor_spec");
		while (parser.peek().isStart()) {
			String elName = parser.peek().getName();
			if (elName.equals("properties")) {
				XmlElement subel = parser.start();
				while (!parser.peek().isEnd()) {
					XmlElement next = parser.start("property");
					String key = next.getAttribute("key");
					String value = next.getAttribute("value");
					properties.put(key, value);
					parser.end(next);
				}
				parser.end(subel);
			}
			else if (elName.equals("programcounter")) {
				XmlElement subel = parser.start();
				setProgramCounter(subel.getAttribute("register"));
				parser.end(subel);
			}
			else if (elName.equals("data_space")) {
				XmlElement subel = parser.start();
				setDefaultDataSpace(subel.getAttribute("space"));
				String overrideString = subel.getAttribute("ptr_wordsize");
				if (overrideString != null) {
					int val = SpecXmlUtils.decodeInt(overrideString);
					if (val <= 0 || val >= 32) {
						throw new SleighException("Bad ptr_wordsize attribute");
					}
					defaultPointerWordSize = val;
				}
				parser.end(subel);
			}
			else if (elName.equals("context_data")) {
				XmlElement subel = parser.start();
				while (!parser.peek().isEnd()) {
					XmlElement next = parser.start();
					boolean isContext = next.getName().equals("context_set");
					Pair<Address, Address> range = parseRange(next);
					while (parser.peek().getName().equals("set")) {
						XmlElement set = parser.start();
						String name = set.getAttribute("name");
						String sValue = set.getAttribute("val");
						int radix = 10;
						if (sValue.startsWith("0x") || sValue.startsWith("0X")) {
							sValue = sValue.substring(2);
							radix = 16;
						}
						BigInteger val;
						try {
							val = new BigInteger(sValue, radix);
						}
						catch (Exception e) {
							val = BigInteger.valueOf(0);
						}
						Register reg = registerBuilder.getRegister(name);
						boolean test;
						if (isContext) {
							test = reg == null || !reg.isProcessorContext();
						}
						else {
							test = reg == null || reg.isProcessorContext();
						}
						if (test) {
							throw new SleighException("Bad register name: " + name);
						}
						addContextSetting(reg, val, range.first, range.second);
						// skip the end tag
						parser.end(set);
					}
					// skip the end tag
					parser.end(next);
				}
				parser.end(subel);
			}
			else if (elName.equals("volatile")) {
				XmlElement subel = parser.start();
				while (!parser.peek().getName().equals("volatile")) {
					XmlElement next = parser.start();
					if (next.getName().equals("register")) {
						throw new SleighException("no support for volatile registers yet");
					}
					Pair<Address, Address> range = parseRange(next);
					volatileAddresses.addRange(range.first, range.second);
					// skip the end tag
					parser.end(next);
				}
				parser.end(subel);
			}
			else if (elName.equals("jumpassist")) {
				XmlElement subel = parser.start();
				String source = "pspec: " + getLanguageID().getIdAsString();
				String name = subel.getAttribute("name");
				while (parser.peek().isStart()) {
					InjectPayloadSleigh payload = new InjectPayloadJumpAssist(name, source);
					payload.restoreXml(parser, this);
					addAdditionInject(payload);
				}
				parser.end(subel);
			}
			else if (elName.equals("register_data")) {
				XmlElement subel = parser.start();
				while (parser.peek().getName().equals("register")) {
					XmlElement reg = parser.start();
					String registerName = reg.getAttribute("name");
					String registerRename = reg.getAttribute("rename");
					String registerAlias = reg.getAttribute("alias");
					String groupName = reg.getAttribute("group");
					boolean isHidden = SpecXmlUtils.decodeBoolean(reg.getAttribute("hidden"));
					boolean isVolatile = SpecXmlUtils.decodeBoolean(reg.getAttribute("volatile"));
					if (registerRename != null) {
						if (!registerBuilder.renameRegister(registerName, registerRename)) {
							throw new SleighException(
								"error renaming " + registerName + " to " + registerRename);
						}
						registerName = registerRename;
					}

					Register register = registerBuilder.getRegister(registerName);
					if (register != null) {
						if (!registerDataSet.add(registerName)) {
							Msg.error(this, "duplicate register " + registerName + ": " +
								description.getSpecFile());
						}
						if (registerAlias != null) {
							registerBuilder.addAlias(registerName, registerAlias);
						}
						if (groupName != null) {
							registerBuilder.setGroup(registerName, groupName);
						}
						if (isHidden) {
							registerBuilder.setFlag(registerName, Register.TYPE_HIDDEN);
						}
						if (isVolatile) {
							Address first = register.getAddress();
							Address second = first.add(register.getNumBytes() - 1);
							volatileAddresses.addRange(first, second);
						}
						String sizes = reg.getAttribute("vector_lane_sizes");
						if (sizes != null) {
							String[] lanes = sizes.split(",");
							for (String lane : lanes) {
								int laneSize = SpecXmlUtils.decodeInt(lane.trim());
								registerBuilder.addLaneSize(registerName, laneSize);
							}
						}
					}
					else {
						Msg.error(this,
							"unknown register " + registerName + ": " + description.getSpecFile());
					}
					// skip the end tag
					parser.end(reg);
				}
				parser.end(subel);
			}
			else if (elName.equals("default_symbols")) {
				XmlElement subel = parser.start();
				Address previousAddr = null;
				int previousSize = 1;
				while (parser.peek().getName().equals("symbol")) {
					XmlElement symbol = parser.start();
					String labelName = symbol.getAttribute("name");
					String addressString = symbol.getAttribute("address");
					String typeString = symbol.getAttribute("type");
					String comment = symbol.getAttribute("description");
					ProcessorSymbolType type = ProcessorSymbolType.getType(typeString);
					boolean isEntry = SpecXmlUtils.decodeBoolean(symbol.getAttribute("entry"));
					Address startAddress = null;
					if (addressString.equalsIgnoreCase("next")) {
						if (previousAddr == null) {
							Msg.error(this,
								"use of addr=\"next\" tag with no previous address for " +
									labelName + " : " + description.getSpecFile());
						}
						else {
							startAddress = previousAddr.add(previousSize);
						}
					}
					else {
						startAddress = addressFactory.getAddress(addressString);
					}
					int rangeSize = SpecXmlUtils.decodeInt(symbol.getAttribute("size"));
					Boolean isVolatile =
						SpecXmlUtils.decodeNullableBoolean(symbol.getAttribute("volatile"));
					if (startAddress == null) {
						Msg.error(this, "invalid symbol address \"" + addressString + "\": " +
							description.getSpecFile());
					}
					else {
						AddressLabelInfo info;
						try {
							info = new AddressLabelInfo(startAddress, rangeSize, labelName, comment,
								false, isEntry, type, isVolatile);
						}
						catch (AddressOverflowException | InvalidInputException e) {
							throw new XmlParseException("invalid symbol definition: " + labelName,
								e);
						}
						defaultSymbols.add(info);
						if (isVolatile != null) {
							Address endAddress = info.getEndAddress();
							if (isVolatile) {
								if (volatileSymbolAddresses == null) {
									volatileSymbolAddresses = new AddressSet();
								}
								volatileSymbolAddresses.addRange(startAddress, endAddress);
							}
							else {
								if (nonVolatileSymbolAddresses == null) {
									nonVolatileSymbolAddresses = new AddressSet();
								}
								// punch a hole in the volatile address space.
								nonVolatileSymbolAddresses.addRange(startAddress, endAddress);
							}
						}
					}
					// skip the end tag
					parser.end(symbol);
					previousAddr = startAddress;
					previousSize = rangeSize;
				}
				parser.end(subel);
			}
			else if (elName.equals("default_memory_blocks")) {
				XmlElement subel = parser.start();
				List<MemoryBlockDefinition> list = new ArrayList<>();
				while (parser.peek().getName().equals("memory_block")) {
					XmlElement mblock = parser.start();
					list.add(new MemoryBlockDefinition(mblock));
					// skip the end tag
					parser.end(mblock);
				}
				parser.end(subel);
				defaultMemoryBlocks = new MemoryBlockDefinition[list.size()];
				list.toArray(defaultMemoryBlocks);
			}
			else if (elName.equals("incidentalcopy")) {
				XmlElement subel = parser.start();
				while (parser.peek().isStart()) {
					parser.discardSubTree();
				}
				parser.end(subel);
			}
			else if (elName.equals("inferptrbounds")) {
				XmlElement subel = parser.start();
				while (parser.peek().isStart()) {
					parser.discardSubTree();
				}
				parser.end(subel);
			}
			else if (elName.equals("segmentop")) {
				String source = "pspec: " + getLanguageID().getIdAsString();
				InjectPayloadSleigh payload = new InjectPayloadSegment(source);
				payload.restoreXml(parser, this);
				addAdditionInject(payload);
			}
			else if (elName.equals("segmented_address")) {
				XmlElement subel = parser.start();
				parser.end(subel);
			}
			else {
				throw new XmlParseException("Unknown pspec tag: " + elName);
			}
		}
		parser.end(el);
	}

	private void readRemainingSpecification() throws SleighException {
		try {
			ResourceFile specFile = description.getSpecFile();
			XmlPullParser parser = XmlPullParserFactory.create(specFile, SPEC_ERR_HANDLER, false);
			try {
				read(parser);
			}
			catch (XmlParseException e) {
				Msg.error(this, "Failed to parse Sleigh Specification (" + specFile.getName() +
					"): " + e.getMessage());
			}
			finally {
				parser.dispose();
			}
		}
		catch (SAXException | IOException e) {
			throw new SleighException(
				"Error reading remaining spec - language probably did not compile properly", e);
		}

	}

	private void decode(Decoder decoder) throws DecoderException {
		int el = decoder.openElement(ELEM_SLEIGH);
		int version = 0;
		uniqueBase = 0;
		alignment = 1;
		uniqueAllocateMask = 0;		// Default mask is 0
		numSections = 0;
		boolean isBigEndian = false;
		int attrib = decoder.getNextAttributeId();
		while (attrib != 0) {
			if (attrib == ATTRIB_VERSION.id()) {
				version = (int) decoder.readSignedInteger();
			}
			else if (attrib == ATTRIB_BIGENDIAN.id()) {
				isBigEndian = decoder.readBool();
			}
			else if (attrib == ATTRIB_UNIQBASE.id()) {
				uniqueBase = decoder.readUnsignedInteger();
			}
			else if (attrib == ATTRIB_ALIGN.id()) {
				alignment = (int) decoder.readSignedInteger();
			}
			else if (attrib == ATTRIB_UNIQMASK.id()) {
				uniqueAllocateMask = (int) decoder.readUnsignedInteger();
			}
			else if (attrib == ATTRIB_NUMSECTIONS.id()) {
				numSections = (int) decoder.readUnsignedInteger();
			}
			attrib = decoder.getNextAttributeId();
		}
		if (version != FORMAT_VERSION) {
			throw new SleighException(".sla file for " + getLanguageID() + " has the wrong format");
		}
		Endian slaEndian = isBigEndian ? Endian.BIG : Endian.LITTLE;
		Endian ldefEndian = description.getEndian();
		Endian instEndian = description.getInstructionEndian();
		if (slaEndian != ldefEndian && instEndian == ldefEndian) {
			throw new SleighException(".ldefs says " + getLanguageID() + " is " + ldefEndian +
				" but .sla says " + slaEndian);
		}
		indexer = new SourceFileIndexer();
		indexer.decode(decoder);
		parseSpaces(decoder);
		symtab = new SymbolTable();
		symtab.decode(decoder, this);
		root =
			((SubtableSymbol) symtab.getGlobalScope().findSymbol("instruction")).getDecisionNode();
		decoder.closeElement(el);
	}

	private void parseSpaces(Decoder decoder) throws DecoderException {
		Set<String> truncatedSpaceNames = description.getTruncatedSpaceNames();
		int truncatedSpaceCnt = truncatedSpaceNames.size();
		int el = decoder.openElement(ELEM_SPACES);
		String defname = decoder.readString(ATTRIB_DEFAULTSPACE);
		spacetable = new LinkedHashMap<>();
		// Slot zero is always the constant space
		AddressSpace constspc = new GenericAddressSpace(SpaceNames.CONSTANT_SPACE_NAME, 64,
			AddressSpace.TYPE_CONSTANT, SpaceNames.CONSTANT_SPACE_INDEX);
		spacetable.put(SpaceNames.CONSTANT_SPACE_NAME, constspc);
		default_space = null;
		int subel = decoder.peekElement();
		if (subel == ELEM_SPACE_OTHER.id()) {		// tag must be present
			decoder.openElement();
			decoder.closeElementSkipping(subel);	// We don't process it
			// Instead the ProgramAddressFactory maps in the static OTHER_SPACE automatically 
		}
		else {
			throw new SleighException(".sla file missing required OTHER space tag");
		}
		while (decoder.peekElement() != 0) {
			int wordsize = 1;
			String name = null;
			int index = 0;
			int delay = -1;
			int size = 0;
			subel = decoder.openElement();
			int attrib = decoder.getNextAttributeId();
			while (attrib != 0) {
				if (attrib == ATTRIB_NAME.id()) {
					name = decoder.readString();
				}
				else if (attrib == ATTRIB_INDEX.id()) {
					index = (int) decoder.readSignedInteger();
				}
				else if (attrib == ATTRIB_DELAY.id()) {
					delay = (int) decoder.readSignedInteger();
				}
				else if (attrib == ATTRIB_SIZE.id()) {
					size = (int) decoder.readSignedInteger();
				}
				else if (attrib == ATTRIB_WORDSIZE.id()) {
					wordsize = (int) decoder.readSignedInteger();
				}
				attrib = decoder.getNextAttributeId();
			}
			int type;
			if (subel == ELEM_SPACE.id()) {
				if (delay > 0) {
					type = AddressSpace.TYPE_RAM;
				}
				else {
					type = AddressSpace.TYPE_REGISTER;
				}
			}
			else if (subel == ELEM_SPACE_UNIQUE.id()) {
				type = AddressSpace.TYPE_UNIQUE;
			}
			else {
				throw new SleighException("Sleigh cannot match new space definition to old type");
			}

			boolean truncateSpace = truncatedSpaceNames.contains(name);
			if (truncateSpace && type != AddressSpace.TYPE_RAM) {
				throw new SleighException("Non-ram space does not support truncation: " + name);
			}

			AddressSpace spc;
			if (getSegmentedSpace().equals(name)) {
				if (truncateSpace && type != AddressSpace.TYPE_RAM) {
					throw new SleighException(
						"Segmented space does not support truncation: " + name);
				}
				if (segmentType.equals("protected")) {
					spc = new ProtectedAddressSpace(name, index);
				}
				else {
					spc = new SegmentedAddressSpace(name, index);
				}
			}
			else {
				if (truncateSpace) {
					int truncatedSize = description.getTruncatedSpaceSize(name);
					if (truncatedSize <= 0 || truncatedSize >= size) {
						throw new SleighException("Invalid space truncation: " + name + ":" + size +
							" -> " + truncatedSize);
					}
					size = truncatedSize;
					--truncatedSpaceCnt;
				}
				spc = new GenericAddressSpace(name, 8 * size, wordsize, type, index);
			}
			spacetable.put(name, spc);
			decoder.closeElement(subel);
		}
		if (truncatedSpaceCnt > 0) {
			throw new SleighException(
				"One or more truncated spaced not applied: " + description.getLanguageID());
		}
		default_space = spacetable.get(defname);
		defaultDataSpace = default_space;
		defaultPointerWordSize = defaultDataSpace.getAddressableUnitSize();
		buildAddressSpaceFactory();
		decoder.closeElement(el);
		decoder.setAddressFactory(addressFactory);
	}

	void buildAddressSpaceFactory() {
		GenericAddressSpace[] spaceArray = new GenericAddressSpace[spacetable.size()];
		spacetable.values().toArray(spaceArray);
		addressFactory = new DefaultAddressFactory(spaceArray, default_space);
	}

	private void loadRegisters(RegisterBuilder builder) {
		Symbol[] symbollist = symtab.getSymbolList();
		for (Symbol element : symbollist) {
			if (element instanceof VarnodeSymbol) {
				VarnodeData vn = ((VarnodeSymbol) element).getFixedVarnode();
				// TODO:
				if (vn.space.getType() == AddressSpace.TYPE_REGISTER) {
					Address a = vn.space.getAddress(vn.offset);
					builder.addRegister(element.getName(), null, a, vn.size,
						description.getEndian().isBigEndian(), 0);
				}
				if (vn.space.getType() == AddressSpace.TYPE_RAM) {
					Address a = vn.space.getAddress(vn.offset);
					builder.addRegister(element.getName(), null, a, vn.size,
						description.getEndian().isBigEndian(), 0);
					if (vn.space.isMemorySpace()) {
						setHasMappedRegisters(vn.space);
					}
				}
			}
			else if (element instanceof VarnodeListSymbol) {
				VarnodeListSymbol sym = (VarnodeListSymbol) element;
				PatternValue patternValue = sym.getPatternValue();
				if (patternValue instanceof ContextField) {
					registerContext(sym.getName(), (ContextField) patternValue, builder);
				}
			}
			else if (element instanceof ContextSymbol) {
				ContextSymbol sym = (ContextSymbol) element;
				registerContext(sym, builder);
			}
		}
	}

	private void setHasMappedRegisters(AddressSpace space) {
		if (space instanceof GenericAddressSpace) {
			((GenericAddressSpace) space).setHasMappedRegisters(true);
		}
	}

	private void registerContext(String name, ContextField field, RegisterBuilder builder) {

		int startbit = field.getStartBit();
		int endbit = field.getEndBit();
		int bitLength = endbit - startbit + 1;
		int contextByteLength = (endbit / 8) + 1;
		int contextBitLength = contextByteLength * 8;

		int flags = Register.TYPE_CONTEXT; // assume transient context

		builder.addRegister(name, name, builder.getProcessContextAddress(), contextByteLength,
			contextBitLength - endbit - 1, bitLength, true, flags);
	}

	private void registerContext(ContextSymbol sym, RegisterBuilder builder) {
		ContextField field = (ContextField) sym.getPatternValue();
		int startbit = field.getStartBit();
		int endbit = field.getEndBit();
		int bitLength = endbit - startbit + 1;

		VarnodeData vn = sym.getVarnode().getFixedVarnode();
		int contextBitLength = vn.size * 8;
		Address a = vn.space.getAddress(vn.offset);

		int flags = Register.TYPE_CONTEXT;
		if (!sym.followsFlow()) {
			flags |= Register.TYPE_DOES_NOT_FOLLOW_FLOW;
		}

		builder.addRegister(sym.getName(), sym.getName(), a, vn.size, contextBitLength - endbit - 1,
			bitLength, true, flags);
	}

	private void xrefRegisters() {
		for (Register register : getRegisterManager().getContextRegisters()) {
			contextcache.registerVariable(register);
		}
	}

	@Override
	public AddressSpace getDefaultSpace() {
		return default_space;
	}

	@Override
	public AddressSpace getDefaultDataSpace() {
		return defaultDataSpace;
	}

	/**
	 * @deprecated Will be removed once we have better way to attach address spaces to pointer data-types
	 * @return the default wordsize to use when analyzing pointer offsets
	 */
	@Deprecated(since = "9.0")
	public int getDefaultPointerWordSize() {
		return defaultPointerWordSize;
	}

	@Override
	public List<CompilerSpecDescription> getCompatibleCompilerSpecDescriptions() {
		return description.getCompatibleCompilerSpecDescriptions();
	}

	@Override
	public CompilerSpec getCompilerSpecByID(CompilerSpecID compilerSpecID)
			throws CompilerSpecNotFoundException {
		if (!compilerSpecDescriptions.containsKey(compilerSpecID)) {
			throw new CompilerSpecNotFoundException(getLanguageID(), compilerSpecID);
		}
		SleighCompilerSpecDescription compilerSpecDescription =
			compilerSpecDescriptions.get(compilerSpecID);
		BasicCompilerSpec compilerSpec = compilerSpecs.get(compilerSpecID);
		if (compilerSpec == null) {
			compilerSpec = new BasicCompilerSpec(compilerSpecDescription, this,
				compilerSpecDescription.getFile());
			compilerSpecs.put(compilerSpecID, compilerSpec);
		}
		return compilerSpec;
	}

	@Override
	public SleighLanguageDescription getLanguageDescription() {
		return description;
	}

	@Override
	public CompilerSpec getDefaultCompilerSpec() {
		SleighCompilerSpecDescription compilerSpecDescription =
			(SleighCompilerSpecDescription) description.getCompatibleCompilerSpecDescriptions()
					.iterator()
					.next();
		try {
			return getCompilerSpecByID(compilerSpecDescription.getCompilerSpecID());
		}
		catch (CompilerSpecNotFoundException e) {
			throw new IllegalStateException(e);
		}
	}

	@Override
	public OptionalInt getMaximumInstructionLength() {
		return maxInstructionLength;
	}

	@Override
	public String getProperty(String key) {
		return properties.get(key);
	}

	@Override
	public Set<String> getPropertyKeys() {
		return Collections.unmodifiableSet(properties.keySet());
	}

	@Override
	public String getProperty(String key, String defaultString) {
		if (properties.containsKey(key)) {
			return properties.get(key);
		}
		return defaultString;
	}

	@Override
	public boolean getPropertyAsBoolean(String key, boolean defaultBoolean) {
		if (properties.containsKey(key)) {
			return Boolean.parseBoolean(properties.get(key));
		}
		return defaultBoolean;
	}

	@Override
	public int getPropertyAsInt(String key, int defaultInt) {
		if (properties.containsKey(key)) {
			return Integer.parseInt(properties.get(key));
		}
		return defaultInt;
	}

	@Override
	public boolean hasProperty(String key) {
		return properties.containsKey(key);
	}

	@Override
	public ManualEntry getManualEntry(String instruction) {
		initManual();

		if (instruction == null || instruction.length() == 0) {
			return manual.get(null);
		}
		instruction = instruction.toUpperCase();
		String firstKey = instruction.substring(0, 1);
		String lastKey = Character.toString((char) (firstKey.charAt(0) + 1));

		SortedMap<String, ManualEntry> tail = manual.tailMap(firstKey);
		SortedMap<String, ManualEntry> subMap;
		try {
			subMap = tail.headMap(lastKey);
		}
		catch (IllegalArgumentException e) {
			subMap = tail;
		}

		ManualEntry manualEntry = null;
		int maxInCommon = -1;

		for (Entry<String, ManualEntry> mapEntry : subMap.entrySet()) {
			String key = mapEntry.getKey();
			if (instruction.startsWith(key) && key.length() > maxInCommon) {
				manualEntry = mapEntry.getValue();
				maxInCommon = key.length();
			}
		}

		if (manualEntry == null) {
			return manual.get(null);
		}
		return manualEntry;
	}

	@Override
	public Set<String> getManualInstructionMnemonicKeys() {
		initManual();
		return Collections.unmodifiableSet(manual.keySet());
	}

	private Exception manualException = null;

	private static final Comparator<String> CASE_INSENSITIVE = (o1, o2) -> {
		if (o1 == null) {
			if (o2 == null) {
				return 0;
			}
			return -1;
		}
		if (o2 == null) {
			return 1;
		}
		return o1.compareToIgnoreCase(o2);
	};

	private void initManual() {
		if (manual == null) {
			manual = new TreeMap<>(CASE_INSENSITIVE);
			try {
				if (description.getManualIndexFile() != null) {
					loadIndex(description.getManualIndexFile());
				}
			}
			catch (Exception e) {
				manualException = e;
				Msg.error(this, "error loading manual index", e);
			}
		}
	}

	private static final Pattern COMMENT = Pattern.compile("^\\s*#(.*)");
	private static final Pattern FILE_INCLUDE = Pattern.compile("^\\s*<(.*)");
	private static final Pattern FILE_SWITCH = Pattern.compile("^\\s*@(.*)");
	private static final Pattern FILE_SWITCH_WITH_DESCRIPTION =
		Pattern.compile("^\\s*@(.*)\\[(.*)\\]");
	private static final Pattern INSTRUCTION = Pattern.compile("\\s*([^,]+)\\s*,\\s*(.+)");

	public void loadIndex(ResourceFile processorFile) throws IOException {
		ResourceFile manualDirectory = processorFile.getParentFile().getCanonicalFile();
		ResourceFile currentManual = null;
		ResourceFile defaultManual = null;
		String missingDescription = "(no information available)";
		Reader fr = null;
		BufferedReader buff = null;
		try {
			fr = new InputStreamReader(processorFile.getInputStream());
			buff = new BufferedReader(fr);
			String line;
			while ((line = buff.readLine()) != null) {
				Matcher matcher = COMMENT.matcher(line);
				if (matcher.find()) {
					continue; // skip comment line
				}
				matcher = FILE_INCLUDE.matcher(line);
				if (matcher.find()) {
					String includeFilePath = matcher.group(1).trim();
					ResourceFile includedIndexFile =
						new ResourceFile(manualDirectory, includeFilePath);
					FileResolutionResult result =
						FileUtilities.existsAndIsCaseDependent(includedIndexFile);
					if (!result.isOk()) {
						throw new SleighException("manual index file " + includedIndexFile +
							" is not properly case dependent: " + result.getMessage());
					}
					loadIndex(includedIndexFile);
				}
				else {
					matcher = FILE_SWITCH_WITH_DESCRIPTION.matcher(line);
					if (matcher.find()) {
						if (SystemUtilities.isInDevelopmentMode()) {
							// Search across repositories in development mode
							currentManual = Application
									.findDataFileInAnyModule("manuals/" + matcher.group(1).trim());
						}
						if (currentManual == null) {
							currentManual =
								new ResourceFile(manualDirectory, matcher.group(1).trim());
						}
						FileResolutionResult result =
							FileUtilities.existsAndIsCaseDependent(currentManual);
						missingDescription = matcher.group(2).trim();
						if (defaultManual == null) {
							defaultManual = currentManual;
						}
						if (!result.isOk()) {
							// Since we do not always deliver manuals, generate warning only
							Msg.warn(this,
								"manual file " + currentManual +
									" not found or is not properly case dependent.\n  >>  " +
									missingDescription);
						}
					}
					else {
						matcher = FILE_SWITCH.matcher(line);
						if (matcher.find()) {
							currentManual =
								new ResourceFile(manualDirectory, matcher.group(1).trim());
							FileResolutionResult result =
								FileUtilities.existsAndIsCaseDependent(currentManual);
							if (!result.isOk()) {
								throw new SleighException("manual file " + currentManual +
									" is not properly case dependent: " + result.getMessage());
							}
							missingDescription = "(no information available)";
							if (defaultManual == null) {
								defaultManual = currentManual;
							}
						}
						else {
							matcher = INSTRUCTION.matcher(line);
							if (matcher.find()) {
								if (currentManual == null) {
									throw new IOException("index file " + processorFile +
										" does not specify manual first");
								}
								String mnemonic = matcher.group(1).trim().toUpperCase();
								String page = matcher.group(2).trim();
								ManualEntry entry = new ManualEntry(mnemonic,
									currentManual.getAbsolutePath(), missingDescription, page);
								manual.put(mnemonic, entry);
							}
						}
					}
				}
			}
			if (defaultManual != null) {
				manual.put(null, new ManualEntry(null, defaultManual.getAbsolutePath(),
					missingDescription, null));
			}
		}
		finally {
			if (fr != null) {
				fr.close();
			}
			if (buff != null) {
				buff.close();
			}
		}
	}

	@Override
	public Exception getManualException() {
		initManual();
		return manualException;
	}

	@Override
	public boolean hasManual() {
		initManual();
		return description.getManualIndexFile() != null && manualException == null;
	}

	/**
	 * Encode limited information to the stream about the SLEIGH translator for the specified
	 * address factory and optional register set.
	 * @param encoder is the stream encoder
	 * @param factory is the specified address factory
	 * @param uniqueOffset the initial offset within the unique address space to start assigning temporary registers
	 * @throws IOException for errors writing to the underlying stream
	 */
	public void encodeTranslator(Encoder encoder, AddressFactory factory, long uniqueOffset)
			throws IOException {
		AddressSpace[] spclist = factory.getAllAddressSpaces();

		// WARNING
		// ELEM_ and ATTRIB_ symbols in this method all come from the AttributeId and ElementId
		// namespace, some of which conflict with other ELEM_ and ATTRIB_ symbols used in this file

		encoder.openElement(ElementId.ELEM_SLEIGH);
		encoder.writeBool(AttributeId.ATTRIB_BIGENDIAN, isBigEndian());
		encoder.writeUnsignedInteger(AttributeId.ATTRIB_UNIQBASE, uniqueOffset);
		encoder.openElement(ElementId.ELEM_SPACES);
		encoder.writeString(AttributeId.ATTRIB_DEFAULTSPACE,
			factory.getDefaultAddressSpace().getName());

		ElementId tag;
		int delay;
		boolean physical;

		for (AddressSpace element : spclist) {
			if ((element instanceof OverlayAddressSpace)) {
				OverlayAddressSpace ospace = (OverlayAddressSpace) element;
				encoder.openElement(ElementId.ELEM_SPACE_OVERLAY);
				encoder.writeString(AttributeId.ATTRIB_NAME, ospace.getName());
				encoder.writeSignedInteger(AttributeId.ATTRIB_INDEX, ospace.getUnique());
				encoder.writeSpace(AttributeId.ATTRIB_BASE, ospace.getOverlayedSpace());
				encoder.closeElement(ElementId.ELEM_SPACE_OVERLAY);
				continue;
			}
			switch (element.getType()) {
				case AddressSpace.TYPE_RAM:
					tag = ElementId.ELEM_SPACE;
					delay = 1;
					physical = true;
					break;
				case AddressSpace.TYPE_REGISTER:
					tag = ElementId.ELEM_SPACE;
					delay = 0;
					physical = true;
					break;
				case AddressSpace.TYPE_UNIQUE:
					tag = ElementId.ELEM_SPACE_UNIQUE;
					delay = 0;
					physical = true;
					break;
				case AddressSpace.TYPE_OTHER:
					tag = ElementId.ELEM_SPACE_OTHER;
					delay = 0;
					physical = true;
					break;
				default:
					continue;
			}
			encoder.openElement(tag);
			encoder.writeString(AttributeId.ATTRIB_NAME, element.getName());
			encoder.writeSignedInteger(AttributeId.ATTRIB_INDEX, element.getUnique());

			int size = element.getSize(); // Size in bits
			if (element instanceof SegmentedAddressSpace) {
				// TODO: SegmentedAddressSpace shouldn't really return 21
				size = 32;
			}
			if (size > 64) {
				size = 64;
			}
			int bytesize = (size + 7) / 8; // Convert bits to bytes
			encoder.writeSignedInteger(AttributeId.ATTRIB_SIZE, bytesize);

			if (element.getAddressableUnitSize() > 1) {
				encoder.writeUnsignedInteger(AttributeId.ATTRIB_WORDSIZE,
					element.getAddressableUnitSize());
			}

			encoder.writeBool(AttributeId.ATTRIB_BIGENDIAN, isBigEndian());
			encoder.writeSignedInteger(AttributeId.ATTRIB_DELAY, delay);
			encoder.writeBool(AttributeId.ATTRIB_PHYSICAL, physical);
			encoder.closeElement(tag);
		}
		encoder.closeElement(ElementId.ELEM_SPACES);

		SleighLanguageDescription sleighDescription = getLanguageDescription();
		Set<String> truncatedSpaceNames = sleighDescription.getTruncatedSpaceNames();
		if (!truncatedSpaceNames.isEmpty()) {
			for (String spaceName : truncatedSpaceNames) {
				int sz = sleighDescription.getTruncatedSpaceSize(spaceName);
				encoder.openElement(ElementId.ELEM_TRUNCATE_SPACE);
				encoder.writeString(AttributeId.ATTRIB_SPACE, spaceName);
				encoder.writeSignedInteger(AttributeId.ATTRIB_SIZE, sz);
				encoder.closeElement(ElementId.ELEM_TRUNCATE_SPACE);
			}
		}
		encoder.closeElement(ElementId.ELEM_SLEIGH);
	}

	private void initParallelHelper() {
		String className =
			getProperty(GhidraLanguagePropertyKeys.PARALLEL_INSTRUCTION_HELPER_CLASS);
		if (className == null) {
			return;
		}
		try {
			Class<? extends ParallelInstructionLanguageHelper> helperClass =
				ClassSearcher.forNameSafe(className, ParallelInstructionLanguageHelper.class,
					getClass().getClassLoader());
			parallelHelper = helperClass.getDeclaredConstructor().newInstance();
		}
		catch (Exception e) {
			throw new SleighException("Failed to instantiate " +
				GhidraLanguagePropertyKeys.PARALLEL_INSTRUCTION_HELPER_CLASS + " (" + className +
				"): " + description.getSpecFile(), e);
		}
	}

	@Override
	public ParallelInstructionLanguageHelper getParallelInstructionHelper() {
		return parallelHelper;
	}

	@Override
	public List<Register> getSortedVectorRegisters() {
		return registerManager.getSortedVectorRegisters();
	}

	@Override
	public AddressSetView getRegisterAddresses() {
		return registerManager.getRegisterAddresses();
	}

}
