// DisasmOracleCaptureScript.java
//
// Headless GhidraScript (-postScript) that exports a disassembly oracle record
// for a small sample of addresses. It runs twice under capture-golden.ps1:
//   * FFI disabled (-Dghidra.disassembly.ffiBackend.enabled=false):
//       exports the Java baseline  -> recordKind=golden, backend=java
//   * FFI enabled  (...=true):
//       exports the FFI candidate  -> recordKind=candidate, backend=ffi
//
// Both paths read the SAME bytes from currentProgram.getMemory() and hash them
// into bytesSha256, so compare-oracle.ps1 can pair golden/candidate records.
//
// This script deliberately does NOT touch SleighLanguage.java (applyFfiFields
// is still TODO). It calls the two decoders side by side and serializes fields.
//
// Script args (via analyzeHeadless -postScript ... <args>):
//   -archId <id>       e.g. x86:LE:32:default (default from program language)
//   -jsonDir <dir>     output directory (required)
//   -sla <path>        .sla path for the FFI backend (optional; auto-resolved)
//   -count <n>         number of sampled addresses (default 8)
//
// @category Disassembly / Oracle

import java.io.File;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.plugin.processors.sleigh.FfiDisassemblerBackend;
import ghidra.app.plugin.processors.sleigh.FfiDisassemblerBackend.FfiContextDelta;
import ghidra.app.plugin.processors.sleigh.FfiDisassemblerBackend.FfiDecodedResult;
import ghidra.app.plugin.processors.sleigh.FfiDisassemblerBackend.FfiPcodeOp;
import ghidra.app.plugin.processors.sleigh.FfiDisassemblerBackend.FfiVarnode;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.app.plugin.processors.sleigh.SleighParserContext;
import java.math.BigInteger;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBufferImpl;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;

public class DisasmOracleCaptureScript extends GhidraScript {

    private static final int SNAPSHOT_LEN = 64;
    private static final String SCHEMA = "disasm-oracle/1";

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String archId = arg(args, "-archId", programArchId());
        String jsonDir = arg(args, "-jsonDir", null);
        String slaPath = arg(args, "-sla", null);
        int count = Integer.parseInt(arg(args, "-count", "8"));

        if (jsonDir == null || jsonDir.isBlank()) {
            printerr("DisasmOracleCaptureScript: -jsonDir is required");
            return;
        }
        Path outDir = Paths.get(jsonDir);
        Files.createDirectories(outDir);

        boolean ffiEnabled = Boolean.getBoolean(FfiDisassemblerBackend.ENABLE_PROP);
        String backend = ffiEnabled ? "ffi" : "java";
        String recordKind = ffiEnabled ? "candidate" : "golden";

        FfiDisassemblerBackend ffi = null;
        if (ffiEnabled) {
            ffi = FfiDisassemblerBackend.load(null);
            if (!ffi.isEnabled()) {
                printerr("FFI requested but backend unavailable: " + ffi.getLastError());
                return;
            }
        }

        Language lang = currentProgram.getLanguage();
        if (slaPath == null || slaPath.isBlank()) {
            slaPath = resolveSla(archId);
        }

        Memory mem = currentProgram.getMemory();

        // Raw .bin samples import as executable memory but with no decoded
        // instructions (auto-analysis has no entry point). Disassemble every
        // executable block first so golden and candidate both sample real
        // instruction boundaries from the listing. This mutates only the
        // throwaway headless program, identically on both sides.
        disassembleExecutableBlocks(mem);

        List<Address> samples = sampleAddresses(mem, count);
        int fallbackCount = 0;

        for (int i = 0; i < samples.size(); i++) {
            Address addr = samples.get(i);
            byte[] bytes = readBytes(mem, addr, SNAPSHOT_LEN);
            // Trim the window to the last instruction that is wholly inside
            // the snapshot. Otherwise the native side would emit a status=2
            // "Insufficient" tail record that the Java baseline cannot pair.
            int exportLen = fullInstructionSpan(addr, bytes.length);
            if (exportLen <= 0) exportLen = bytes.length;
            if (exportLen < bytes.length) {
                byte[] exact = new byte[exportLen];
                System.arraycopy(bytes, 0, exact, 0, exportLen);
                bytes = exact;
            }
            // Limit the MemoryBuffer to the bytes actually exported so the
            // native batch window equals [addr, addr+bytes.length) on both sides.
            MemoryBufferImpl buf = new MemoryBufferImpl(mem, addr, bytes.length);
            String bytesHex = hex(bytes);
            String sha = sha256(bytes);
            String label = sanitize(currentProgram.getName()) + "_" + sanitize(archId)
                    + "_" + Long.toHexString(addr.getOffset());

            // Export the real base context register at this address as uint32
            // words so the FFI backend decodes with the same addrsize/opsize the
            // Java baseline uses (x86: addrsize=1/opsize=1 -> 32-bit mode).
            int[] contextWords = exportContextWords(addr);
            String ctxJson = intArrayJson(contextWords);

            StringBuilder json = new StringBuilder();
            json.append("{\n");
            appendKV(json, "schemaVersion", SCHEMA);
            appendKV(json, "recordKind", recordKind);
            appendKV(json, "backend", backend);
            appendKV(json, "archId", archId);
            appendKV(json, "slaPath", slaPath);
            appendKV(json, "addressSpaceId", addr.getAddressSpace().getName());
            appendKV(json, "start", hexNum(addr.getOffset()));
            appendKV(json, "end", hexNum(addr.getOffset() + bytes.length));
            appendKV(json, "bytesBaseAddr", hexNum(addr.getOffset()));
            appendKV(json, "bytesLen", bytes.length);
            appendKV(json, "bytesHex", bytesHex);
            appendKV(json, "bytesSha256", sha);
            appendRaw(json, "initialContextWords", ctxJson);
            appendKV(json, "contextWordCount", contextWords.length);
            appendKV(json, "flags", 0);
            appendKV(json, "sourceLabel", label);
            appendKV(json, "determinism", "single-run");
            // C++ AddrSpace::getIndex() is a sequential manager index, not Java's
            // encoded getSpaceID(). Standard SLEIGH creation order assigns:
            //   0=const, 1=ram(default code), 2=unique(internal), 4=register.
            // The FFI backend reports these numeric ids as "s<N>". Emit a
            // spaceMap so compare-oracle N5 resolves them to the same names
            // the Java baseline uses, and N4 can bijection unique offsets.
            String spaceMap = "{"
                    + "\"s0\":\"const\","
                    + "\"s1\":\"ram\","
                    + "\"s3\":\"ram\","
                    + "\"s2\":\"unique\","
                    + "\"s4\":\"register\","
                    + "\"s-1\":\"\""
                    + "}";
            appendRaw(json, "spaceMap", spaceMap);
            appendRaw(json, "opcodeMap", "{}");
            json.append("  \"instructions\": [\n");

            if (!ffiEnabled) {
                emitJava(json, addr, bytes.length);
            } else {
                // Export the full window from the single native batch call so
                // FFI and Java pair on the same address span (start/end/sha).
                java.util.List<FfiDecodedResult> all = ffi.decodeManyWithContext(
                        buf, contextWords, false, archId, slaPath, bytes.length);
                if (all == null || all.isEmpty()) {
                    fallbackCount++;
                    emitFfi(json, addr, null, 0);
                } else {
                    for (int k = 0; k < all.size(); k++) {
                        if (k > 0) json.append(",\n");
                        emitFfi(json, addr, all.get(k), k);
                    }
                }
            }

            // fallbackCount is emitted after the array so the FFI branch can
            // count a null decode without reordering the JSON build.
            json.append("\n  ],\n  \"fallbackCount\": ").append(fallbackCount).append("\n}\n");

            String fileName = label + "+" + hexNum(addr.getOffset()) + "+"
                    + hexNum(addr.getOffset() + bytes.length) + "+" + sha.substring(0, 12) + ".json";
            Path out = outDir.resolve(fileName);
            Files.write(out, json.toString().getBytes(StandardCharsets.UTF_8));
            println("wrote " + out);
        }

        if (ffi != null) {
            ffi.close();
        }
    }

    // ---- Java baseline: use the already-decoded Instructions ------------
    // Export every instruction in [addr, addr+len) so the FFI side (which
    // decodes the whole window in one native batch) pairs instruction-by-
    // instruction. start/end/bytesSha256 stay identical on both sides.
    private void emitJava(StringBuilder j, Address addr, int len) {
        Address end = addr.add(len);
        int index = 0;
        Instruction insn = currentProgram.getListing().getInstructionAt(addr);
        while (insn != null && insn.getMinAddress().compareTo(end) < 0) {
            if (index > 0) j.append(",\n");
            appendOneJava(j, insn, index);
            index++;
            insn = currentProgram.getListing().getInstructionAfter(insn.getMaxAddress());
        }
        if (index == 0) {
            appendInstruction(j, 0, hexNum(addr.getOffset()), 0, "", 0,
                    new String[0], hexNum(addr.getOffset()), new String[0],
                    "[]", new String[0], 1, "UNKNOWN", "no Java instruction at address");
        }
    }

    private void appendOneJava(StringBuilder j, Instruction insn, int index) {
        int length = insn.getLength();
        String mnemonic = insn.getMnemonicString();
        int flowType = ((RefType) insn.getFlowType()).getValue() & 0xff;
        List<String> flows = new ArrayList<>();
        Address ft = insn.getFallThrough();
        for (Address f : insn.getFlows()) {
            flows.add(hexNum(f.getOffset()));
        }
        String fallThrough = ft != null ? hexNum(ft.getOffset())
                : hexNum(insn.getMinAddress().getOffset() + length);
        String delaySlot = delaySlotJson(0, 0, false, insn.isInDelaySlot());
        String pcode = pcodeJava(insn.getPcode(true));
        appendInstruction(j, index, hexNum(insn.getMinAddress().getOffset()), length,
                mnemonic, flowType, flows.toArray(new String[0]), fallThrough,
                new String[0], delaySlot, new String[0], 0, "OK", "", pcode);
    }

    // ---- FFI candidate --------------------------------------------------
    private void emitFfi(StringBuilder j, Address addr, FfiDecodedResult r, int index) {
        if (r == null) {
            appendInstruction(j, index, hexNum(addr.getOffset()), 0, "", 0,
                    new String[0], hexNum(addr.getOffset()), new String[0],
                    delaySlotJson(0, 0, false, false), new String[0], 4, "OTHER", "ffi decodeMany returned null");
            return;
        }
        List<String> flows = new ArrayList<>();
        if (r.flows != null) {
            for (Long f : r.flows) {
                flows.add(hexNum(f));
            }
        }
        String[] cds = new String[r.contextDeltas == null ? 0 : r.contextDeltas.size()];
        for (int i = 0; i < cds.length; i++) {
            FfiContextDelta d = r.contextDeltas.get(i);
            cds[i] = contextDeltaJson(d.addrSpace, d.addrOffset, d.num, d.mask, d.value);
        }
        String statusName = statusName(r.status);
        String pcode = pcodeFfi(r.pcode);
        // Java baseline uses getMnemonicString() -> token only (e.g. "MOV").
        // C++ printAssembly() -> full assembly ("MOV AX,CX"). Normalize the FFI
        // side to the first whitespace token so N1 compares like-for-like.
        // (Space/operand differences remain visible in the pcode dimension.)
        String mnemonicToken = firstToken(str(r.mnemonic));
        appendInstruction(j, index, hexNum(r.address), r.length, mnemonicToken, r.flowType,
                flows.toArray(new String[0]), hexNum(r.fallThrough), cds,
                delaySlotJson(r.delaySlotByteCount, r.delaySlotDepth, r.hasDelaySlots, r.isInDelaySlot),
                new String[0], r.status, statusName, "", pcode);
    }

    // ---- JSON helpers ---------------------------------------------------

    private void appendInstruction(StringBuilder j, int index, String address, int length,
            String mnemonic, int flowType, String[] flows, String fallThrough,
            String[] contextDeltas, String delaySlot, String[] unused,
            int statusCode, String statusName, String message) {
        appendInstruction(j, index, address, length, mnemonic, flowType, flows, fallThrough,
                contextDeltas, delaySlot, unused, statusCode, statusName, message, "[]");
    }

    private void appendInstruction(StringBuilder j, int index, String address, int length,
            String mnemonic, int flowType, String[] flows, String fallThrough,
            String[] contextDeltas, String delaySlot, String[] unused,
            int statusCode, String statusName, String message, String pcode) {
        j.append("    {\n");
        j.append("      \"index\": ").append(index).append(",\n");
        j.append("      \"address\": ").append(q(address)).append(",\n");
        j.append("      \"length\": ").append(length).append(",\n");
        j.append("      \"mnemonic\": ").append(q(mnemonic)).append(",\n");
        j.append("      \"flowType\": ").append(flowType).append(",\n");
        j.append("      \"flows\": [");
        for (int i = 0; i < flows.length; i++) {
            if (i > 0) j.append(", ");
            j.append(q(flows[i]));
        }
        j.append("],\n");
        j.append("      \"delaySlot\": ").append(delaySlot).append(",\n");
        j.append("      \"fallThrough\": ").append(q(fallThrough)).append(",\n");
        j.append("      \"pcode\": ").append(pcode).append(",\n");
        j.append("      \"contextCommitDelta\": [");
        for (int i = 0; i < contextDeltas.length; i++) {
            if (i > 0) j.append(", ");
            j.append(contextDeltas[i]);
        }
        j.append("],\n");
        j.append("      \"status\": {\"code\": ").append(statusCode)
                .append(", \"name\": ").append(q(statusName))
                .append(", \"message\": ").append(q(message)).append("}\n");
        j.append("    }");
    }

    private String delaySlotJson(int byteCount, int depth, boolean has, boolean in) {
        return "{\"byteCount\":" + byteCount + ",\"depth\":" + depth
                + ",\"hasDelaySlots\":" + has + ",\"isInDelaySlot\":" + in + "}";
    }

    private String contextDeltaJson(int space, long offset, int num, int mask, int value) {
        return "{\"addr_space\":" + q(str(space)) + ",\"addr_offset\":" + q(hexNum(offset))
                + ",\"num\":" + num + ",\"mask\":" + mask + ",\"value\":" + value + "}";
    }

    private String pcodeJava(PcodeOp[] ops) {
        StringBuilder b = new StringBuilder("[");
        if (ops != null) {
            for (int i = 0; i < ops.length; i++) {
                if (i > 0) b.append(", ");
                PcodeOp op = ops[i];
                b.append("{\"opcode\":").append(op.getOpcode());
                b.append(",\"seqnum\":{\"offset\":").append(q(hexNum(op.getSeqnum().getTarget().getOffset())))
                        .append(",\"index\":").append(op.getSeqnum().getTime()).append("}");
                b.append(",\"space\":").append(q(spaceName(op.getOutput())));
                b.append(",\"output\":").append(varnodeJava(op.getOutput()));
                b.append(",\"inputs\":[");
                Varnode[] ins = op.getInputs();
                for (int k = 0; k < ins.length; k++) {
                    if (k > 0) b.append(", ");
                    b.append(varnodeJava(ins[k]));
                }
                b.append("]}");
            }
        }
        return b.append("]").toString();
    }

    private String varnodeJava(Varnode v) {
        if (v == null) return "null";
        return "{\"space\":" + q(v.getAddress().getAddressSpace().getName())
                + ",\"offset\":" + q(hexNum(v.getOffset()))
                + ",\"size\":" + v.getSize() + "}";
    }

    private String spaceName(Varnode v) {
        if (v == null) return "";
        return v.getAddress().getAddressSpace().getName();
    }

    private String pcodeFfi(List<FfiPcodeOp> ops) {
        StringBuilder b = new StringBuilder("[");
        if (ops != null) {
            for (int i = 0; i < ops.size(); i++) {
                if (i > 0) b.append(", ");
                FfiPcodeOp op = ops.get(i);
                b.append("{\"opcode\":").append(op.opcode);
                b.append(",\"seqnum\":{\"offset\":").append(q(hexNum(op.seqOffset)))
                        .append(",\"index\":").append(op.seqIndex).append("}");
                b.append(",\"space\":").append(q("s" + (op.output == null ? -1 : op.output.spaceId)));
                b.append(",\"output\":").append(varnodeFfi(op.output));
                b.append(",\"inputs\":[");
                if (op.inputs != null) {
                    for (int k = 0; k < op.inputs.size(); k++) {
                        if (k > 0) b.append(", ");
                        b.append(varnodeFfi(op.inputs.get(k)));
                    }
                }
                b.append("]}");
            }
        }
        return b.append("]").toString();
    }

    private String varnodeFfi(FfiVarnode v) {
        if (v == null) return "null";
        return "{\"space\":" + q("s" + v.spaceId)
                + ",\"offset\":" + q(hexNum(v.offset))
                + ",\"size\":" + v.size + "}";
    }

    // ---- misc -----------------------------------------------------------

    // Raw samples have no entry point, so decode each executable block explicitly
    // to seed the instruction listing used by sampling and fullInstructionSpan.
    private void disassembleExecutableBlocks(Memory mem) throws Exception {
        ghidra.program.model.address.AddressSet starts = new ghidra.program.model.address.AddressSet();
        ghidra.program.model.address.AddressSet exec = new ghidra.program.model.address.AddressSet();
        for (MemoryBlock block : mem.getBlocks()) {
            if (block.isExecute()) {
                exec.add(block.getStart(), block.getEnd());
                starts.add(block.getStart());
            }
        }
        if (starts.isEmpty()) return;
        DisassembleCommand cmd = new DisassembleCommand(starts, exec);
        boolean ok = cmd.applyTo(currentProgram, monitor);
        if (!ok) println("WARN: explicit disassembly of executable blocks reported failure");
    }

    private List<Address> sampleAddresses(Memory mem, int count) {
        List<Address> out = new ArrayList<>();
        // Sample REAL instruction boundaries from the listing, not fixed strides.
        // A fixed +0x10 stride landed mid-instruction in 3/8 goldens, so the Java
        // baseline (getInstructionAt) returned UNKNOWN while FFI decoded a valid
        // instruction from raw bytes -- a test-fixture artifact, not an FFI bug.
        try {
            InstructionIterator it = currentProgram.getListing().getInstructions(true);
            while (it.hasNext() && out.size() < count) {
                Instruction insn = it.next();
                Address a = insn.getMinAddress();
                // Restrict to execute memory to mirror the original sampling intent.
                MemoryBlock block = mem.getBlock(a);
                if (block != null && block.isExecute()) {
                    out.add(a);
                }
            }
        }
        catch (Exception e) {
            println("WARN: instruction-boundary sampling failed: " + e);
        }
        return out;
    }

    private int fullInstructionSpan(Address addr, int bytesLen) {
        // Used only for sampled real instruction boundaries. Keep a byte window
        // whose last instruction is wholly included, otherwise the native batch
        // emits a trailing status=2 record that has no Java baseline to pair.
        if (bytesLen <= 0) return 0;
        long endOffset = addr.getOffset() + (long) bytesLen;
        int span = 0;
        while (addr.getOffset() + (long) span < endOffset) {
            Instruction insn = currentProgram.getListing().getInstructionAt(addr.add(span));
            if (insn == null || insn.getLength() <= 0) break;
            long nextOffset = addr.getOffset() + (long) span + insn.getLength();
            if (nextOffset > endOffset) break;
            span += insn.getLength();
        }
        return span;
    }

    private byte[] readBytes(Memory mem, Address addr, int len) throws MemoryAccessException {
        byte[] b = new byte[len];
        int got = mem.getBytes(addr, b, 0, len);
        if (got <= 0) return new byte[0];
        byte[] exact = new byte[got];
        System.arraycopy(b, 0, exact, 0, got);
        return exact;
    }

    private String programArchId() {
        Language l = currentProgram.getLanguage();
        return l.getLanguageID().getIdAsString();
    }

    private String resolveSla(String archId) {
        // .sla is consumed only by the FFI (candidate) path via decodeManyWithContext;
        // golden uses listing.getInstructionAt and never touches this mapping.
        // A wrong mapping therefore only corrupts candidate, which the field-level
        // oracle exposes — but a silent fallback to x86.sla for x86-64 would hide
        // the very bug we are validating, so fail closed for unknown archIds.
        String root = System.getenv("GHIDRA_INSTALL_DIR");
        if (root == null || root.isBlank()) {
            // In dev mode Ghidra's install dir is the checkout root.
            root = new File(".").getAbsolutePath();
        }
        if (archId.startsWith("x86:LE:64")) {
            return Paths.get(root, "Ghidra", "Processors", "x86", "data", "languages", "x86-64.sla").toString();
        }
        if (archId.startsWith("x86:LE:32")) {
            return Paths.get(root, "Ghidra", "Processors", "x86", "data", "languages", "x86.sla").toString();
        }
        if (archId.startsWith("ARM")) {
            return Paths.get(root, "Ghidra", "Processors", "ARM", "data", "languages", "ARM8_le.sla").toString();
        }
        if (archId.startsWith("MIPS:LE:32")) {
            return Paths.get(root, "Ghidra", "Processors", "MIPS", "data", "languages", "mips32le.sla").toString();
        }
        throw new IllegalArgumentException("unsupported archId (no .sla mapping): " + archId);
    }

    private String arg(String[] args, String key, String def) {
        for (int i = 0; i + 1 < args.length; i++) {
            if (key.equals(args[i])) return args[i + 1];
        }
        return def;
    }

    /**
     * Extract the exact SLEIGH context blob (int[] words) that Java uses at
     * {@code addr}, via the decoded Instruction's SleighParserContext. This is
     * the canonical packed context produced by ContextCache.getContext(), the
     * same data SLEIGH's decode decision-tree consumes. The native shim installs
     * word i via setContextChangePoint(addr, i, 0xffffffff, word[i]), matching
     * this word layout, so no manual bit reconstruction is needed.
     */
    private int[] exportContextWords(Address addr) {
        try {
            Language lang = currentProgram.getLanguage();
            Register base = lang.getContextBaseRegister();
            if (base == null) {
                return new int[] { 0 };
            }
            // Canonical Java→C++ context export, replicating ContextCache
            // (ghidra.app.plugin.processors.sleigh.ContextCache.getContext /
            // getWords) using only public API, because ContextCache itself is
            // not on the GhidraScript classloader. ContextCache packs the
            // combined base-register value big-endian into uint32 words:
            //   context_size = (base.getMinimumByteSize()+3)/4
            //   bytes = value.toByteArray()   (signed big-endian)
            //   byteIndexDiff = context_size*4 - bytes.length
            //   words[i] = bytes[4*i-diff .. 4*i-diff+3] big-endian
            RegisterValue rv = currentProgram.getProgramContext()
                    .getRegisterValue(base, addr);
            if (rv == null) {
                rv = currentProgram.getProgramContext().getDefaultValue(base, addr);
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
            println("CTXDBG addr=" + addr + " value=" + value.toString(16)
                    + " words=" + intArrayJson(words));
            if (words.length > 0) {
                return words;
            }
        }
        catch (Exception e) {
            printerr("exportContextWords failed: " + e);
        }
        return new int[] { 0 };
    }

    private static String intArrayJson(int[] words) {
        StringBuilder b = new StringBuilder("[");
        for (int i = 0; i < words.length; i++) {
            if (i > 0) b.append(',');
            b.append(Integer.toUnsignedString(words[i]));
        }
        return b.append(']').toString();
    }

    private static void appendKV(StringBuilder j, String key, Object value) {
        j.append("  ").append(q(key)).append(": ");
        if (value instanceof Number) {
            j.append(value);
        } else {
            j.append(q(str(value)));
        }
        j.append(",\n");
    }

    private static void appendRaw(StringBuilder j, String key, String raw) {
        j.append("  ").append(q(key)).append(": ").append(raw).append(",\n");
    }

    private static String q(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.append("\"").toString();
    }

    private static String hexNum(long v) {
        return "0x" + Long.toHexString(v);
    }

    private static String str(Object o) {
        return o == null ? "" : o.toString();
    }

    // First whitespace-delimited token of an assembly string. C++ printAssembly
    // yields "MOV AX,CX"; Java getMnemonicString() yields "MOV". Take the token
    // so the mnemonic field is compared like-for-like.
    private static String firstToken(String s) {
        if (s == null) return "";
        String t = s.trim();
        int i = 0;
        while (i < t.length() && !Character.isWhitespace(t.charAt(i))) i++;
        return i == 0 ? t : t.substring(0, i);
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x & 0xff));
        return s.toString();
    }

    private static String sha256(byte[] b) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return hex(md.digest(b));
        } catch (Exception e) {
            // deterministic fallback so golden/candidate still pair
            long h = 1469598103934665603L;
            for (byte x : b) { h ^= (x & 0xff); h *= 1099511628211L; }
            return String.format("%064x", h);
        }
    }

    private static String statusName(int code) {
        switch (code) {
            case 0: return "OK";
            case 1: return "UNKNOWN";
            case 2: return "INSUFFICIENT";
            case 3: return "NESTED_DELAY_SLOT";
            case 4: default: return "OTHER";
        }
    }

    private static String sanitize(String s) {
        return s.replaceAll("[^A-Za-z0-9_.-]", "_");
    }
}
