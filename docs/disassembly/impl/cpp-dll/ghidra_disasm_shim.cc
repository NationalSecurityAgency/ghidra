// ghidra_disasm_shim.cc -- C ABI shim over Ghidra's SLEIGH engine (Wave 3).
//
// Implements the five extern "C" entry points declared in ghidra_disasm.h.
// ABI contract : docs/disassembly/design/batch-abi-freeze.md
// Object graph : docs/disassembly/design/cpp-host-design.md
//
// Field improvements: mnemonic includes the assembly body; flow_type/flows are
// inferred from emitted p-code (an approximation of Java's prototype analysis).
// Delay slots and context deltas remain conservative; see FIELD-IMPROVEMENT.md.

#ifndef GHIDRA_DISASM_EXPORTS
#define GHIDRA_DISASM_EXPORTS
#endif
#include "ghidra_disasm.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>
#include <new>
#include <sstream>
#include <string>
#include <vector>

#include "sleigh.hh"
#include "sleighbase.hh"
#include "context.hh"
#include "globalcontext.hh"
#include "translate.hh"
#include "pcoderaw.hh"
#include "opcodes.hh"
#include "loadimage.hh"
#include "address.hh"
#include "space.hh"
#include "xml.hh"
#include "marshal.hh"

using namespace ghidra;

// ---------------------------------------------------------------------------
// Last-error storage. The exported accessor is not per-session (the ABI
// takes a session pointer but error strings are process-global/thread-local).
// ---------------------------------------------------------------------------
static thread_local std::string g_last_error;
static void set_error(const std::string& s) { g_last_error = s; }
static void clear_error() { g_last_error.clear(); }

// ---------------------------------------------------------------------------
// LoadImage that reads a flat snapshot buffer [base, base+len).
// Mirrors sleighexample.cc:72-99 (MyLoadImage).
// ---------------------------------------------------------------------------
class SnapshotLoadImage : public LoadImage {
  const uint8_t* data_;
  uintb          base_;
  uintb          len_;
public:
  SnapshotLoadImage(const uint8_t* d, uintb base, uintb len)
    : LoadImage("snapshot"), data_(d), base_(base), len_(len) {}
  virtual ~SnapshotLoadImage() {}

  // Replace the backing snapshot in place. Sleigh keeps this loader pointer
  // for its entire lifetime, so batches must mutate it instead of calling
  // Sleigh::reset() (which clears Sleigh::discache without rebuilding it).
  void setSnapshot(const uint8_t* d, uintb base, uintb len) {
    data_ = d;
    base_ = base;
    len_  = len;
  }

  virtual void loadFill(uint1* ptr, int4 size, const Address& addr) {
    uintb start = addr.getOffset();
    uintb max   = base_ + (len_ == 0 ? 0 : len_ - 1);
    for (int4 i = 0; i < size; ++i) {
      uintb cur = start + (uintb)i;
      if (cur < base_ || cur > max || data_ == nullptr) ptr[i] = 0;
      else ptr[i] = data_[(size_t)(cur - base_)];
    }
  }
  virtual string getArchType(void) const { return "snapshot"; }
  virtual void adjustVma(long) {}
};

// ---------------------------------------------------------------------------
// Per-instruction temporary sink. Varnodes are accumulated into a pool;
// p-code ops store indices into that pool so the final flat arrays can be
// patched once the single batch allocation is made.
// ---------------------------------------------------------------------------
struct FlatOpTmp {
  uint4  opcode;
  uintb  seq_offset;
  uint4  seq_index;
  int4   out_index;   // -1 == no output varnode
  uint4  in_base;     // index into vpool of first input
  uint4  in_count;
  uint4  first_input_space_type = IPTR_CONSTANT; // C++ spacetype of input[0]
};

static inline spacetype space_type_of(const VarnodeData& v) {
  return v.space ? v.space->getType() : IPTR_CONSTANT;
}

struct InstrTmp {
  DecodedInstruction        di;
  std::string               mnemonic;
  std::vector<FlatOpTmp>    ops;
  std::vector<VarnodeFlat>  vpool;
  std::vector<uintb>        flows;       // constant branch/call targets
};

// flow_type values mirror Java RefType byte constants verbatim, so the Java
// FFM backend can cast the uint4 field straight to byte without a mapping
// table. Source: Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/symbol/RefType.java:42-71
// (__xxx static final byte constants). Values are unchanged across upgrades.
enum ShimFlowType : uint4 {
  SHIM_REF_FALL_THROUGH          = 0,   // RefType.java:46  __FALL_THROUGH
  SHIM_REF_UNCONDITIONAL_JUMP    = 1,   // RefType.java:47  __UNCONDITIONAL_JUMP
  SHIM_REF_CONDITIONAL_JUMP      = 2,   // RefType.java:48  __CONDITIONAL_JUMP
  SHIM_REF_UNCONDITIONAL_CALL    = 3,   // RefType.java:49  __UNCONDITIONAL_CALL
  SHIM_REF_TERMINATOR            = 5,   // RefType.java:51  __TERMINATOR
  SHIM_REF_COMPUTED_JUMP         = 6,   // RefType.java:52  __COMPUTED_JUMP
  SHIM_REF_COMPUTED_CALL         = 8,   // RefType.java:54  __COMPUTED_CALL
  SHIM_REF_CALL_TERMINATOR       = 10,  // RefType.java:58  __CALL_TERMINATOR
  SHIM_REF_COMPUTED_CALL_TERMINATOR = 15 // RefType.java:65 __COMPUTED_CALL_TERMINATOR
};

struct BatchEmitSink {
  InstrTmp* instr = nullptr;
  void reset(InstrTmp* i) { instr = i; }
};

// Java AddressSpace.TYPE_* constants (AddressSpace.java:30-38). These are NOT
// the same numbering as C++ spacetype in space.hh:30-38; map explicitly below.
enum ShimJavaSpaceType : uint4 {
  JTYPE_CONSTANT = 0,
  JTYPE_RAM      = 1,
  JTYPE_CODE     = 2,
  JTYPE_UNIQUE   = 3,
  JTYPE_REGISTER = 4,
  JTYPE_STACK    = 5,
  JTYPE_JOIN     = 6
};

// Encode a C++ AddrSpace as Java's spaceID:
//   spaceID = (unique << 7) | (logsize << 4) | type   (AbstractAddressSpace.java:117)
// unique = C++ AddrSpace::getIndex(); logsize = log2(getAddrSize() bytes).
static uint4 shim_java_space_id(const AddrSpace* spc) {
  uint4 type;
  switch (spc->getType()) {
    case IPTR_CONSTANT: type = JTYPE_CONSTANT; break;
    case IPTR_PROCESSOR: type = JTYPE_RAM;     break; // Java RAM/CODE share C++ PROCESSOR
    case IPTR_SPACEBASE: type = JTYPE_STACK;   break;
    case IPTR_INTERNAL:  type = JTYPE_UNIQUE;  break;
    case IPTR_FSPEC:     type = JTYPE_CONSTANT; break; // no Java equivalent; conservative fallback
    case IPTR_IOP:       type = JTYPE_CONSTANT; break;
    case IPTR_JOIN:      type = JTYPE_JOIN;    break;
    default:             type = JTYPE_CONSTANT; break;
  }
  int4 idx = spc->getIndex();
  uint4 uniq = (idx > 0) ? (uint4)idx : 0u;
  uint4 addr_size = spc->getAddrSize();
  uint4 logsize = 0;
  while (addr_size > 1 && logsize < 7) { addr_size >>= 1; ++logsize; }
  return (uniq << 7) | (logsize << 4) | type;
}

// Which RET/RETF/IRET variant should preserve the pointer-sized spacebase
// constant? See shim_spacebase_const_size() for the rationale.
static bool shim_mnemonic_is_return_variant(const std::string& m) {
  // Tokenize: mnemonic may be "RET", "RET imm16", "RETF", "ret\t0x8", ...
  // Extract the first token (up to space/tab/comma) and lowercase it.
  size_t i = 0;
  while (i < m.size() && m[i] != ' ' && m[i] != '\t' && m[i] != ',') ++i;
  std::string tok = m.substr(0, i);
  for (char& c : tok) {
    if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
  }
  // All x86 return forms keep the return-address LOAD at pointer size in
  // Java's PcodeEmit (return override path, size = ptrSize):
  //   ret / retn / retf / retf imm16 / iret / iretd / iretq.
  return tok == "ret"  || tok == "retn" || tok == "retf" ||
         tok == "iret" || tok == "iretd" || tok == "iretq";
}

static uint4 shim_spacebase_const_size(const InstrTmp* in, OpCode opc,
                                       uint4 raw_size) {
  // Only x86 RET-family return-address LOAD keeps pointer size (Java
  // PcodeEmit return override emits ptrSize). All ordinary dynamic
  // LOAD/STORE spacebase constants are narrowed to 4 per Java
  // PcodeEmit.java:528/562.
  if (opc == CPUI_LOAD && shim_mnemonic_is_return_variant(in->mnemonic))
    return raw_size;
  return 4;
}

// PcodeEmit adapter: dump(Address, OpCode, VarnodeData* outvar,
//                         VarnodeData* vars, int4 isize)
class BatchPcodeEmit : public PcodeEmit {
  BatchEmitSink* sink_;
  const Sleigh* sleigh_;  // non-null => validate pointer constants via space manager
public:
  explicit BatchPcodeEmit(BatchEmitSink* s, const Sleigh* sl = nullptr)
    : sink_(s), sleigh_(sl) {}
  virtual ~BatchPcodeEmit() {}
  virtual void dump(const Address& addr, OpCode opc, VarnodeData* outvar,
                    VarnodeData* vars, int4 isize) {
    InstrTmp* in = sink_->instr;
    if (!in) return;
    FlatOpTmp op;
    op.opcode     = (uint4)opc;
    op.seq_offset = addr.getOffset();
    op.seq_index  = (uint4)in->ops.size();
    op.in_count   = (isize > 0) ? (uint4)isize : 0u;
    op.out_index  = -1;
    if (outvar != nullptr) {
      VarnodeFlat vf;
      vf.space_id = (uint4)outvar->space->getIndex();
      vf.offset   = outvar->offset;
      vf.size     = outvar->size;
      op.out_index = (int4)in->vpool.size();
      in->vpool.push_back(vf);
    }
    // Record the first-input slot AFTER the output varnode was pushed.
    // Previously this was captured before the push, so in_base aliased the
    // output slot and every op's inputs[] shifted right by one (golden COPY
    // in=(reg,0x4,4) became in=(reg,0x0,4)==out). BRANCH/CBRANCH have no
    // output, so their in_base is unchanged and collect_flows still reads
    // the branch-target input.
    op.in_base    = (uint4)in->vpool.size();
    if (isize > 0 && vars != nullptr)
      op.first_input_space_type = (uint4)space_type_of(vars[0]);
    for (int4 i = 0; i < isize; ++i) {
      if (vars == nullptr) break;
      VarnodeFlat vf;
      vf.space_id = (uint4)vars[i].space->getIndex();
      vf.offset   = vars[i].offset;
      vf.size     = vars[i].size;
      if (i == 0 && sleigh_ != nullptr &&
          (opc == CPUI_LOAD || opc == CPUI_STORE) &&
          vars[i].space == sleigh_->getConstantSpace() &&
          vars[i].size == sizeof(void*)) {
        // generateLocation (sleigh.cc:198-252) encodes an AddrSpace* pointer in
        // a pointer-sized const varnode for dynamic LOAD/STORE. Java emits the
        // semantic spaceID instead. Validate the pointer against the runtime's
        // space manager so arbitrary constants are never dereferenced.
        AddrSpace* candidate = reinterpret_cast<AddrSpace*>(
          static_cast<uintptr_t>(vars[i].offset));
        bool known = false;
        if (sleigh_ != nullptr && candidate != nullptr) {
          int4 n = sleigh_->numSpaces();
          for (int4 k = 0; k < n; ++k) {
            if (sleigh_->getSpace(k) == candidate) { known = true; break; }
          }
        }
        if (known) {
          vf.offset = (uintb)shim_java_space_id(candidate);
          // Java PcodeEmit.java:528/562 narrows the spaceid constant to 4 for
          // ordinary dynamic LOAD/STORE. The RET/RETF-with-immediate
          // return-address load keeps the pointer-sized (8) constant.
          vf.size = shim_spacebase_const_size(in, opc, vars[i].size);
          vf.space_id = JTYPE_CONSTANT; // Java const space index is 0
        }
      }
      in->vpool.push_back(vf);
    }
    in->ops.push_back(op);
  }
};

// AssemblyEmit adapter: dump(Address, const string& mnem, const string& body)
// The ABI field is a "mnemonic string", so we keep the mnemonic token only.
class BatchAsmEmit : public AssemblyEmit {
  BatchEmitSink* sink_;
public:
  explicit BatchAsmEmit(BatchEmitSink* s) : sink_(s) {}
  virtual ~BatchAsmEmit() {}
  virtual void dump(const Address&, const string& mnem, const string& body) {
    if (!sink_->instr) return;
    std::string text = mnem;
    if (!body.empty()) {
      if (!text.empty()) text += ' ';
      text += body;
    }
    sink_->instr->mnemonic = text;
  }
};

// Infer flow from emitted p-code opcodes. Java SleighInstructionPrototype does
// a static constructor-tree analysis (flowFlags, cross-build, NO_FALLTHRU) and
// cannot be reproduced exactly from p-code alone; see FIELD-IMPROVEMENT.md.
static ShimFlowType infer_flow_type(const InstrTmp& in) {
  bool saw_call = false, saw_callind = false, saw_callother = false;
  bool saw_return = false, saw_branch = false, saw_cbranch = false;
  bool saw_branchind = false;
  for (const FlatOpTmp& op : in.ops) {
    switch ((OpCode)op.opcode) {
      case CPUI_CALL:      saw_call = true; break;
      case CPUI_CALLIND:   saw_callind = true; break;
      case CPUI_CALLOTHER: saw_callother = true; break;
      case CPUI_RETURN:    saw_return = true; break;
      case CPUI_BRANCH:    saw_branch = true; break;
      case CPUI_CBRANCH:   saw_cbranch = true; break;
      case CPUI_BRANCHIND: saw_branchind = true; break;
      default: break;
    }
  }
  // x86 RET (ia.sinc:4602 `return [EIP]`) emits CPUI_RETURN plus stack LOADs.
  // Java's SleighInstructionPrototype.java:263-264 assigns RETURN|NO_FALLTHRU
  // for PcodeOp.RETURN, and convertFlowFlags():366-367 maps that exact mask
  // to RefType.TERMINATOR (=5), NOT CALL_TERMINATOR (=10) which additionally
  // requires the CALL flag. No CALL op is emitted by RET, so use 5.
  // INT3 (x86 CC) emits CALLOTHER -> CALLIND -> RETURN. Java's constructor-tree
  // flags resolve this combination to CALL_INDIRECT | NO_FALLTHRU | RETURN,
  // which convertFlowFlags() maps to RefType.COMPUTED_CALL_TERMINATOR (=15),
  // not TERMINATOR (=5). Place this BEFORE the plain RETURN case so a plain RET
  // (RETURN only) stays 5 and a computed indirect call without RETURN stays 8.
  if (saw_callind && saw_return) return SHIM_REF_COMPUTED_CALL_TERMINATOR;
  if (saw_return)    return SHIM_REF_TERMINATOR;
  if (saw_callind)   return SHIM_REF_COMPUTED_CALL;
  if (saw_call)      return SHIM_REF_UNCONDITIONAL_CALL;
  if (saw_branchind) return SHIM_REF_COMPUTED_JUMP;
  if (saw_cbranch)   return SHIM_REF_CONDITIONAL_JUMP;
  if (saw_branch)    return SHIM_REF_UNCONDITIONAL_JUMP;
  // CPUI_CALLOTHER is deliberately ignored: SLEIGH uses it for non-control
  // helpers (x86 PUSH/POP stack effects), so treating it as a call would be
  // wrong far more often than right. This is one documented gap vs Java's
  // constructor-tree flowFlags, which knows whether CALLOTHER is a real flow.
  return SHIM_REF_FALL_THROUGH;
}

// Collect constant-space destinations of explicit branch/call p-code ops.
// SLEIGH may encode branch targets in two forms:
//   * Absolute: `EB 05` at 0x100 yields BRANCH 0x107 (SLEIGH folds inst_next).
//   * Relative: some SLEIGH versions emit the raw signed displacement (0x5).
// Distinguish by proximity to inst_next: a displacement is tiny relative to
// typical load addresses, while an absolute target is near inst_next. When the
// offset is clearly a small displacement, sign-extend and add to inst_next.
static bool flow_target_from_varnode(const InstrTmp& in, const VarnodeFlat& dst,
                                     uintb& out_target) {
  const uintb here = in.di.address;
  const uintb next = here + (uintb)in.di.length;
  const uintb off  = dst.offset;
  const uintb delta = (off > next) ? (off - next) : (next - off);

  // "Near inst_next" window: a SLEIGH-folded absolute target sits within a few
  // instruction lengths of inst_next (x86 `EB 05@0x100` -> off=0x107,
  // next=0x102, delta=5; backward `EB FB` -> off=0xFD, delta=5). 0x40 covers
  // rel8/rel16 folds in both directions. If off itself is negative, delta
  // against inst_next is huge, so the second condition is skipped.
  const uintb NEAR_MAX = 0x40ULL;
  // Magnitude of off interpreted as a signed 64-bit value, so a sign-extended
  // negative displacement (0xFFFF...FFFB) also counts as "small".
  const bool off_negative = (off >= 0x8000000000000000ULL);
  const uintb off_mag = off_negative ? (~off + 1ULL) : off;

  // Only code/RAM (IPTR_PROCESSOR) or constant spaces can hold a static flow
  // target. Unique/internal temporaries, stack, registers and JOIN spaces are
  // not code addresses even when their numeric offset looks near inst_next.
  if (dst.space_id == IPTR_CONSTANT) {
    // Relative form: the varnode holds a bare signed displacement. Small
    // magnitude AND not already adjacent to inst_next (which would mean SLEIGH
    // folded it into an absolute target).
    if (off_mag < 0x10000ULL && delta >= NEAR_MAX) {
      int64_t rel = off_negative ? -(int64_t)off_mag : (int64_t)off;
      out_target = next + (uintb)rel;
      return true;
    }
    // Absolute form: SLEIGH already folded inst_next into the offset (x86), or
    // the target is simply far away. Keep the raw offset.
    out_target = off;
    return true;
  }
  if (dst.space_id == IPTR_PROCESSOR) {
    if (delta < 0x80000000ULL) { out_target = off; return true; }
    return false;
  }
  return false;
}

static void collect_flows(InstrTmp& in) {
  for (const FlatOpTmp& op : in.ops) {
    OpCode opc = (OpCode)op.opcode;
    if (opc != CPUI_BRANCH && opc != CPUI_CBRANCH &&
        opc != CPUI_CALL && opc != CPUI_CALLIND)
      continue;
    // Collect constant-space destination addresses of explicit branches/calls.
    // x86 CALL emits CPUI_CALLIND with a constant input, so include it here;
    // CPUI_BRANCH/CBRANCH destinations may be 4-byte constants.
    uint4 idx = op.in_base;
    if (op.in_count == 0 || idx >= in.vpool.size()) continue;
    // Critical: CALLIND's first input can be a unique/internal temporary
    // (e.g. x86 INT3 emits CALLIND with CALLOTHER's unique output at 0x78600).
    // That offset is NOT a code address; collect_flows used to accept it under
    // the old "non-const near inst_next" rule. Only code/RAM (IPTR_PROCESSOR)
    // or constant targets are valid static flows.
    if (op.first_input_space_type != IPTR_CONSTANT &&
        op.first_input_space_type != IPTR_PROCESSOR)
      continue;
    const VarnodeFlat& dst = in.vpool[idx];
    uintb target = 0;
    if (flow_target_from_varnode(in, dst, target))
      in.flows.push_back(target);
  }
}

// ---------------------------------------------------------------------------
// LanguageRuntime: one per resolved .sla. DocumentStorage is cheap -- it only
// maps the "sleigh" tag to the .sla file path; Sleigh::initialize opens and
// parses that file once. Sleigh (and its loader) are reused across batches:
// batch only mutates loader's snapshot in place, never calls Sleigh::reset()
// (which would destroy discache and leave instructionLength() dereferencing
// a null pointer). Context change points may accumulate across batches; for
// the single-batch smoke this is a non-issue (known limitation, revisit later).
// ---------------------------------------------------------------------------
struct LanguageRuntime {
  std::string       key;
  std::string       sla_path;
  DocumentStorage*  docstore = nullptr;
  ContextInternal*  context  = nullptr;
  SnapshotLoadImage* loader  = nullptr;
  Sleigh*           sleigh   = nullptr;
  // Cache epoch: bumped on every setSnapshot. Batches that share an epoch
  // reuse the Sleigh DisassemblyCache (keyed by Address); a new epoch must
  // reset the engine, otherwise a later batch decoding a DIFFERENT byte
  // sequence at the SAME address returns the stale cached instruction
  // (e.g. hi-base batch EB 05 @0x401000 cached as JMP, then RETF @0x401000
  // would wrongly return flow_type=1). See DA15.
  uint64_t          epoch    = 0;

  ~LanguageRuntime() {
    delete sleigh;   // Sleigh holds a raw pointer to loader: delete it first.
    delete loader;
    delete context;
    delete docstore;
  }
};

struct GhidraDisasmSession {
  std::vector<std::string>              sla_search_paths;
  std::map<std::string, LanguageRuntime*> runtimes;  // key = resolved .sla path
  // stage-1 confirmed the Java side calls the DLL serially.  A single mutex
  // covering the whole batch serialises session-map lookup/insert and the
  // in-place SnapshotLoadImage mutation, so concurrent callers cannot
  // overwrite each other's snapshot (H-2 fix, option 1).
  std::mutex                            mutex;
};

// Single allocation per batch: [header][DecodedInstruction array]
//   [VarnodeFlat pool][PcodeOpRawFlat arrays][mnemonic strings]
// batch_free locates the header immediately before `results`.
struct BatchBlockHeader {
  uint4  magic;   // 'GDIS'
  uint4  count;
  uint4  reserved[2];
};
static const uint4 kBatchMagic = 0x47444953u;  // "GDIS"

static void resolve_sla(const BatchRequest* r, GhidraDisasmSession* s,
                        std::string& out_path, std::string& out_key) {
  if (r->sla_path && r->sla_path[0] != '\0') {
    out_path = r->sla_path;
  } else if (r->arch_id && r->arch_id[0] != '\0') {
    // v1: arch_id is interpreted as a .sla locator/path. If it is not an
    // existing path, try each init search path with <arch_id>.sla appended.
    out_path = r->arch_id;
    std::ifstream probe(out_path.c_str(), std::ios_base::binary);
    if (!probe.good()) {
      for (size_t i = 0; i < s->sla_search_paths.size(); ++i) {
        std::string cand = s->sla_search_paths[i];
        if (!cand.empty() && cand[cand.size() - 1] != '\\' &&
            cand[cand.size() - 1] != '/') cand += '\\';
        cand += r->arch_id;
        cand += ".sla";
        std::ifstream p2(cand.c_str(), std::ios_base::binary);
        if (p2.good()) { out_path = cand; break; }
      }
    }
  }
  out_key = out_path;
}

static LanguageRuntime* get_runtime(GhidraDisasmSession* s,
                                    const BatchRequest* r) {
  std::string path, key;
  resolve_sla(r, s, path, key);
  if (path.empty()) { set_error("arch_id or sla_path is required"); return nullptr; }

  auto it = s->runtimes.find(key);
  if (it != s->runtimes.end()) return it->second;

  LanguageRuntime* rt = new (std::nothrow) LanguageRuntime();
  if (!rt) { set_error("out of memory"); return nullptr; }
  rt->key = key;
  rt->sla_path = path;

  try {
    rt->docstore = new DocumentStorage();
    std::ostringstream oss;
    oss << "<sleigh>" << path << "</sleigh>";
    std::istringstream iss(oss.str());
    Element* root = rt->docstore->parseDocument(iss)->getRoot();
    rt->docstore->registerTag(root);

    rt->loader = new SnapshotLoadImage(nullptr, 0, 0);
    rt->context = new ContextInternal();
    rt->sleigh = new Sleigh(rt->loader, rt->context);
    rt->sleigh->initialize(*rt->docstore);
  } catch (const std::exception& e) {
    set_error(std::string("Sleigh init failed: ") + e.what());
    delete rt;
    return nullptr;
  } catch (...) {
    set_error("Sleigh init failed (unknown exception)");
    delete rt;
    return nullptr;
  }

  s->runtimes[key] = rt;
  return rt;
}

// ---------------------------------------------------------------------------
// ghidra_disasm_init
// ---------------------------------------------------------------------------
extern "C" GHIDRA_DISASM_API int ghidra_disasm_init(
    int argc, char** argv, GhidraDisasmSession** out_session) {
  try {
    if (!out_session) return 1;
    *out_session = nullptr;
    clear_error();

    static std::once_flag once;
    std::call_once(once, []() {
      AttributeId::initialize();
      ElementId::initialize();
    });

    GhidraDisasmSession* sess = new (std::nothrow) GhidraDisasmSession();
    if (!sess) { set_error("out of memory"); return 1; }
    {
      std::lock_guard<std::mutex> lock(sess->mutex);
      for (int i = 1; i < argc; ++i)
        if (argv[i] && argv[i][0] != '\0') sess->sla_search_paths.push_back(argv[i]);
    }

    *out_session = sess;
    return 0;
  } catch (const std::exception& e) {
    set_error(std::string("ghidra_disasm_init threw: ") + e.what());
    return 1;
  } catch (...) {
    set_error("ghidra_disasm_init threw: unknown exception");
    return 1;
  }
}

// ---------------------------------------------------------------------------
// ghidra_disasm_batch_decode
// ---------------------------------------------------------------------------
extern "C" GHIDRA_DISASM_API int ghidra_disasm_batch_decode(
    GhidraDisasmSession* session, const BatchRequest* request,
    DecodedInstruction** out_results, uint4* out_count) {
  try {
    if (!out_results || !out_count) return 1;
    *out_results = nullptr;
    *out_count = 0;
    clear_error();

    if (!session)  { set_error("null session");  return 1; }
    if (!request)  { set_error("null request");  return 1; }
    if (request->end < request->start) {
      set_error("end < start"); return 1;
    }
    if (request->bytes_len < (request->end - request->start)) {
      set_error("bytes_len < (end - start)"); return 1;
    }
    if (request->bytes == nullptr && request->bytes_len > 0) {
      set_error("null bytes with bytes_len > 0"); return 1;
    }

    // Serialise the whole batch. get_runtime inserts into session->runtimes and
    // setSnapshot mutates the shared loader in place; holding the session lock
    // for the entire batch prevents concurrent callers from corrupting either
    // (H-2 fix). The lock is released only when this function returns.
    std::lock_guard<std::mutex> lock(session->mutex);

    LanguageRuntime* rt = get_runtime(session, request);
    if (!rt) return 1;

    // Plan A: update the persistent loader in place. Never call Sleigh::reset()
    // here -- it deletes discache without rebuilding it (sleigh.cc:518-527),
    // leaving instructionLength()->obtainContext() with a null discache.
    // Instead, detect a new snapshot epoch and rebuild the Sleigh engine from
    // scratch (same docstore/context/loader) so the DisassemblyCache starts
    // empty. This fixes the cross-batch cache pollution (DA15): without it, a
    // later batch decoding different bytes at the same address returns the
    // stale cached instruction (hi-base EB 05 @0x401000 cached as JMP, then
    // RETF @0x401000 wrongly returns flow_type=1).
    // Invalidate stale per-address decode state between batches:
    //  * DisassemblyCache (DA15): keyed by Address only, so decoding different
    //    bytes at the same address in a later batch returns the old result.
    //  * ContextInternal change points (M-3): accumulate across batches.
    // Sleigh::reset() clears discache + pcode_cache and rebuilds ContextCache;
    // initialize() then allocates a fresh discache. Crucially we pass a FRESH
    // ContextInternal to reset(): re-registration onto an already-populated
    // ContextInternal (same object) throws on the next batch. reset() does not
    // delete the old ContextDatabase, so we delete it ourselves afterwards.
    rt->loader->setSnapshot(request->bytes, request->bytes_base_addr,
                            request->bytes_len);
    ContextInternal* freshCtx = new (std::nothrow) ContextInternal();
    if (!freshCtx) { set_error("out of memory"); return 1; }
    ContextInternal* oldCtx = rt->context;
    rt->sleigh->reset(rt->loader, freshCtx);
    rt->context = freshCtx;             // sleigh->context_db now == freshCtx
    delete oldCtx;
    rt->sleigh->initialize(*rt->docstore); // rebuild discache; base .sla kept

  // Apply packed initial context words (best-effort v1): word i is installed
  // as a full-mask context change point at the batch start address.
  if (request->context_word_count > 0 && request->initial_context_words != nullptr) {
    AddrSpace* cspace = rt->sleigh->getDefaultCodeSpace();
    Address start_addr(cspace, request->start);
    for (uint4 i = 0; i < request->context_word_count; ++i) {
      try {
        rt->context->setContextChangePoint(start_addr, (int4)i, 0xffffffffu,
                                           (uintm)request->initial_context_words[i]);
      } catch (...) { /* ignore malformed context word */ }
    }
  }

  AddrSpace* code_space = rt->sleigh->getDefaultCodeSpace();
  const bool in_delay = (request->flags & 1u) != 0;

  BatchEmitSink sink;
  BatchPcodeEmit pcode_emit(&sink, rt->sleigh);
  BatchAsmEmit   asm_emit(&sink);

  std::vector<InstrTmp> decoded;
  uintb addr = request->start;
  const uintb end = request->end;

  while (addr < end) {
    InstrTmp it;
    std::memset(&it.di, 0, sizeof(it.di));
    it.di.address = addr;
    it.di.flow_type = 0;
    it.di.flows = nullptr;
    it.di.flow_count = 0;
    it.di.delay_slot_byte_count = 0;
    it.di.delay_slot_depth = 0;
    it.di.has_delay_slots = 0;
    it.di.is_in_delay_slot = (uint1)(in_delay ? 1 : 0);
    it.di.fall_through = 0;
    it.di.pcode_ops = nullptr;
    it.di.pcode_count = 0;
    it.di.context_deltas = nullptr;
    it.di.context_delta_count = 0;
    it.di.status = 0;

    Address gh_addr(code_space, addr);
    int4 len = 0;
    try {
      len = rt->sleigh->instructionLength(gh_addr);
    } catch (...) {
      it.di.status = 4;  // Other
      it.di.length = 0;
      it.di.fall_through = addr;
      decoded.push_back(it);
      ++addr;
      continue;
    }

    if (len <= 0) {
      // Cannot decode an instruction at this address.
      it.di.status = 1;  // Unknown
      it.di.length = 0;
      it.di.fall_through = addr;
      decoded.push_back(it);
      ++addr;
      continue;
    }
    if (addr + (uintb)len > end) {
      // Not enough bytes left in the requested window.
      it.di.status = 2;  // Insufficient
      it.di.length = (uint4)len;
      it.di.fall_through = addr + (uintb)len;
      decoded.push_back(it);
      addr += (uintb)len;
      continue;
    }

    sink.reset(&it);
    try {
      rt->sleigh->printAssembly(asm_emit, gh_addr);
      rt->sleigh->oneInstruction(pcode_emit, gh_addr);
    } catch (...) {
      it.di.status = 4;  // Other
      it.di.length = (uint4)len;
      it.di.fall_through = addr + (uintb)len;
      decoded.push_back(it);
      addr += (uintb)len;
      continue;
    }

    it.di.length = (uint4)len;
    it.di.fall_through = addr + (uintb)len;
    it.di.flow_type = (uint4)infer_flow_type(it);
    collect_flows(it);
    it.di.flow_count = (uint4)it.flows.size();
    it.di.flows = it.di.flow_count ? it.flows.data() : nullptr;
    decoded.push_back(it);
    addr += (uintb)len;
  }

  // --- Allocate one self-contained block and patch all flat pointers. ---
  const size_t n = decoded.size();
  size_t vtotal = 0, ototal = 0, stotal = 0, ftotal = 0;
  for (size_t i = 0; i < n; ++i) {
    vtotal += decoded[i].vpool.size() * sizeof(VarnodeFlat);
    ototal += decoded[i].ops.size()    * sizeof(PcodeOpRawFlat);
    stotal += decoded[i].mnemonic.size() + 1;
    ftotal += decoded[i].flows.size()  * sizeof(uintb);
  }
  const size_t off_di = sizeof(BatchBlockHeader);
  const size_t off_vn = off_di + n * sizeof(DecodedInstruction);
  const size_t off_op = off_vn + vtotal;
  const size_t off_fl = off_op + ototal;
  const size_t off_st = off_fl + ftotal;
  const size_t total  = off_st + stotal;

  void* block = std::malloc(total);
  if (!block) { set_error("out of memory"); return 1; }
  std::memset(block, 0, total);

  BatchBlockHeader* hdr = (BatchBlockHeader*)block;
  hdr->magic = kBatchMagic;
  hdr->count = (uint4)n;

  DecodedInstruction* dis = (DecodedInstruction*)((char*)block + off_di);
  VarnodeFlat*        varr= (VarnodeFlat*)((char*)block + off_vn);
  PcodeOpRawFlat*     oarr= (PcodeOpRawFlat*)((char*)block + off_op);
  uintb*              farr= (uintb*)((char*)block + off_fl);
  char*               sarr= (char*)block + off_st;

  size_t vcur = 0, ocur = 0, scur = 0, fcur = 0;
  for (size_t i = 0; i < n; ++i) {
    InstrTmp& src = decoded[i];
    DecodedInstruction& d = dis[i];
    d = src.di;

    // mnemonic
    if (!src.mnemonic.empty()) {
      std::memcpy(sarr + scur, src.mnemonic.data(), src.mnemonic.size());
      sarr[scur + src.mnemonic.size()] = '\0';
      d.mnemonic = sarr + scur;
      scur += src.mnemonic.size() + 1;
    } else {
      d.mnemonic = nullptr;
    }

    // flows are read-only offsets into the same allocation block.
    if (!src.flows.empty()) {
      uintb* fbase = farr + fcur;
      std::memcpy(fbase, src.flows.data(), src.flows.size() * sizeof(uintb));
      d.flows = fbase;
      fcur += src.flows.size();
    } else {
      d.flows = nullptr;
    }

    // varnode pool for this instruction
    VarnodeFlat* vbase = varr + vcur;
    if (!src.vpool.empty()) {
      std::memcpy(vbase, src.vpool.data(),
                  src.vpool.size() * sizeof(VarnodeFlat));
      vcur += src.vpool.size();
    }

    // p-code arrays
    if (!src.ops.empty()) {
      PcodeOpRawFlat* obase = oarr + ocur;
      for (size_t j = 0; j < src.ops.size(); ++j) {
        const FlatOpTmp& f = src.ops[j];
        PcodeOpRawFlat& o = obase[j];
        o.opcode     = f.opcode;
        o.seq_offset = f.seq_offset;
        o.seq_index  = f.seq_index;
        o.output     = (f.out_index >= 0) ? &vbase[f.out_index] : nullptr;
        o.inputs_count = f.in_count;
        o.inputs     = (f.in_count > 0) ? &vbase[f.in_base] : nullptr;
      }
      d.pcode_ops = obase;
      d.pcode_count = (uint4)src.ops.size();
      ocur += src.ops.size();
    } else {
      d.pcode_ops = nullptr;
      d.pcode_count = 0;
    }
  }

  *out_results = dis;
  *out_count   = (uint4)n;
  return 0;
  } catch (const std::exception& e) {
    set_error(std::string("ghidra_disasm_batch_decode threw: ") + e.what());
    return 1;
  } catch (...) {
    set_error("ghidra_disasm_batch_decode threw: unknown exception");
    return 1;
  }
}

// ---------------------------------------------------------------------------
// ghidra_disasm_batch_free
// ---------------------------------------------------------------------------
extern "C" GHIDRA_DISASM_API void ghidra_disasm_batch_free(
    GhidraDisasmSession* session, DecodedInstruction* results) {
  (void)session;
  if (!results) return;
  try {
    char* block = (char*)results - sizeof(BatchBlockHeader);
    BatchBlockHeader* hdr = (BatchBlockHeader*)block;
    if (hdr->magic == kBatchMagic) std::free(block);
  } catch (const std::exception& e) {
    set_error(std::string("ghidra_disasm_batch_free threw: ") + e.what());
  } catch (...) {
    set_error("ghidra_disasm_batch_free threw: unknown exception");
  }
}

// ---------------------------------------------------------------------------
// ghidra_disasm_shutdown
// ---------------------------------------------------------------------------
extern "C" GHIDRA_DISASM_API void ghidra_disasm_shutdown(
    GhidraDisasmSession* session) {
  if (!session) return;
  try {
    // shutdown is called after all batches finish (stage-1 serial contract);
    // no lock here — deleting a session while holding its own mutex is UB.
    for (auto& kv : session->runtimes) delete kv.second;
    session->runtimes.clear();
    session->sla_search_paths.clear();
    delete session;
    clear_error();
  } catch (const std::exception& e) {
    set_error(std::string("shutdown threw: ") + e.what());
  } catch (...) {
    set_error("shutdown threw: unknown exception");
  }
}

// ---------------------------------------------------------------------------
// ghidra_disasm_last_error
// ---------------------------------------------------------------------------
extern "C" GHIDRA_DISASM_API const char* ghidra_disasm_last_error(
    GhidraDisasmSession* session) {
  try {
    (void)session;
    return g_last_error.c_str();
  } catch (const std::exception& e) {
    static thread_local std::string fallback = std::string("ghidra_disasm_last_error threw: ") + e.what();
    return fallback.c_str();
  } catch (...) {
    static thread_local std::string fallback = "ghidra_disasm_last_error threw: unknown exception";
    return fallback.c_str();
  }
}
