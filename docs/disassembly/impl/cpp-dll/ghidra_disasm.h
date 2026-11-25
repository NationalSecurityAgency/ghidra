// ghidra_disasm.h — frozen Batch ABI for Ghidra native disassembly DLL.
// Signatures are copied verbatim from docs/disassembly/design/batch-abi-freeze.md §4.1.
// Status codes from §3.5; struct field order from §2.1 / §3.1 / §3.2 / §3.3.
#ifndef GHIDRA_DISASM_H
#define GHIDRA_DISASM_H

#include <stdint.h>

#if defined(_WIN32) || defined(__CYGWIN__)
#  ifdef GHIDRA_DISASM_EXPORTS
#    define GHIDRA_DISASM_API __declspec(dllexport)
#  else
#    define GHIDRA_DISASM_API __declspec(dllimport)
#  endif
#else
#  define GHIDRA_DISASM_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Scalar aliases matching batch-abi-freeze.md §2.1 / §3.1. */
typedef uint8_t  uint1;
typedef uint32_t uint4;
typedef uint64_t uintb;

typedef struct GhidraDisasmSession GhidraDisasmSession;

/* --- Batch input (batch-abi-freeze.md §2.1, 11 fields) --- */
typedef struct BatchRequest {
  uint4         address_space_id;   /* start space serializable id (uint4)          */
  uintb         start;              /* inclusive [start,end)                         */
  uintb         end;                /* exclusive; must be >= start                   */
  const char   *arch_id;            /* language id / .sla locator; NUL-terminated    */
  const char   *sla_path;           /* .sla path; arch_id or sla_path required       */
  const uint8_t*bytes;              /* continuous snapshot; Java-owned               */
  uintb         bytes_len;          /* valid byte count incl. over-read margin       */
  uintb         bytes_base_addr;    /* address offset that bytes[0] maps to          */
  const uint4  *initial_context_words; /* packed context int[] words, Java-owned     */
  uint4         context_word_count; /* length of initial_context_words               */
  uint4         flags;              /* bit0 = inDelaySlot (SleighLanguage.java:379)  */
} BatchRequest;

/* --- P-code flat structures (batch-abi-freeze.md §3.2) --- */
typedef struct VarnodeFlat {
  uint4  space_id;   /* AddrSpace->getIndex(); const space uses its index */
  uintb  offset;     /* varnode offset within space                       */
  uint4  size;       /* number of bytes                                   */
} VarnodeFlat;

typedef struct PcodeOpRawFlat {
  uint4             opcode;        /* OpCode enum value 0..74 (PCODE_MAX=75) */
  uintb             seq_offset;    /* seq machine-instruction address         */
  uint4             seq_index;     /* seq ordinal within the instruction      */
  const VarnodeFlat*output;        /* NULL when op has no output varnode      */
  uint4             inputs_count;
  const VarnodeFlat*inputs;        /* array of inputs_count entries, or NULL  */
} PcodeOpRawFlat;

/* --- Context delta (batch-abi-freeze.md §3.3, 5-tuple) --- */
typedef struct ContextDelta {
  uint4  addr_space;    /* AddrSpace->getIndex() of commit target */
  uintb  addr_offset;   /* commit target offset                    */
  uint4  num;           /* context word index                      */
  uint4  mask;          /* context word mask                       */
  uint4  value;         /* value = ctx[num] & mask                 */
} ContextDelta;

/* --- Per-instruction output (batch-abi-freeze.md §3.1, 12+ fields) --- */
typedef struct DecodedInstruction {
  uintb               address;              /* start offset of instruction        */
  uint4               length;               /* instruction length in bytes        */
  const char         *mnemonic;             /* NUL-terminated mnemonic string     */
  uint4               flow_type;            /* flow classification (0 in v1)      */
  const uintb        *flows;                /* flow target offsets, or NULL       */
  uint4               flow_count;
  uint4               delay_slot_byte_count;
  uint4               delay_slot_depth;
  uint1               has_delay_slots;
  uint1               is_in_delay_slot;
  uintb               fall_through;         /* address + length (redundant)       */
  const PcodeOpRawFlat*pcode_ops;           /* pcode array, or NULL               */
  uint4               pcode_count;
  const ContextDelta *context_deltas;       /* context commit array, or NULL      */
  uint4               context_delta_count;
  uint4               status;               /* 0=OK 1=Unknown 2=Insufficient     */
                                             /* 3=NestedDelaySlot 4=Other          */
} DecodedInstruction;

/* --- Lifecycle (batch-abi-freeze.md §4.1, verbatim) --- */

/* 返回 0 成功；非 0 失败，错误细节见 last_error。 */
GHIDRA_DISASM_API int ghidra_disasm_init(int argc, char **argv,
                                         GhidraDisasmSession **out_session);

/* 一次解码 [start,end)；成功返回 0，结果经 out_results/out_count 交付。 */
GHIDRA_DISASM_API int ghidra_disasm_batch_decode(
    GhidraDisasmSession *session,
    const BatchRequest *request,
    DecodedInstruction **out_results,
    uint4 *out_count);

/* 释放 batch_decode 分配的输出块；NULL 安全。 */
GHIDRA_DISASM_API void ghidra_disasm_batch_free(GhidraDisasmSession *session,
                                                DecodedInstruction *results);

GHIDRA_DISASM_API void ghidra_disasm_shutdown(GhidraDisasmSession *session);

GHIDRA_DISASM_API const char *ghidra_disasm_last_error(
    GhidraDisasmSession *session);

#ifdef __cplusplus
}
#endif

#endif /* GHIDRA_DISASM_H */