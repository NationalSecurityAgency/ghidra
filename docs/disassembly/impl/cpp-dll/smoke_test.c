/* smoke_test.c -- standalone smoke test for ghidra_disasm.dll
 *
 * Dynamically loads the DLL (no import lib needed), fills a BatchRequest per
 * the frozen ABI in ghidra_disasm.h, and decodes a tiny x86-32 byte stream:
 *   55 89 e5 5d c3  ==  push ebp; mov ebp,esp; pop ebp; ret
 *
 * Build (from docs/disassembly/impl/cpp-dll, after vcvars64.bat):
 *   cl /nologo /MD smoke_test.c /Fe:smoke_test.exe
 *
 * Output is written to out/smoke_test.exe so the DLL sits next to the EXE.
 */

#include <windows.h>
#include <stdio.h>
#include <stdint.h>

/* ---- ABI: mirrored verbatim from ghidra_disasm.h (frozen) -------------- */
typedef uint8_t  uint1;
typedef uint32_t uint4;
typedef uint64_t uintb;

typedef struct GhidraDisasmSession GhidraDisasmSession;

typedef struct BatchRequest {
    uint4         address_space_id;
    uintb         start;
    uintb         end;
    const char   *arch_id;
    const char   *sla_path;
    const uint8_t*bytes;
    uintb         bytes_len;
    uintb         bytes_base_addr;
    const uint4  *initial_context_words;
    uint4         context_word_count;
    uint4         flags;
} BatchRequest;

typedef struct VarnodeFlat {
    uint4  space_id;
    uintb  offset;
    uint4  size;
} VarnodeFlat;

typedef struct PcodeOpRawFlat {
    uint4             opcode;
    uintb             seq_offset;
    uint4             seq_index;
    const VarnodeFlat*output;
    uint4             inputs_count;
    const VarnodeFlat*inputs;
} PcodeOpRawFlat;

typedef struct ContextDelta {
    uint4  addr_space;
    uintb  addr_offset;
    uint4  num;
    uint4  mask;
    uint4  value;
} ContextDelta;

typedef struct DecodedInstruction {
    uintb               address;
    uint4               length;
    const char         *mnemonic;
    uint4               flow_type;
    const uintb        *flows;
    uint4               flow_count;
    uint4               delay_slot_byte_count;
    uint4               delay_slot_depth;
    uint1               has_delay_slots;
    uint1               is_in_delay_slot;
    uintb               fall_through;
    const PcodeOpRawFlat*pcode_ops;
    uint4               pcode_count;
    const ContextDelta *context_deltas;
    uint4               context_delta_count;
    uint4               status;
} DecodedInstruction;

/* flow_type values mirror Java RefType byte constants.
 * Source: Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/symbol/RefType.java:42-71 */
#define REF_FALL_THROUGH         0u  /* __FALL_THROUGH */
#define REF_UNCONDITIONAL_JUMP   1u  /* __UNCONDITIONAL_JUMP */
#define REF_CONDITIONAL_JUMP     2u  /* __CONDITIONAL_JUMP */
#define REF_UNCONDITIONAL_CALL   3u  /* __UNCONDITIONAL_CALL */
#define REF_TERMINATOR           5u  /* __TERMINATOR */
#define REF_COMPUTED_JUMP        6u  /* __COMPUTED_JUMP */
#define REF_COMPUTED_CALL        8u  /* __COMPUTED_CALL */
#define REF_CALL_TERMINATOR     10u  /* __CALL_TERMINATOR */

static const char *flow_name(uint4 t)
{
    switch (t) {
    case REF_FALL_THROUGH:        return "FALL_THROUGH";
    case REF_UNCONDITIONAL_JUMP:  return "UNCONDITIONAL_JUMP";
    case REF_CONDITIONAL_JUMP:    return "CONDITIONAL_JUMP";
    case REF_UNCONDITIONAL_CALL:  return "UNCONDITIONAL_CALL";
    case REF_TERMINATOR:          return "TERMINATOR";
    case REF_COMPUTED_JUMP:       return "COMPUTED_JUMP";
    case REF_COMPUTED_CALL:       return "COMPUTED_CALL";
    case REF_CALL_TERMINATOR:     return "CALL_TERMINATOR";
    default:                      return "UNKNOWN";
    }
}

typedef int (*PFN_init)(int, char **, GhidraDisasmSession **);
typedef int (*PFN_batch_decode)(GhidraDisasmSession *, const BatchRequest *,
                                DecodedInstruction **, uint4 *);
typedef void (*PFN_batch_free)(GhidraDisasmSession *, DecodedInstruction *);
typedef void (*PFN_shutdown)(GhidraDisasmSession *);
typedef const char *(*PFN_last_error)(GhidraDisasmSession *);

static PFN_init         p_init;
static PFN_batch_decode p_batch_decode;
static PFN_batch_free   p_batch_free;
static PFN_shutdown     p_shutdown;
static PFN_last_error   p_last_error;

static GhidraDisasmSession *g_session = NULL;

static void report_error(const char *where)
{
    const char *msg = "(no session / no last_error)";
    if (p_last_error && g_session)
        msg = p_last_error(g_session);
    fprintf(stderr, "[FAIL] %s: %s\n", where, msg ? msg : "(null)");
}

int main(void)
{
    HMODULE dll = NULL;
    /* Unbuffered stdout so progress/results survive an unexpected crash. */
    setvbuf(stdout, NULL, _IONBF, 0);
    static char arg0[16] = "smoke_test";
    char *argv[1];
    uint8_t code[16] = { 0x55, 0x89, 0xE5, 0x5D, 0xC3, 0, 0, 0,
                         0, 0, 0, 0, 0, 0, 0, 0 };
    BatchRequest req;
    DecodedInstruction *results = NULL;
    uint4 count = 0;
    uint4 i;
    int rc;
    int failures = 0;
    int ret = 1;

    argv[0] = arg0; /* unused placeholder; argc=1 per smoke spec */

    /* 1. Load DLL and resolve all five exports by their C symbol names. */
    dll = LoadLibraryA("ghidra_disasm.dll");
    if (!dll) {
        fprintf(stderr, "[FAIL] LoadLibraryA failed, GetLastError=%lu\n",
                (unsigned long)GetLastError());
        return 1;
    }
    p_init        = (PFN_init)GetProcAddress(dll, "ghidra_disasm_init");
    p_batch_decode= (PFN_batch_decode)GetProcAddress(dll, "ghidra_disasm_batch_decode");
    p_batch_free  = (PFN_batch_free)GetProcAddress(dll, "ghidra_disasm_batch_free");
    p_shutdown    = (PFN_shutdown)GetProcAddress(dll, "ghidra_disasm_shutdown");
    p_last_error  = (PFN_last_error)GetProcAddress(dll, "ghidra_disasm_last_error");
    if (!p_init || !p_batch_decode || !p_batch_free || !p_shutdown || !p_last_error) {
        fprintf(stderr, "[FAIL] GetProcAddress failed: init=%p decode=%p free=%p "
                        "shutdown=%p last_error=%p\n",
                (void *)p_init, (void *)p_batch_decode, (void *)p_batch_free,
                (void *)p_shutdown, (void *)p_last_error);
        FreeLibrary(dll);
        return 1;
    }
    printf("[OK] LoadLibraryA + 5 GetProcAddress succeeded\n");

    /* 2. init */
    rc = p_init(1, argv, &g_session);
    if (rc != 0 || !g_session) {
        report_error("ghidra_disasm_init");
        FreeLibrary(dll);
        return 1;
    }
    printf("[OK] ghidra_disasm_init rc=0 session=%p\n", (void *)g_session);

    /* 3. Fill BatchRequest exactly per frozen ABI (field order matters). */
    req.address_space_id      = 0;
    req.start                 = 0;
    req.end                   = 5;
    req.arch_id               = NULL;
    req.sla_path              = "D:\\prog\\github\\ghidra\\Ghidra\\Processors\\x86\\data\\languages\\x86.sla";
    req.bytes                 = code;
    req.bytes_len             = 16; /* 5 real bytes + over-read margin */
    req.bytes_base_addr       = 0;
    req.initial_context_words = NULL;
    req.context_word_count    = 0;
    req.flags                 = 0;
    /* The base request above is reused by the RETF batch below; keep its
     * arch_id/sla_path set to the x86 .sla so the second decode can resolve
     * the language without re-specifying it. */

    /* 4. batch_decode */
    rc = p_batch_decode(g_session, &req, &results, &count);
    if (rc != 0) {
        report_error("ghidra_disasm_batch_decode");
        failures++;
        goto cleanup;
    }
    printf("[OK] ghidra_disasm_batch_decode rc=0 count=%u\n", (unsigned)count);

    /* 5. Print and assert every instruction. */
    printf("--- decoded instructions ---\n");
    for (i = 0; i < count; ++i) {
        DecodedInstruction *d = &results[i];
        const char *mnem = d->mnemonic ? d->mnemonic : "(null)";
        printf("  [%u] address=%llu length=%u mnemonic=%s flow_type=%u(%s) "
               "flow_count=%u pcode_count=%u status=%u\n",
               (unsigned)i, (unsigned long long)d->address, (unsigned)d->length,
               mnem, (unsigned)d->flow_type, flow_name(d->flow_type),
               (unsigned)d->flow_count, (unsigned)d->pcode_count,
               (unsigned)d->status);
        if (d->status != 0) {
            fprintf(stderr, "[FAIL] instruction %u status=%u (expected 0)\n",
                    (unsigned)i, (unsigned)d->status);
            failures++;
        }
        if (!d->mnemonic || !d->mnemonic[0]) {
            fprintf(stderr, "[FAIL] instruction %u has empty mnemonic\n", (unsigned)i);
            failures++;
        }
        if (d->length == 0) {
            fprintf(stderr, "[FAIL] instruction %u has length 0\n", (unsigned)i);
            failures++;
        }
        if (d->pcode_count == 0) {
            fprintf(stderr, "[FAIL] instruction %u has pcode_count 0\n", (unsigned)i);
            failures++;
        }
        if (i < 3 && d->flow_type != REF_FALL_THROUGH) {
            fprintf(stderr, "[FAIL] instruction %u flow_type=%u expected FALL_THROUGH(0)\n",
                    (unsigned)i, (unsigned)d->flow_type);
            failures++;
        }
        if (i == 3 && d->flow_type != REF_TERMINATOR) {
            fprintf(stderr, "[FAIL] instruction 3 flow_type=%u expected TERMINATOR(%u)\n",
                    (unsigned)d->flow_type, (unsigned)REF_TERMINATOR);
            failures++;
        }
    }
    printf("--- end instructions ---\n");
    if (count != 4) {
        fprintf(stderr, "[FAIL] expected 4 instructions, got %u\n", (unsigned)count);
        failures++;
    } else {
        /* Expected lengths: PUSH=1, MOV=2, POP=1, RET=1. */
        uint4 expected_len[4] = { 1, 2, 1, 1 };
        for (i = 0; i < 4; ++i) {
            if (results[i].length != expected_len[i]) {
                fprintf(stderr, "[FAIL] instruction %u length=%u expected %u\n",
                        (unsigned)i, (unsigned)results[i].length,
                        (unsigned)expected_len[i]);
                failures++;
            }
        }
    }

    /* Second request: branch bytes EB 05 (JMP +5), 74 02 (JE +2), C3 (RET).
     * This exercises p-code flow inference on a fresh address range. */
    {
        uint8_t branch_code[16] = { 0xEB, 0x05, 0x74, 0x02, 0xC3, 0, 0, 0,
                                    0, 0, 0, 0, 0, 0, 0, 0 };
        DecodedInstruction *bres = NULL;
        uint4 bcount = 0;
        uint4 expected_flow[3] = { REF_UNCONDITIONAL_JUMP,
                                   REF_CONDITIONAL_JUMP,
                                   REF_TERMINATOR };
        req.start = 0x100;
        req.end = 0x100 + 5;
        req.bytes = branch_code;
        req.bytes_len = 16;
        req.bytes_base_addr = 0x100;
        rc = p_batch_decode(g_session, &req, &bres, &bcount);
        if (rc != 0) {
            report_error("batch_decode (branch)");
            failures++;
        } else {
            printf("[OK] branch batch rc=0 count=%u\n", (unsigned)bcount);
            printf("--- branch instructions ---\n");
            for (i = 0; i < bcount; ++i) {
                DecodedInstruction *d = &bres[i];
                printf("  [%u] address=%llu length=%u mnemonic=%s flow_type=%u(%s) "
                       "flow_count=%u flow_target=%llu pcode_count=%u status=%u\n",
                       (unsigned)i, (unsigned long long)d->address,
                       (unsigned)d->length, d->mnemonic ? d->mnemonic : "(null)",
                       (unsigned)d->flow_type, flow_name(d->flow_type),
                       (unsigned)d->flow_count,
                       (unsigned long long)(d->flow_count && d->flows ? d->flows[0] : 0),
                       (unsigned)d->pcode_count, (unsigned)d->status);
            }
            printf("--- end branch instructions ---\n");
            if (bcount != 3) {
                fprintf(stderr, "[FAIL] branch batch expected 3 instructions, got %u\n",
                        (unsigned)bcount);
                failures++;
            } else {
                for (i = 0; i < 3; ++i) {
                    if (bres[i].flow_type != expected_flow[i]) {
                        fprintf(stderr,
                                "[FAIL] branch %u flow_type=%u expected %u(%s)\n",
                                (unsigned)i, (unsigned)bres[i].flow_type,
                                (unsigned)expected_flow[i], flow_name(expected_flow[i]));
                        failures++;
                    }
                }
                if (bres[0].flow_count != 1 || !bres[0].flows ||
                    bres[0].flows[0] != 0x107ULL) {
                    fprintf(stderr, "[FAIL] JMP flow target: count=%u target=%llu (expected 1, 0x107)\n",
                            (unsigned)bres[0].flow_count,
                            (unsigned long long)(bres[0].flows ? bres[0].flows[0] : 0));
                    failures++;
                }
                if (bres[1].flow_count != 1 || !bres[1].flows ||
                    bres[1].flows[0] != 0x106ULL) {
                    fprintf(stderr, "[FAIL] JZ flow target: count=%u target=%llu (expected 1, 0x106)\n",
                            (unsigned)bres[1].flow_count,
                            (unsigned long long)(bres[1].flows ? bres[1].flows[0] : 0));
                    failures++;
                }
            }
        }
        if (bres) p_batch_free(g_session, bres);
    }

    /* M-2: branch forms at a high base address. x86 SLEIGH folds EB 05 at
     * 0x401000 into the absolute target 0x401007 (delta from next=0x401002 is
     * 5, so the absolute path is taken). A SLEIGH variant that emits the raw
     * signed displacement 5 instead makes delta huge, so the relative path
     * computes next+5 = 0x401007. Both forms must agree. EB FB at 0x401002
     * exercises the backward case: folded absolute 0x400FFF, or rel -5. */
    {
        uint8_t branch_hi[16] = { 0xEB, 0x05, 0xEB, 0xFB, 0, 0, 0, 0,
                                  0, 0, 0, 0, 0, 0, 0, 0 };
        DecodedInstruction *hres = NULL;
        uint4 hcount = 0;
        uintb expected_hi[2] = { 0x401007ULL, 0x400FFFULL };
        req.start = 0x401000ULL;
        req.end   = 0x401004ULL;
        req.bytes = branch_hi;
        req.bytes_len = 16;
        req.bytes_base_addr = 0x401000ULL;
        rc = p_batch_decode(g_session, &req, &hres, &hcount);
        if (rc != 0) {
            report_error("batch_decode (branch high-base)");
            failures++;
        } else {
            uint4 k;
            if (hcount != 2) {
                fprintf(stderr, "[FAIL] high-base branch expected 2, got %u\n",
                        (unsigned)hcount);
                failures++;
            }
            for (k = 0; k < hcount && k < 2; ++k) {
                if (hres[k].flow_count != 1 || !hres[k].flows ||
                    hres[k].flows[0] != expected_hi[k]) {
                    fprintf(stderr,
                            "[FAIL] high-base branch %u target=%llu expected=%llu\n",
                            (unsigned)k,
                            (unsigned long long)(hres[k].flow_count && hres[k].flows
                                                 ? hres[k].flows[0] : 0),
                            (unsigned long long)expected_hi[k]);
                    failures++;
                }
            }
        }
        if (hres) p_batch_free(g_session, hres);
    }

    /* M-1/M-2 regression batch: RETF (CB), RET imm16 (C2 04 00) at a high
     * address so a *relative* branch varnode is distinguishable from an
     * absolute one. x86 SLEIGH folds branch targets into absolute addresses
     * (EB 05@0x100 -> 0x107), so M-2's relative path is also unit-tested by
     * the high-base branch batch above (both paths must yield 0x401007). */
    {
        uint8_t retf_code[8] = { 0xCB, 0xC2, 0x04, 0x00, 0, 0, 0, 0 };
        DecodedInstruction *rres = NULL;
        uint4 rcount = 0;
        req.start = 0x401000ULL;
        req.end   = 0x401004ULL;
        req.bytes = retf_code;
        req.bytes_len = 8;
        req.bytes_base_addr = 0x401000ULL;
        rc = p_batch_decode(g_session, &req, &rres, &rcount);
        if (rc != 0) {
            report_error("batch_decode (retf/ret imm16)");
            failures++;
        } else {
            printf("[OK] retf batch rc=0 count=%u\n", (unsigned)rcount);
            if (rcount != 2) {
                fprintf(stderr, "[FAIL] retf batch expected 2 instructions, got %u\n",
                        (unsigned)rcount);
                failures++;
            } else {
                if (rres[0].flow_type != REF_TERMINATOR) {
                    fprintf(stderr, "[FAIL] RETF flow_type=%u expected TERMINATOR\n",
                            (unsigned)rres[0].flow_type);
                    failures++;
                }
                if (rres[1].flow_type != REF_TERMINATOR) {
                    fprintf(stderr, "[FAIL] RET imm16 flow_type=%u expected TERMINATOR\n",
                            (unsigned)rres[1].flow_type);
                    failures++;
                }
                /* M-1: both return-address LOADs keep pointer-size const.
                 * RETF (CB) emits the return-address LOAD at input index 1
                 * (op4: in0=ESP, in1=const ptr-size); RET imm16 (C2 04 00)
                 * emits it at input index 1 as well (in1=const). Scan ALL
                 * inputs, not just inputs[0]. */
                {
                    uint4 k;
                    for (k = 0; k < 2; ++k) {
                        uint4 p, v;
                        int found = 0;
                        for (p = 0; p < rres[k].pcode_count && !found; ++p) {
                            const PcodeOpRawFlat *op = &rres[k].pcode_ops[p];
                            if (op->opcode != 2 /* CPUI_LOAD */) continue;
                            for (v = 0; v < op->inputs_count; ++v) {
                                if (op->inputs[v].space_id == 0 /* JTYPE_CONSTANT */ &&
                                    op->inputs[v].size == 8) {
                                    found = 1;
                                    break;
                                }
                            }
                        }
                        if (!found) {
                            fprintf(stderr,
                                    "[FAIL] retf batch insn %u: no pointer-size "
                                    "const-space LOAD input (M-1 regression)\n",
                                    (unsigned)k);
                            failures++;
                        }
                    }
                }
            }
        }
        if (rres) p_batch_free(g_session, rres);
    }

cleanup:
    if (results)
        p_batch_free(g_session, results);
    if (g_session)
        p_shutdown(g_session);
    FreeLibrary(dll);

    if (failures == 0) {
        printf("[PASS] smoke test: all assertions passed\n");
        ret = 0;
    } else {
        fprintf(stderr, "[FAIL] smoke test: %d assertion(s) failed\n", failures);
    }
    return ret;
}