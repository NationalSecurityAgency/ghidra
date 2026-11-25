/* ghidra_native.h — Unified Rust native kernel, ABI v1 (step 0 subset).
 * Signatures copied from docs/programdb/design/step0-unified-native-kernel.md §4.
 * Macro style follows docs/disassembly/impl/cpp-dll/ghidra_disasm.h (GHIDRA_DISASM_API -> GN_API).
 * Hand-written; no cbindgen (design §3).
 */
#ifndef GHIDRA_NATIVE_H
#define GHIDRA_NATIVE_H

#include <stdint.h>

#if defined(_WIN32)
#  ifdef GN_EXPORTS
#    define GN_API __declspec(dllexport)
#  else
#    define GN_API __declspec(dllimport)
#  endif
#else
#  if defined(__GNUC__) && __GNUC__ >= 4
#    define GN_API __attribute__((visibility("default")))
#  else
#    define GN_API
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Error codes (l0-abi-draft.md §0: 0/positive = success, negative = error).
 * Step 0 exports only gn_abi_version/gn_last_error/gn_last_error_kind/gn_native_ping;
 * GN_E_IO / GN_E_BAD_HANDLE / GN_E_ABI appear with the L0 functions in step 1. */
enum GnativeError {
  GN_OK            = 0,
  GN_E_IO          = -1,
  GN_E_ILLEGAL_ARG = -4,
  GN_E_BAD_HANDLE  = -100,
  GN_E_INTERNAL    = -101,
  GN_E_ABI         = -102
};

/* ABI version: (major << 16) | minor. v1.0 == 0x00010000.
 * Caller must reject a mismatched major version and fall back to the Java backend. */
GN_API uint32_t gn_abi_version(void);

/* UTF-8, NUL-terminated description of the last error on the calling thread.
 * Never returns NULL; empty string "" until an error is set on this thread.
 * Pointer is owned by the DLL and stays valid until the next call that sets
 * an error on the same thread. */
GN_API const char *gn_last_error(void);

/* Numeric kind of the last error on the calling thread (see enum above; 0 = none). */
GN_API int32_t gn_last_error_kind(void);

/* Link canary: writes *out_echo = seed ^ 0x5A5A and returns GN_OK.
 * If out_echo is NULL: returns GN_E_ILLEGAL_ARG and sets last_error
 * ("null out pointer", GN_E_ILLEGAL_ARG). Memory is caller-allocated. */
GN_API int32_t gn_native_ping(int32_t seed, int32_t *out_echo);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* GHIDRA_NATIVE_H */
