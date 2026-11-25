// Stub implementation of the frozen Stage 1 FFI ABI for Rust self-test only.
// Do NOT use in production; the real C++ engine implements these in ghidra_decomp_ffi.
extern "C" {

struct GhidraDecompSession {
    int dummy;
};

int ghidra_decomp_init(int argc, char **argv, GhidraDecompSession **out) {
    (void)argc;
    (void)argv;
    static GhidraDecompSession fake;
    if (out) *out = &fake;
    return 0;
}

int ghidra_decomp_run(GhidraDecompSession *s) {
    (void)s;
    return 0; // no stdout writes, no stdin reads
}

void ghidra_decomp_shutdown(GhidraDecompSession *s) {
    (void)s;
}

const char *ghidra_decomp_last_error(GhidraDecompSession *s) {
    (void)s;
    return "";
}

} // extern "C"
