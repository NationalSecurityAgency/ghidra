/* ###
 * Stage 1 C++ FFI shim for the Ghidra decompiler engine.
 *
 * Exposes the frozen extern "C" ABI (decision-log.md D1).  The engine's
 * original main() (ghidra_process.cc:511) is compiled with
 * /Dmain=ghidra_original_main so it does not collide with Rust's main.
 *
 * All wire-protocol behavior stays in C++: readCommand() owns the stream
 * protocol and no protocol data crosses the ABI boundary.
 */
#include "ghidra_process.hh"
#include "marshal.hh"
#include "capability.hh"

#ifdef _WINDOWS
#include <fcntl.h>
#include <io.h>
#endif
#include <csignal>
#include <cstdlib>
#include <new>
#include <string>

// Opaque handle type.  The engine keeps no per-session C++ state today, so the
// handle is a token; allocation lifetime is managed wholly by the C++ side.
typedef struct GhidraDecompSession { int reserved; } GhidraDecompSession;

// stderr-only diagnostic string (no exceptions/data cross the ABI).
static std::string g_last_error;

// Catch the signal so the OS doesn't pop up a dialog (mirrors the original
// segvHandler in ghidra_process.cc:503-507 exactly).
static void ffi_segv_handler(int sig)
{
  (void)sig;
  _Exit(1);
}

extern "C" {

int ghidra_decomp_init(int argc, char **argv, GhidraDecompSession **out)
{
  (void)argc;
  (void)argv;
  if (out == 0) return -1;
  *out = 0;
  g_last_error.clear();
  try {
    std::signal(SIGSEGV, &ffi_segv_handler);
#ifdef _WINDOWS
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    ghidra::AttributeId::initialize();
    ghidra::ElementId::initialize();
    ghidra::CapabilityPoint::initializeAll();
    *out = new GhidraDecompSession();
    (*out)->reserved = 0;
    return 0;
  }
  catch (...) {
    g_last_error = "ghidra_decomp_init: unknown C++ exception";
    return -1;
  }
}

int ghidra_decomp_run(GhidraDecompSession *s)
{
  (void)s;
  g_last_error.clear();
  try {
    int status = 0;
    while (status == 0) {
      status = ghidra::GhidraCapability::readCommand(std::cin, std::cout);
    }
    return status;
  }
  catch (const std::exception &e) {
    g_last_error = std::string("ghidra_decomp_run: ") + e.what();
    return -1;
  }
  catch (...) {
    g_last_error = "ghidra_decomp_run: unknown C++ exception";
    return -1;
  }
}

void ghidra_decomp_shutdown(GhidraDecompSession *s)
{
  try {
    ghidra::GhidraCapability::shutDown();
  }
  catch (...) {
    g_last_error = "ghidra_decomp_shutdown: unknown C++ exception";
  }
  delete s;
}

const char *ghidra_decomp_last_error(GhidraDecompSession *s)
{
  (void)s;
  return g_last_error.c_str();
}

} // extern "C"
