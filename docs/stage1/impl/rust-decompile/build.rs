use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));

    // GHIDRA_FFI_LIB_DIR overrides the default sibling cpp-ffi/out directory.
    // A relative value is resolved against the crate manifest directory.
    let lib_dir = match env::var("GHIDRA_FFI_LIB_DIR") {
        Ok(v) if !v.trim().is_empty() => {
            let p = PathBuf::from(&v);
            if p.is_absolute() { p } else { manifest_dir.join(p) }
        }
        _ => manifest_dir.join("..").join("cpp-ffi").join("out"),
    };

    println!("cargo:rustc-link-search=native={}", lib_dir.display());

// W2-C retry: pull in the entire static archive.
//
// The C++ library registers each decompiler capability through a global
// static initializer (CapabilityPoint::CapabilityPoint()). The original
// ghidra_process executable linked every .obj directly, so all static
// initializers ran. Once the FFI shim is packaged into a .lib, link.exe
// extracts only the objects whose symbols are referenced: objects that
// contribute nothing but a global constructor are dropped, leaving the
// capability registry incomplete and decompile failing with
// "No architecture registered with decompiler".
//
// /WHOLEARCHIVE forces every object in ghidra_decomp_ffi.lib into the
// image, restoring the original behavior. We deliberately do NOT also
// pass /DEFAULTLIB:ghidra_decomp_ffi — the explicit /WHOLEARCHIVE already
// pulls the objects in (and avoids duplicate-symbol risk from a combined
// -l static + WHOLEARCHIVE).
println!("cargo:rustc-link-arg=/WHOLEARCHIVE:ghidra_decomp_ffi.lib");

// Rust MSVC target uses link.exe. /LTCG is required when the C++ lib was
// compiled with /GL (Gradle flags); it is harmless for plain /MD objects.
println!("cargo:rustc-link-arg=/LTCG");

    // Re-run when the override changes so a different lib dir takes effect.
    println!("cargo:rerun-if-env-changed=GHIDRA_FFI_LIB_DIR");
}
