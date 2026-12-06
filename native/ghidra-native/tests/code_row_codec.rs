//! Temporary harness for the LS-2 code row decoders while `src/db/mod.rs` is
//! owned by the UC-C1 session. The module is compiled through `#[path]` so the
//! shared registration file is not touched until Task 5.

#[path = "../src/db/code.rs"]
mod code;
