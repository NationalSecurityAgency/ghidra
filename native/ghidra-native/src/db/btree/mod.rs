//! DA60 native long-key B+ tree engine.
//!
//! Task 1 supplies persistent table/handle ownership and the operation surface.
//! Node codecs and mutations arrive in later tasks; their absence is reported
//! explicitly rather than hidden behind an in-memory fallback.

pub(crate) mod engine;
