//! DA60 native long-key B+ tree engine.
//!
//! Task 1 supplies persistent table/handle ownership and the operation surface.
//! Node codecs and mutations arrive in later tasks; their absence is reported
//! explicitly rather than hidden behind an in-memory fallback.

// Keep the direct persistent-engine contract test available under cfg(test),
// but do not compile an unselected persistent backend into feature builds.
#[cfg(any(test, not(feature = "test-table-engine")))]
pub(crate) mod engine;
