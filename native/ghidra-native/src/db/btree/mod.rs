//! DA60 native long-key B+ tree engine.

// Keep the direct persistent-engine contract test available under cfg(test),
// but do not compile an unselected persistent backend into feature builds.
#[cfg(any(test, not(feature = "test-table-engine")))]
pub(crate) mod engine;
// `fieldkey` is pure key-shape arithmetic (no engine state): the no-JVM
// reader (`native_reader.rs`) consults it even in `test-table-engine`
// builds, so it stays compiled there. The stateful engine modules below
// remain gated out.
#[cfg(any(test, not(feature = "test-table-engine")))]
mod cursor;
#[cfg(any(test, not(feature = "test-table-engine")))]
pub(crate) mod field_iter;
pub(crate) mod fieldkey;
#[cfg(any(test, not(feature = "test-table-engine")))]
pub(crate) mod fieldnode;
#[cfg(any(test, not(feature = "test-table-engine")))]
mod interior;
#[cfg(any(test, not(feature = "test-table-engine")))]
pub(crate) mod leaf_fixed;
#[cfg(any(test, not(feature = "test-table-engine")))]
pub(crate) mod node;
#[cfg(any(test, not(feature = "test-table-engine")))]
mod stats;

#[cfg(any(test, not(feature = "test-table-engine")))]
pub(crate) use node::Node;
#[cfg(test)]
pub(crate) use node::OpJournal;

#[cfg(test)]
mod tests;
