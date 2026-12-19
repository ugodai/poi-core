//! Foundational types for the Proof of Invariant (PoI) protocol.
//!
//! This crate intentionally contains no consensus, networking, storage, or
//! cryptographic implementation.

pub mod identity;
pub mod invariant;
pub mod proof;
pub mod result;

pub use identity::{EvidenceId, InvariantId, SubjectId};
pub use invariant::{Invariant, VerificationError};
pub use proof::{Evidence, VerificationProof};
pub use result::{VerificationResult, VerificationStatus};
