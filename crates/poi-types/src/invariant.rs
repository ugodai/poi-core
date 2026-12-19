use core::fmt;

use crate::proof::{Evidence, VerificationProof};

/// A rule that can evaluate evidence about a subject.
///
/// Implementations define their own evidence and proof representations.
/// The trait does not imply that a proof is cryptographic or that successful
/// verification establishes consensus or finality.
pub trait Invariant {
    type Error: fmt::Debug + fmt::Display;

    /// Returns the stable identifier of this invariant definition.
    fn id(&self) -> &crate::InvariantId;

    /// Evaluates evidence and returns a proof of the verification result.
    fn verify(&self, evidence: &Evidence) -> Result<VerificationProof, Self::Error>;
}

/// A generic error for callers that need to report verification failures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerificationError {
    InvalidEvidence(String),
    InvariantViolation(String),
    UnsupportedEvidence(String),
}

impl fmt::Display for VerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEvidence(message) => write!(formatter, "invalid evidence: {message}"),
            Self::InvariantViolation(message) => {
                write!(formatter, "invariant violation: {message}")
            }
            Self::UnsupportedEvidence(message) => {
                write!(formatter, "unsupported evidence: {message}")
            }
        }
    }
}

impl std::error::Error for VerificationError {}
