use core::fmt;

use crate::{Evidence, InvariantId, VerificationResult};

/// A deterministic rule for evaluating evidence about a subject.
///
/// For identical invariant definitions and evidence, implementations are
/// expected to return identical results.
pub trait Invariant {
    /// Returns the stable identifier of this invariant definition.
    fn id(&self) -> &InvariantId;

    /// Evaluates evidence against this invariant.
    ///
    /// A violation is a completed evaluation represented by
    /// `VerificationStatus::Violated`, not an execution error.
    /// Errors mean that evaluation could not be completed.
    fn verify(&self, evidence: &Evidence) -> Result<VerificationResult, VerificationError>;
}

/// Errors that prevent an invariant from being evaluated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerificationError {
    InvalidEvidence(String),
    UnsupportedEvidence(String),
    EvaluationFailed(String),
}

impl fmt::Display for VerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEvidence(message) => write!(formatter, "invalid evidence: {message}"),
            Self::UnsupportedEvidence(message) => {
                write!(formatter, "unsupported evidence: {message}")
            }
            Self::EvaluationFailed(message) => {
                write!(formatter, "evaluation failed: {message}")
            }
        }
    }
}

impl std::error::Error for VerificationError {}
