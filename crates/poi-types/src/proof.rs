use crate::{EvidenceId, InvariantId, SubjectId};

/// Evidence supplied to an invariant implementation.
///
/// `payload` is opaque to this crate. Canonical encoding, content addressing,
/// and cryptographic commitments are deliberately left for a later milestone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Evidence {
    pub id: EvidenceId,
    pub subject: SubjectId,
    pub payload: Vec<u8>,
}

impl Evidence {
    pub fn new(id: EvidenceId, subject: SubjectId, payload: Vec<u8>) -> Self {
        Self { id, subject, payload }
    }
}

/// Outcome of evaluating evidence against an invariant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationStatus {
    Satisfied,
    Violated,
}

/// A structured result produced by an invariant implementation.
///
/// This is an application-level verification record, not a zero-knowledge
/// proof, signature, or independently checkable cryptographic proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationProof {
    pub invariant: InvariantId,
    pub subject: SubjectId,
    pub evidence: EvidenceId,
    pub status: VerificationStatus,
    pub statement: String,
}

impl VerificationProof {
    pub fn new(
        invariant: InvariantId,
        subject: SubjectId,
        evidence: EvidenceId,
        status: VerificationStatus,
        statement: impl Into<String>,
    ) -> Self {
        Self {
            invariant,
            subject,
            evidence,
            status,
            statement: statement.into(),
        }
    }
}
