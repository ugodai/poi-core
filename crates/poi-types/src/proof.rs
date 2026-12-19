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

/// A structured artifact supporting an invariant evaluation.
///
/// This is not automatically a cryptographic proof, signature, or
/// independently checkable certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationProof {
    pub invariant: InvariantId,
    pub subject: SubjectId,
    pub evidence: EvidenceId,
    pub statement: String,
}

impl VerificationProof {
    pub fn new(
        invariant: InvariantId,
        subject: SubjectId,
        evidence: EvidenceId,
        statement: impl Into<String>,
    ) -> Self {
        Self {
            invariant,
            subject,
            evidence,
            statement: statement.into(),
        }
    }
}
