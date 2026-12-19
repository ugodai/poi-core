use crate::VerificationProof;

/// Whether the evaluated invariant holds for the supplied evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationStatus {
    Satisfied,
    Violated,
}

/// Outcome of evaluating evidence against an invariant.
///
/// A violation is a valid completed evaluation, not an execution error.
/// The optional proof is a supporting artifact; it is not inherently
/// cryptographically verifiable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationResult {
    pub status: VerificationStatus,
    pub proof: Option<VerificationProof>,
}

impl VerificationResult {
    pub fn new(status: VerificationStatus) -> Self {
        Self { status, proof: None }
    }

    pub fn with_proof(status: VerificationStatus, proof: VerificationProof) -> Self {
        Self { status, proof: Some(proof) }
    }

    pub fn is_satisfied(&self) -> bool {
        self.status == VerificationStatus::Satisfied
    }

    pub fn is_violated(&self) -> bool {
        self.status == VerificationStatus::Violated
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EvidenceId, InvariantId, SubjectId};

    #[test]
    fn violation_is_a_result_not_an_error() {
        let result = VerificationResult::new(VerificationStatus::Violated);
        assert!(result.is_violated());
        assert!(result.proof.is_none());
    }

    #[test]
    fn proof_is_separate_from_evaluation_status() {
        let proof = VerificationProof::new(
            InvariantId::new("identity.integrity.v1").unwrap(),
            SubjectId::new("subject-1").unwrap(),
            EvidenceId::new("evidence-1").unwrap(),
            "Identity binding is valid.",
        );
        let result = VerificationResult::with_proof(VerificationStatus::Satisfied, proof);
        assert!(result.is_satisfied());
        assert!(result.proof.is_some());
    }
}
