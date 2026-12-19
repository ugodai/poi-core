use poi_types::{SubjectId, VerificationError};

const SIGNING_DOMAIN: &[u8] = b"POI:SIGNED-SEQUENCE-STATEMENT:V1\\0";

/// A signed claim that a subject authorized one operation at a sequence position.
///
/// The signature scheme is intentionally external: this type defines the
/// exact message bytes, while a `SignatureVerifier` supplies cryptographic
/// verification for the chosen key and signature algorithm.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedSequenceStatement {
    pub signer: SubjectId,
    pub stream_id: String,
    pub sequence: u64,
    pub operation_digest: [u8; 32],
    pub signature: Vec<u8>,
}

impl SignedSequenceStatement {
    pub fn new(
        signer: SubjectId,
        stream_id: impl Into<String>,
        sequence: u64,
        operation_digest: [u8; 32],
        signature: Vec<u8>,
    ) -> Self {
        Self {
            signer,
            stream_id: stream_id.into(),
            sequence,
            operation_digest,
            signature,
        }
    }

    /// Returns the canonical bytes that the signer must sign.
    ///
    /// The domain separator prevents these bytes from being confused with
    /// messages from another protocol or message type.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, VerificationError> {
        if self.stream_id.is_empty() {
            return Err(invalid("stream identifier must not be empty"));
        }
        let signer = self.signer.as_str().as_bytes();
        let signer_len = u16::try_from(signer.len())
            .map_err(|_| invalid("signer identifier exceeds 65535 bytes"))?;
        let stream = self.stream_id.as_bytes();
        let stream_len = u16::try_from(stream.len())
            .map_err(|_| invalid("stream identifier exceeds 65535 bytes"))?;

        let mut bytes = Vec::with_capacity(
            SIGNING_DOMAIN.len() + 2 + signer.len() + 2 + stream.len() + 8 + 32,
        );
        bytes.extend_from_slice(SIGNING_DOMAIN);
        bytes.extend_from_slice(&signer_len.to_be_bytes());
        bytes.extend_from_slice(signer);
        bytes.extend_from_slice(&stream_len.to_be_bytes());
        bytes.extend_from_slice(stream);
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.operation_digest);
        Ok(bytes)
    }
}

/// A self-contained pair of conflicting signed statements.
///
/// The proof contains both signed claims. It does not contain a trusted
/// public key or choose a signature algorithm; the verifier supplies the
/// appropriate key resolution and cryptographic implementation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EquivocationProof {
    pub first: SignedSequenceStatement,
    pub second: SignedSequenceStatement,
}

impl EquivocationProof {
    pub fn new(
        first: SignedSequenceStatement,
        second: SignedSequenceStatement,
    ) -> Result<Self, VerificationError> {
        validate_conflict(&first, &second)?;
        Ok(Self { first, second })
    }

    /// Independently checks the conflict and both signatures.
    ///
    /// Returns `Ok(false)` if either signature is invalid. Malformed proofs
    /// and verifier failures are returned as errors.
    pub fn verify<V: SignatureVerifier>(
        &self,
        verifier: &V,
    ) -> Result<bool, VerificationError> {
        validate_conflict(&self.first, &self.second)?;
        let first_message = self.first.signing_bytes()?;
        let second_message = self.second.signing_bytes()?;

        let first_valid = verifier.verify(
            &self.first.signer,
            &first_message,
            &self.first.signature,
        )?;
        if !first_valid {
            return Ok(false);
        }

        verifier.verify(
            &self.second.signer,
            &second_message,
            &self.second.signature,
        )
    }
}

/// Cryptographic signature verification supplied by the integrating protocol.
///
/// Implementations are responsible for resolving the signer's public key
/// according to the application-specific validator/key registry.
pub trait SignatureVerifier {
    fn verify(
        &self,
        signer: &SubjectId,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, VerificationError>;
}

/// Finds conflicting signed statements and returns deterministic proof pairs.
///
/// Exact duplicate statements are ignored. For each `(signer, stream, sequence)`
/// position, one proof is emitted for every pair of distinct operation digests.
pub fn detect_equivocations(
    statements: &[SignedSequenceStatement],
) -> Result<Vec<EquivocationProof>, VerificationError> {
    let mut ordered = statements.to_vec();
    for statement in &ordered {
        // Validate all fields needed for canonical signing before sorting/output.
        statement.signing_bytes()?;
        if statement.signature.is_empty() {
            return Err(invalid("signature must not be empty"));
        }
    }

    ordered.sort_by(|a, b| {
        (
            a.signer.as_str(),
            a.stream_id.as_str(),
            a.sequence,
            a.operation_digest,
            &a.signature,
        )
            .cmp(&(
                b.signer.as_str(),
                b.stream_id.as_str(),
                b.sequence,
                b.operation_digest,
                &b.signature,
            ))
    });
    ordered.dedup();

    let mut proofs = Vec::new();
    let mut start = 0;
    while start < ordered.len() {
        let mut end = start + 1;
        while end < ordered.len()
            && ordered[end].signer == ordered[start].signer
            && ordered[end].stream_id == ordered[start].stream_id
            && ordered[end].sequence == ordered[start].sequence
        {
            end += 1;
        }

        for left in start..end {
            for right in (left + 1)..end {
                if ordered[left].operation_digest != ordered[right].operation_digest {
                    proofs.push(EquivocationProof::new(
                        ordered[left].clone(),
                        ordered[right].clone(),
                    )?);
                }
            }
        }
        start = end;
    }

    Ok(proofs)
}

fn validate_conflict(
    first: &SignedSequenceStatement,
    second: &SignedSequenceStatement,
) -> Result<(), VerificationError> {
    if first.signer != second.signer {
        return Err(invalid("equivocation statements have different signers"));
    }
    if first.stream_id != second.stream_id {
        return Err(invalid("equivocation statements have different streams"));
    }
    if first.sequence != second.sequence {
        return Err(invalid("equivocation statements have different sequence numbers"));
    }
    if first.operation_digest == second.operation_digest {
        return Err(invalid("equivocation statements contain the same operation digest"));
    }
    if first.signature.is_empty() || second.signature.is_empty() {
        return Err(invalid("equivocation statement signature must not be empty"));
    }
    Ok(())
}

fn invalid(message: &str) -> VerificationError {
    VerificationError::InvalidEvidence(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MessageAsSignature;

    impl SignatureVerifier for MessageAsSignature {
        fn verify(
            &self,
            _signer: &SubjectId,
            message: &[u8],
            signature: &[u8],
        ) -> Result<bool, VerificationError> {
            Ok(message == signature)
        }
    }

    fn statement(digest: u8) -> SignedSequenceStatement {
        let mut value = SignedSequenceStatement::new(
            SubjectId::new("validator-1").unwrap(),
            "consensus",
            42,
            [digest; 32],
            Vec::new(),
        );
        value.signature = value.signing_bytes().unwrap();
        value
    }

    #[test]
    fn constructs_proof_from_conflicting_statements() {
        let proof = EquivocationProof::new(statement(1), statement(2)).unwrap();
        assert_eq!(proof.first.signer, proof.second.signer);
        assert_ne!(proof.first.operation_digest, proof.second.operation_digest);
    }

    #[test]
    fn rejects_statements_from_different_signers() {
        let first = statement(1);
        let mut second = statement(2);
        second.signer = SubjectId::new("validator-2").unwrap();
        second.signature = second.signing_bytes().unwrap();
        assert!(EquivocationProof::new(first, second).is_err());
    }

    #[test]
    fn rejects_same_operation_digest() {
        assert!(EquivocationProof::new(statement(1), statement(1)).is_err());
    }

    #[test]
    fn independently_verifies_both_signatures() {
        let proof = EquivocationProof::new(statement(1), statement(2)).unwrap();
        assert!(proof.verify(&MessageAsSignature).unwrap());
    }

    #[test]
    fn rejects_invalid_signature() {
        let first = statement(1);
        let mut second = statement(2);
        second.signature[0] ^= 0xff;
        let proof = EquivocationProof { first, second };
        assert!(!proof.verify(&MessageAsSignature).unwrap());
    }

    #[test]
    fn detector_ignores_duplicates_and_is_order_independent() {
        let a = statement(1);
        let b = statement(2);
        let c = statement(3);
        let first = detect_equivocations(&[a.clone(), b.clone(), a.clone(), c.clone()]).unwrap();
        let second = detect_equivocations(&[c, a, b]).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 3);
    }

    #[test]
    fn signing_bytes_bind_the_sequence_position_and_digest() {
        let first = statement(1);
        let mut changed = statement(1);
        changed.sequence += 1;
        assert_ne!(first.signing_bytes().unwrap(), changed.signing_bytes().unwrap());
    }
}
