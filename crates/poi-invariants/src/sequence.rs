use poi_types::{
    Evidence, EvidenceId, Invariant, InvariantId, SubjectId, VerificationError,
    VerificationProof, VerificationResult, VerificationStatus,
};

const MAGIC: &[u8; 4] = b"POIS";
const VERSION: u8 = 1;
const DIGEST_LEN: usize = 32;

/// One operation commitment in a subject's sequence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SequenceRecord {
    pub stream_id: String,
    pub sequence: u64,
    pub operation_digest: [u8; 32],
    pub previous_digest: Option<[u8; 32]>,
}

impl SequenceRecord {
    pub fn new(stream_id: impl Into<String>, sequence: u64, operation_digest: [u8; 32],
        previous_digest: Option<[u8; 32]>) -> Self {
        Self { stream_id: stream_id.into(), sequence, operation_digest, previous_digest }
    }
}

/// Verifies sequence-position uniqueness and predecessor linkage.
#[derive(Clone, Debug)]
pub struct SequenceIntegrity { id: InvariantId }

impl SequenceIntegrity {
    pub fn new() -> Self {
        Self { id: InvariantId::new("sequence.integrity.v1")
            .expect("static invariant identifier is non-empty") }
    }

    /// Canonical versioned encoding used by this initial prototype.
    pub fn encode_records(records: &[SequenceRecord]) -> Result<Vec<u8>, VerificationError> {
        let count = u32::try_from(records.len())
            .map_err(|_| invalid("too many sequence records"))?;
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&count.to_be_bytes());
        for record in records {
            if record.stream_id.is_empty() { return Err(invalid("empty stream identifier")); }
            let stream = record.stream_id.as_bytes();
            let len = u16::try_from(stream.len())
                .map_err(|_| invalid("stream identifier exceeds 65535 bytes"))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(stream);
            out.extend_from_slice(&record.sequence.to_be_bytes());
            out.extend_from_slice(&record.operation_digest);
            match record.previous_digest {
                Some(digest) => { out.push(1); out.extend_from_slice(&digest); }
                None => out.push(0),
            }
        }
        Ok(out)
    }

    fn decode_records(payload: &[u8]) -> Result<Vec<SequenceRecord>, VerificationError> {
        let mut cursor = 0;
        if take(payload, &mut cursor, 4)? != MAGIC { return Err(invalid("invalid evidence magic")); }
        let version = take(payload, &mut cursor, 1)?[0];
        if version != VERSION {
            return Err(VerificationError::UnsupportedEvidence(
                format!("unsupported sequence evidence version: {version}")));
        }
        let count = u32::from_be_bytes(take(payload, &mut cursor, 4)?.try_into().unwrap());
        let mut records = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let len = u16::from_be_bytes(take(payload, &mut cursor, 2)?.try_into().unwrap()) as usize;
            if len == 0 { return Err(invalid("empty stream identifier")); }
            let stream_id = core::str::from_utf8(take(payload, &mut cursor, len)?)
                .map_err(|_| invalid("stream identifier is not UTF-8"))?.to_owned();
            let sequence = u64::from_be_bytes(take(payload, &mut cursor, 8)?.try_into().unwrap());
            let operation_digest = take(payload, &mut cursor, DIGEST_LEN)?.try_into().unwrap();
            let previous_digest = match take(payload, &mut cursor, 1)?[0] {
                0 => None,
                1 => Some(take(payload, &mut cursor, DIGEST_LEN)?.try_into().unwrap()),
                _ => return Err(invalid("invalid predecessor marker")),
            };
            records.push(SequenceRecord { stream_id, sequence, operation_digest, previous_digest });
        }
        if cursor != payload.len() { return Err(invalid("trailing evidence bytes")); }
        Ok(records)
    }

    pub fn verify_records(&self, subject: SubjectId, evidence_id: EvidenceId,
        records: &[SequenceRecord]) -> Result<VerificationResult, VerificationError> {
        let evidence = Evidence::new(evidence_id, subject, Self::encode_records(records)?);
        self.verify(&evidence)
    }
}

impl Default for SequenceIntegrity { fn default() -> Self { Self::new() } }

impl Invariant for SequenceIntegrity {
    fn id(&self) -> &InvariantId { &self.id }

    fn verify(&self, evidence: &Evidence) -> Result<VerificationResult, VerificationError> {
        let mut records = Self::decode_records(&evidence.payload)?;
        records.sort_by(|a, b| (&a.stream_id, a.sequence, a.operation_digest, a.previous_digest)
            .cmp(&(&b.stream_id, b.sequence, b.operation_digest, b.previous_digest)));
        records.dedup();

        for pair in records.windows(2) {
            let (a, b) = (&pair[0], &pair[1]);
            if a.stream_id == b.stream_id && a.sequence == b.sequence
                && a.operation_digest != b.operation_digest {
                return Ok(violation(self, evidence, format!(
                    "equivocation in stream '{}' at sequence {}", a.stream_id, a.sequence)));
            }
        }

        let mut start = 0;
        while start < records.len() {
            let mut end = start + 1;
            while end < records.len() && records[end].stream_id == records[start].stream_id { end += 1; }
            for pair in records[start..end].windows(2) {
                let (previous, current) = (&pair[0], &pair[1]);
                if previous.sequence.checked_add(1) != Some(current.sequence) {
                    return Ok(violation(self, evidence, format!(
                        "sequence gap in stream '{}': {} followed by {}",
                        current.stream_id, previous.sequence, current.sequence)));
                }
                if current.previous_digest != Some(previous.operation_digest) {
                    return Ok(violation(self, evidence, format!(
                        "predecessor commitment mismatch in stream '{}' at sequence {}",
                        current.stream_id, current.sequence)));
                }
            }
            start = end;
        }

        Ok(VerificationResult::with_proof(VerificationStatus::Satisfied,
            VerificationProof::new(self.id.clone(), evidence.subject.clone(), evidence.id.clone(),
                format!("{} sequence record(s) satisfy sequence integrity", records.len()))))
    }
}

fn violation(invariant: &SequenceIntegrity, evidence: &Evidence, statement: String) -> VerificationResult {
    VerificationResult::with_proof(VerificationStatus::Violated,
        VerificationProof::new(invariant.id.clone(), evidence.subject.clone(), evidence.id.clone(), statement))
}
fn take<'a>(input: &'a [u8], cursor: &mut usize, len: usize)
    -> Result<&'a [u8], VerificationError> {
    let end = cursor.checked_add(len).ok_or_else(|| invalid("evidence length overflow"))?;
    let value = input.get(*cursor..end).ok_or_else(|| invalid("truncated evidence"))?;
    *cursor = end;
    Ok(value)
}
fn invalid(message: &str) -> VerificationError {
    VerificationError::InvalidEvidence(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn d(n: u8) -> [u8; 32] { [n; 32] }
    fn subject() -> SubjectId { SubjectId::new("validator-1").unwrap() }
    fn eid() -> EvidenceId { EvidenceId::new("batch-1").unwrap() }

    #[test]
    fn accepts_valid_linked_sequence() {
        let rs = vec![SequenceRecord::new("main", 1, d(1), None),
            SequenceRecord::new("main", 2, d(2), Some(d(1)))];
        assert!(SequenceIntegrity::new().verify_records(subject(), eid(), &rs).unwrap().is_satisfied());
    }
    #[test]
    fn detects_equivocation() {
        let rs = vec![SequenceRecord::new("main", 7, d(7), None),
            SequenceRecord::new("main", 7, d(8), None)];
        let result = SequenceIntegrity::new().verify_records(subject(), eid(), &rs).unwrap();
        assert!(result.is_violated());
        assert!(result.proof.unwrap().statement.contains("equivocation"));
    }
    #[test]
    fn detects_broken_predecessor() {
        let rs = vec![SequenceRecord::new("main", 1, d(1), None),
            SequenceRecord::new("main", 2, d(2), Some(d(9)))];
        assert!(SequenceIntegrity::new().verify_records(subject(), eid(), &rs).unwrap().is_violated());
    }
    #[test]
    fn is_independent_of_input_order() {
        let a = SequenceRecord::new("main", 1, d(1), None);
        let b = SequenceRecord::new("main", 2, d(2), Some(d(1)));
        let engine = SequenceIntegrity::new();
        let x = engine.verify_records(subject(), eid(), &[a.clone(), b.clone()]).unwrap();
        let y = engine.verify_records(subject(), eid(), &[b, a]).unwrap();
        assert_eq!(x, y);
    }
    #[test]
    fn identical_duplicates_are_ignored() {
        let a = SequenceRecord::new("main", 1, d(1), None);
        assert!(SequenceIntegrity::new().verify_records(subject(), eid(), &[a.clone(), a]).unwrap().is_satisfied());
    }
    #[test]
    fn malformed_payload_is_rejected() {
        let e = Evidence::new(eid(), subject(), vec![0, 1, 2]);
        assert!(matches!(SequenceIntegrity::new().verify(&e), Err(VerificationError::InvalidEvidence(_))));
    }
    #[test]
    fn empty_batch_is_valid() {
        assert!(SequenceIntegrity::new().verify_records(subject(), eid(), &[]).unwrap().is_satisfied());
    }
}
