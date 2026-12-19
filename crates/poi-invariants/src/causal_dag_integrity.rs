use poi_types::{
    Evidence, Invariant, InvariantId, VerificationError, VerificationProof,
    VerificationResult, VerificationStatus,
};

use crate::{CausalDag, CausalNode};

const MAGIC: &[u8; 4] = b"POID";
const VERSION: u8 = 1;

/// Encodes a causal DAG as canonical, versioned evidence.
///
/// Nodes and parent identifiers are sorted lexicographically before encoding.
/// The encoding is independent of caller insertion order.
pub fn encode_causal_dag(dag: &CausalDag) -> Result<Vec<u8>, VerificationError> {
    let count = u32::try_from(dag.nodes().len())
        .map_err(|_| invalid("too many DAG nodes to encode"))?;
    let mut output = Vec::new();
    output.extend_from_slice(MAGIC);
    output.push(VERSION);
    output.extend_from_slice(&count.to_be_bytes());

    for node in dag.nodes().values() {
        put_string(&mut output, &node.id, "node identifier")?;
        let parent_count = u32::try_from(node.parents.len())
            .map_err(|_| invalid("too many parent references to encode"))?;
        output.extend_from_slice(&parent_count.to_be_bytes());
        for parent in &node.parents {
            put_string(&mut output, parent, "parent identifier")?;
        }
    }
    Ok(output)
}

/// Decodes and validates canonical-format DAG evidence.
pub fn decode_causal_dag(payload: &[u8]) -> Result<CausalDag, VerificationError> {
    let mut cursor = 0;
    if take(payload, &mut cursor, MAGIC.len())? != MAGIC {
        return Err(invalid("invalid causal DAG evidence magic"));
    }
    let version = take(payload, &mut cursor, 1)?[0];
    if version != VERSION {
        return Err(VerificationError::UnsupportedEvidence(format!(
            "unsupported causal DAG evidence version: {version}"
        )));
    }

    let count = read_u32(payload, &mut cursor)? as usize;
    // Every node requires at least a 2-byte string length, one identifier
    // byte, and a 4-byte parent count. Bound allocation by actual input size.
    if count > payload.len() / 7 {
        return Err(invalid("DAG node count exceeds evidence payload bounds"));
    }
    let mut nodes = Vec::with_capacity(count);
    for _ in 0..count {
        let id = read_string(payload, &mut cursor, "node identifier")?;
        let parent_count = read_u32(payload, &mut cursor)? as usize;
        // Every parent needs at least a 2-byte length and one identifier byte.
        if parent_count > payload.len().saturating_sub(cursor) / 3 {
            return Err(invalid("DAG parent count exceeds evidence payload bounds"));
        }
        let mut parents = Vec::with_capacity(parent_count);
        for _ in 0..parent_count {
            parents.push(read_string(payload, &mut cursor, "parent identifier")?);
        }
        nodes.push(CausalNode::new(id, parents));
    }

    if cursor != payload.len() {
        return Err(invalid("trailing bytes in causal DAG evidence"));
    }
    CausalDag::new(nodes)
}

/// Invariant that validates the structural integrity of a causal DAG evidence batch.
#[derive(Clone, Debug)]
pub struct CausalDagIntegrity {
    id: InvariantId,
}

impl CausalDagIntegrity {
    pub fn new() -> Self {
        Self {
            id: InvariantId::new("causal-dag.integrity.v1")
                .expect("static invariant identifier is non-empty"),
        }
    }
}

impl Default for CausalDagIntegrity {
    fn default() -> Self {
        Self::new()
    }
}

impl Invariant for CausalDagIntegrity {
    fn id(&self) -> &InvariantId {
        &self.id
    }

    fn verify(&self, evidence: &Evidence) -> Result<VerificationResult, VerificationError> {
        let dag = decode_causal_dag(&evidence.payload)?;
        let statement = format!(
            "causal DAG is valid: {} nodes, deterministic topological order verified",
            dag.nodes().len()
        );
        Ok(VerificationResult::with_proof(
            VerificationStatus::Satisfied,
            VerificationProof::new(
                self.id.clone(),
                evidence.subject.clone(),
                evidence.id.clone(),
                statement,
            ),
        ))
    }
}

fn put_string(output: &mut Vec<u8>, value: &str, label: &str) -> Result<(), VerificationError> {
    if value.is_empty() {
        return Err(invalid(&format!("{label} must not be empty")));
    }
    let bytes = value.as_bytes();
    let length = u16::try_from(bytes.len())
        .map_err(|_| invalid(&format!("{label} exceeds 65535 bytes")))?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

fn read_string(
    input: &[u8],
    cursor: &mut usize,
    label: &str,
) -> Result<String, VerificationError> {
    let length = u16::from_be_bytes(take(input, cursor, 2)?.try_into().expect("fixed slice"))
        as usize;
    if length == 0 {
        return Err(invalid(&format!("{label} must not be empty")));
    }
    core::str::from_utf8(take(input, cursor, length)?)
        .map(str::to_owned)
        .map_err(|_| invalid(&format!("{label} is not valid UTF-8")))
}

fn read_u32(input: &[u8], cursor: &mut usize) -> Result<u32, VerificationError> {
    Ok(u32::from_be_bytes(
        take(input, cursor, 4)?.try_into().expect("fixed slice"),
    ))
}

fn take<'a>(
    input: &'a [u8],
    cursor: &mut usize,
    length: usize,
) -> Result<&'a [u8], VerificationError> {
    let end = cursor
        .checked_add(length)
        .ok_or_else(|| invalid("evidence length overflow"))?;
    let value = input
        .get(*cursor..end)
        .ok_or_else(|| invalid("truncated causal DAG evidence"))?;
    *cursor = end;
    Ok(value)
}

fn invalid(message: &str) -> VerificationError {
    VerificationError::InvalidEvidence(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use poi_types::{EvidenceId, SubjectId};

    fn node(id: &str, parents: &[&str]) -> CausalNode {
        CausalNode::new(id, parents.iter().map(|parent| (*parent).to_owned()).collect())
    }

    fn evidence(payload: Vec<u8>) -> Evidence {
        Evidence::new(
            EvidenceId::new("dag-batch-1").unwrap(),
            SubjectId::new("validator-1").unwrap(),
            payload,
        )
    }

    #[test]
    fn encoding_is_independent_of_input_order() {
        let first = CausalDag::new([node("b", &["a"]), node("a", &[])]).unwrap();
        let second = CausalDag::new([node("a", &[]), node("b", &["a"])]).unwrap();
        assert_eq!(encode_causal_dag(&first).unwrap(), encode_causal_dag(&second).unwrap());
    }

    #[test]
    fn round_trip_preserves_graph() {
        let dag = CausalDag::new([node("c", &["a", "b"]), node("b", &[]), node("a", &[])]).unwrap();
        let decoded = decode_causal_dag(&encode_causal_dag(&dag).unwrap()).unwrap();
        assert_eq!(dag, decoded);
    }

    #[test]
    fn rejects_truncated_and_trailing_payloads() {
        assert!(decode_causal_dag(b"POI").is_err());
        let mut payload = encode_causal_dag(&CausalDag::new([node("a", &[])]).unwrap()).unwrap();
        payload.push(0);
        assert!(decode_causal_dag(&payload).is_err());
    }

    #[test]
    fn rejects_missing_parents_from_evidence() {
        let mut payload = Vec::new();
        payload.extend_from_slice(MAGIC);
        payload.push(VERSION);
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(b"a");
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(b"z");
        assert!(decode_causal_dag(&payload).is_err());
    }

    #[test]
    fn rejects_cycles_from_evidence() {
        let mut payload = Vec::new();
        payload.extend_from_slice(MAGIC);
        payload.push(VERSION);
        payload.extend_from_slice(&2u32.to_be_bytes());
        for (id, parent) in [("a", "b"), ("b", "a")] {
            payload.extend_from_slice(&1u16.to_be_bytes());
            payload.extend_from_slice(id.as_bytes());
            payload.extend_from_slice(&1u32.to_be_bytes());
            payload.extend_from_slice(&1u16.to_be_bytes());
            payload.extend_from_slice(parent.as_bytes());
        }
        assert!(decode_causal_dag(&payload).is_err());
    }

    #[test]
    fn invariant_returns_satisfied_result_for_valid_dag() {
        let dag = CausalDag::new([node("a", &[]), node("b", &["a"])]).unwrap();
        let result = CausalDagIntegrity::new()
            .verify(&evidence(encode_causal_dag(&dag).unwrap()))
            .unwrap();
        assert!(result.is_satisfied());
        assert!(result.proof.unwrap().statement.contains("2 nodes"));
    }

    #[test]
    fn invariant_rejects_invalid_evidence() {
        let result = CausalDagIntegrity::new().verify(&evidence(vec![1, 2, 3]));
        assert!(matches!(result, Err(VerificationError::InvalidEvidence(_))));
    }
}
