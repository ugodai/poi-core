use std::collections::{BTreeMap, BTreeSet};

use poi_types::VerificationError;

/// A node in a causal DAG. `parents` are the node identifiers whose
/// operations must causally precede this node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CausalNode {
    pub id: String,
    pub parents: Vec<String>,
}

impl CausalNode {
    pub fn new(id: impl Into<String>, parents: Vec<String>) -> Self {
        Self {
            id: id.into(),
            parents,
        }
    }
}

/// A validated causal directed acyclic graph.
///
/// Construction rejects duplicate node identifiers, empty identifiers,
/// duplicate parent references, self-edges, missing parents, and cycles.
/// Parent order is canonicalized, and topological ordering uses the
/// lexicographically-smallest currently-ready node as its tie-breaker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CausalDag {
    nodes: BTreeMap<String, CausalNode>,
}

impl CausalDag {
    pub fn new(nodes: impl IntoIterator<Item = CausalNode>) -> Result<Self, VerificationError> {
        let mut indexed = BTreeMap::new();

        for mut node in nodes {
            if node.id.trim().is_empty() {
                return Err(invalid("DAG node identifier must not be empty"));
            }
            if indexed.contains_key(&node.id) {
                return Err(invalid("DAG contains a duplicate node identifier"));
            }
            node.parents.sort();
            if node.parents.iter().any(|parent| parent.trim().is_empty()) {
                return Err(invalid("DAG parent identifier must not be empty"));
            }
            if node.parents.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err(invalid("DAG node contains a duplicate parent reference"));
            }
            if node.parents.iter().any(|parent| parent == &node.id) {
                return Err(invalid("DAG node must not reference itself as a parent"));
            }
            indexed.insert(node.id.clone(), node);
        }

        for node in indexed.values() {
            for parent in &node.parents {
                if !indexed.contains_key(parent) {
                    return Err(invalid("DAG references a parent that does not exist"));
                }
            }
        }

        let dag = Self { nodes: indexed };
        // A successful topological sort is also the acyclicity proof.
        dag.topological_order_internal()?;
        Ok(dag)
    }

    pub fn nodes(&self) -> &BTreeMap<String, CausalNode> {
        &self.nodes
    }

    pub fn contains(&self, node_id: &str) -> bool {
        self.nodes.contains_key(node_id)
    }

    /// Returns a deterministic topological ordering.
    ///
    /// Every parent appears before its child. Concurrent/unrelated nodes are
    /// ordered lexicographically by identifier, without claiming a causal
    /// relationship between them.
    pub fn topological_order(&self) -> Vec<String> {
        // The graph was validated at construction, so this cannot fail.
        self.topological_order_internal()
            .expect("validated CausalDag must remain acyclic")
    }

    /// Returns true when `ancestor_id` is a strict causal ancestor of
    /// `descendant_id` (a node is not its own ancestor).
    pub fn is_ancestor(&self, ancestor_id: &str, descendant_id: &str) -> bool {
        if ancestor_id == descendant_id || !self.nodes.contains_key(ancestor_id) {
            return false;
        }

        let mut pending = vec![descendant_id.to_owned()];
        let mut visited = BTreeSet::new();
        while let Some(current) = pending.pop() {
            if !visited.insert(current.clone()) {
                continue;
            }
            let Some(node) = self.nodes.get(&current) else {
                continue;
            };
            for parent in &node.parents {
                if parent == ancestor_id {
                    return true;
                }
                pending.push(parent.clone());
            }
        }
        false
    }

    /// Returns all strict ancestors of a node in lexicographic order.
    pub fn ancestors(&self, node_id: &str) -> Result<Vec<String>, VerificationError> {
        if !self.nodes.contains_key(node_id) {
            return Err(invalid("cannot query ancestors of an unknown DAG node"));
        }

        let mut pending = self.nodes[node_id].parents.clone();
        let mut found = BTreeSet::new();
        while let Some(current) = pending.pop() {
            if !found.insert(current.clone()) {
                continue;
            }
            if let Some(node) = self.nodes.get(&current) {
                pending.extend(node.parents.iter().cloned());
            }
        }
        Ok(found.into_iter().collect())
    }

    fn topological_order_internal(&self) -> Result<Vec<String>, VerificationError> {
        let mut indegree = BTreeMap::new();
        let mut children: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for (id, node) in &self.nodes {
            indegree.insert(id.clone(), node.parents.len());
            for parent in &node.parents {
                children
                    .entry(parent.clone())
                    .or_default()
                    .insert(id.clone());
            }
        }

        let mut ready: BTreeSet<String> = indegree
            .iter()
            .filter_map(|(id, degree)| (*degree == 0).then_some(id.clone()))
            .collect();
        let mut ordered = Vec::with_capacity(self.nodes.len());

        while let Some(next) = ready.pop_first() {
            ordered.push(next.clone());
            if let Some(dependents) = children.get(&next) {
                for child in dependents {
                    let degree = indegree
                        .get_mut(child)
                        .expect("every child must have an indegree entry");
                    *degree -= 1;
                    if *degree == 0 {
                        ready.insert(child.clone());
                    }
                }
            }
        }

        if ordered.len() != self.nodes.len() {
            return Err(invalid("causal graph contains a directed cycle"));
        }
        Ok(ordered)
    }
}

fn invalid(message: &str) -> VerificationError {
    VerificationError::InvalidEvidence(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, parents: &[&str]) -> CausalNode {
        CausalNode::new(id, parents.iter().map(|value| (*value).to_owned()).collect())
    }

    #[test]
    fn produces_deterministic_topological_order() {
        let dag = CausalDag::new([
            node("d", &["b", "c"]),
            node("c", &["a"]),
            node("b", &["a"]),
            node("a", &[]),
        ])
        .unwrap();
        assert_eq!(dag.topological_order(), ["a", "b", "c", "d"]);
    }

    #[test]
    fn order_does_not_depend_on_input_or_parent_order() {
        let first = CausalDag::new([node("z", &["x", "y"]), node("y", &[]), node("x", &[])])
            .unwrap();
        let second = CausalDag::new([node("x", &[]), node("z", &["y", "x"]), node("y", &[])])
            .unwrap();
        assert_eq!(first.topological_order(), second.topological_order());
    }

    #[test]
    fn rejects_missing_parent() {
        assert!(CausalDag::new([node("child", &["missing"])]).is_err());
    }

    #[test]
    fn rejects_cycles() {
        assert!(CausalDag::new([node("a", &["b"]), node("b", &["a"])]).is_err());
    }

    #[test]
    fn rejects_duplicate_ids_and_parent_edges() {
        assert!(CausalDag::new([node("a", &[]), node("a", &[])]).is_err());
        assert!(CausalDag::new([node("a", &[]), node("b", &["a", "a"])]).is_err());
    }

    #[test]
    fn computes_transitive_ancestors() {
        let dag = CausalDag::new([
            node("a", &[]),
            node("b", &["a"]),
            node("c", &["b"]),
            node("d", &["a", "c"]),
        ])
        .unwrap();
        assert_eq!(dag.ancestors("d").unwrap(), ["a", "b", "c"]);
        assert!(dag.is_ancestor("a", "d"));
        assert!(!dag.is_ancestor("d", "a"));
        assert!(!dag.is_ancestor("a", "a"));
    }

    #[test]
    fn rejects_unknown_ancestor_query_target() {
        let dag = CausalDag::new([node("a", &[])]).unwrap();
        assert!(dag.ancestors("missing").is_err());
    }
}
