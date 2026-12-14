//! Deterministic event reconciliation; not a cryptographic verifier.
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct EventId {
    pub chain_id: u64,
    pub block_hash: [u8; 32],
    pub transaction_hash: [u8; 32],
    pub log_index: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    pub id: EventId,
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Report {
    pub missing: Vec<EventId>,
    pub unexpected: Vec<EventId>,
    pub duplicates: Vec<EventId>,
    pub conflicting: Vec<EventId>,
    pub reference_duplicates: Vec<EventId>,
}

impl Report {
    pub fn is_consistent(&self) -> bool {
        self.missing.is_empty() && self.unexpected.is_empty()
            && self.duplicates.is_empty() && self.conflicting.is_empty()
            && self.reference_duplicates.is_empty()
    }
}

/// Compare payloads as well as identifiers. The caller is responsible for
/// reference authenticity, filter semantics, coverage, and finality.
pub fn reconcile(reference: &[Event], observed: &[Event]) -> Report {
    let mut report = Report::default();
    let mut expected = BTreeMap::new();
    let mut actual = BTreeMap::new();
    for event in reference {
        if expected.insert(event.id.clone(), event).is_some() {
            report.reference_duplicates.push(event.id.clone());
        }
    }
    for event in observed {
        if actual.insert(event.id.clone(), event).is_some() {
            report.duplicates.push(event.id.clone());
        }
        match expected.get(&event.id) {
            Some(expected_event) if *expected_event != event => {
                report.conflicting.push(event.id.clone());
            }
            _ => {}
        }
    }
    for id in expected.keys() {
        if !actual.contains_key(id) { report.missing.push(id.clone()); }
    }
    for id in actual.keys() {
        if !expected.contains_key(id) { report.unexpected.push(id.clone()); }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    fn event(index: u64, block: u8) -> Event {
        Event {
            id: EventId { chain_id: 4663, block_hash: [block; 32],
                transaction_hash: [7; 32], log_index: index },
            address: [1; 20], topics: vec![[2; 32]], data: vec![3],
        }
    }
    #[test]
    fn detects_missing_and_duplicate() {
        let a = event(1, 4);
        let b = event(2, 4);
        let result = reconcile(&[a.clone(), b.clone()], &[a.clone(), a.clone()]);
        assert_eq!(result.missing, vec![b.id]);
        assert_eq!(result.duplicates, vec![a.id]);
        assert!(!result.is_consistent());
    }
    #[test]
    fn rejects_changed_payload() {
        let a = event(1, 4);
        let mut altered = a.clone();
        altered.data = vec![9];
        assert_eq!(reconcile(&[a.clone()], &[altered]).conflicting, vec![a.id]);
    }
    #[test]
    fn separates_reorgs() {
        let a = event(1, 4);
        let b = event(1, 5);
        let result = reconcile(&[b.clone()], &[a.clone()]);
        assert_eq!(result.missing, vec![b.id]);
        assert_eq!(result.unexpected, vec![a.id]);
    }
    #[test]
    fn rejects_duplicate_reference() {
        let a = event(1, 4);
        assert!(!reconcile(&[a.clone(), a.clone()], &[a]).is_consistent());
    }
    #[test]
    fn clean_set_matches_regardless_of_order() {
        let a = event(1, 4);
        let b = event(2, 4);
        assert!(reconcile(&[a.clone(), b.clone()], &[b, a]).is_consistent());
    }
}
