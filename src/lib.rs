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


/// Caller-supplied block metadata; hashes are not authenticated here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockLink {
    pub chain_id: u64,
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ContinuityError {
    InvalidRange,
    WrongChain { number: u64 },
    Missing { first: u64, last: u64 },
    Unexpected { number: u64 },
    DuplicateOrOutOfOrder { number: u64 },
    ParentMismatch { number: u64 },
}

/// Validate an ordered, inclusive range against a caller-supplied parent anchor.
/// Returns the first inconsistency. Does not authenticate hashes or prove finality.
/// Missing ranges are represented by endpoints, never expanded into individual heights.
pub fn validate_continuity(
    chain_id: u64,
    first: u64,
    last: u64,
    anchor: [u8; 32],
    blocks: &[BlockLink],
) -> Result<(), ContinuityError> {
    if first > last {
        return Err(ContinuityError::InvalidRange);
    }
    let mut next = Some(first);
    let mut parent = anchor;
    for block in blocks {
        if block.chain_id != chain_id {
            return Err(ContinuityError::WrongChain { number: block.number });
        }
        if block.number < first || block.number > last {
            return Err(ContinuityError::Unexpected { number: block.number });
        }
        let expected = next.ok_or(ContinuityError::DuplicateOrOutOfOrder {
            number: block.number,
        })?;
        if block.number < expected {
            return Err(ContinuityError::DuplicateOrOutOfOrder { number: block.number });
        }
        if block.number > expected {
            return Err(ContinuityError::Missing { first: expected, last: block.number - 1 });
        }
        if block.parent_hash != parent {
            return Err(ContinuityError::ParentMismatch { number: block.number });
        }
        parent = block.hash;
        next = if block.number == last { None } else { Some(block.number + 1) };
    }
    match next {
        Some(first) => Err(ContinuityError::Missing { first, last }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod continuity_tests {
    use super::*;
    // Synthetic chain identifiers and hashes, not network configuration.
    fn block(number: u64, hash: u8, parent: u8) -> BlockLink {
        BlockLink { chain_id: 1, number, hash: [hash; 32], parent_hash: [parent; 32] }
    }

    #[test]
    fn accepts_anchored_range() {
        assert_eq!(validate_continuity(1, 10, 11, [0; 32],
            &[block(10, 1, 0), block(11, 2, 1)]), Ok(()));
    }

    #[test]
    fn detects_leading_internal_and_trailing_gaps() {
        assert_eq!(validate_continuity(1, 10, 12, [0; 32], &[block(11, 1, 0)]),
            Err(ContinuityError::Missing { first: 10, last: 10 }));
        assert_eq!(validate_continuity(1, 10, 12, [0; 32],
            &[block(10, 1, 0), block(12, 2, 1)]),
            Err(ContinuityError::Missing { first: 11, last: 11 }));
        assert_eq!(validate_continuity(1, 10, 12, [0; 32], &[block(10, 1, 0)]),
            Err(ContinuityError::Missing { first: 11, last: 12 }));
    }

    #[test]
    fn rejects_wrong_anchor_and_fork() {
        assert_eq!(validate_continuity(1, 10, 10, [9; 32], &[block(10, 1, 0)]),
            Err(ContinuityError::ParentMismatch { number: 10 }));
        assert_eq!(validate_continuity(1, 10, 11, [0; 32],
            &[block(10, 1, 0), block(11, 2, 9)]),
            Err(ContinuityError::ParentMismatch { number: 11 }));
    }

    #[test]
    fn rejects_wrong_chain_duplicates_and_extra_blocks() {
        assert_eq!(validate_continuity(2, 10, 10, [0; 32], &[block(10, 1, 0)]),
            Err(ContinuityError::WrongChain { number: 10 }));
        assert_eq!(validate_continuity(1, 10, 10, [0; 32],
            &[block(10, 1, 0), block(10, 1, 0)]),
            Err(ContinuityError::DuplicateOrOutOfOrder { number: 10 }));
        assert_eq!(validate_continuity(1, 10, 10, [0; 32],
            &[block(10, 1, 0), block(11, 2, 1)]),
            Err(ContinuityError::Unexpected { number: 11 }));
    }

    #[test]
    fn handles_empty_invalid_and_maximum_ranges() {
        assert_eq!(validate_continuity(1, 0, u64::MAX, [0; 32], &[]),
            Err(ContinuityError::Missing { first: 0, last: u64::MAX }));
        assert_eq!(validate_continuity(1, 2, 1, [0; 32], &[]),
            Err(ContinuityError::InvalidRange));
        assert_eq!(validate_continuity(1, u64::MAX, u64::MAX, [0; 32],
            &[block(u64::MAX, 1, 0)]), Ok(()));
    }
}
