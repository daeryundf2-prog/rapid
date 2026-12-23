//! The field policy tables Python sends.

use std::collections::HashSet;
use std::io;
use std::io::Read;

use super::reply::invalid;
use super::MAGIC;

fn read_u32(input: &mut impl Read) -> io::Result<u32> {
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_strings(input: &mut impl Read) -> io::Result<Vec<Vec<u8>>> {
    let count = read_u32(input)?;
    if count > 4096 {
        return Err(invalid("oversized policy table"));
    }
    (0..count)
        .map(|_| {
            let length = read_u32(input)?;
            if length > 4096 {
                return Err(invalid("oversized policy entry"));
            }
            let mut text = vec![0; length as usize];
            input.read_exact(&mut text)?;
            Ok(text)
        })
        .collect()
}

/// Field policy from `rapidtriage.core.indicators`.
pub struct Policy {
    pub(super) max_scalar: usize,
    pub(super) excluded_types: HashSet<Vec<u8>>,
    subtree_keys: HashSet<Vec<u8>>,
    subtree_suffixes: Vec<Vec<u8>>,
    subtree_prefixes: Vec<Vec<u8>>,
    leaf_keys: HashSet<Vec<u8>>,
    evidence_hash_keys: HashSet<Vec<u8>>,
    leaf_suffixes: Vec<Vec<u8>>,
    pub(super) context_keys: Vec<Vec<u8>>,
    evidence_named_maps: HashSet<Vec<u8>>,
}

impl Policy {
    pub fn read(mut input: impl Read) -> io::Result<Self> {
        let mut magic = [0; MAGIC.len()];
        input.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(invalid("invalid policy header"));
        }
        let max_scalar = read_u32(&mut input)? as usize;
        let mut table = || read_strings(&mut input);
        let set = |items: Vec<Vec<u8>>| items.into_iter().collect::<HashSet<_>>();
        let policy = Self {
            max_scalar,
            excluded_types: set(table()?),
            subtree_keys: set(table()?),
            subtree_suffixes: table()?,
            subtree_prefixes: table()?,
            leaf_keys: set(table()?),
            evidence_hash_keys: set(table()?),
            leaf_suffixes: table()?,
            context_keys: table()?,
            evidence_named_maps: set(table()?),
        };
        let mut rest = [0; 1];
        if input.read(&mut rest)? != 0 {
            return Err(invalid("trailing policy bytes"));
        }
        Ok(policy)
    }

    /// `is_evidence_named_map` for the object under `key`.
    pub(super) fn evidence_named_map(&self, key: &[u8]) -> bool {
        self.evidence_named_maps.contains(key)
    }

    /// `is_provenance_subtree`.
    pub(super) fn subtree(&self, key: &[u8]) -> bool {
        self.subtree_keys.contains(key)
            || self.subtree_suffixes.iter().any(|end| key.ends_with(end))
            || self
                .subtree_prefixes
                .iter()
                .any(|start| key.starts_with(start))
    }

    /// `is_provenance_leaf`; the regex `(a|b)$` also matches before a final newline.
    pub(super) fn leaf(&self, key: &[u8]) -> bool {
        if self.leaf_keys.contains(key) {
            return true;
        }
        if self.evidence_hash_keys.contains(key) {
            return false;
        }
        let trimmed = key.strip_suffix(b"\n");
        self.leaf_suffixes
            .iter()
            .any(|end| key.ends_with(end) || trimmed.is_some_and(|key| key.ends_with(end)))
    }
}
