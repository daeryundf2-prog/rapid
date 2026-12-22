//! Deserializer that keeps only the requested `details` members of a row.

use std::collections::HashMap;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

pub(super) type Wanted = HashMap<String, usize>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DetailsKind {
    Absent,
    Null,
    Object,
    Other,
}

pub(super) struct Row<'a> {
    pub(super) profile_ref: Option<&'a RawValue>,
    pub(super) context_ref: Option<&'a RawValue>,
    pub(super) path: Option<&'a RawValue>,
    pub(super) details: DetailsKind,
}

enum TopKey {
    ProfileRef,
    ContextRef,
    Path,
    Details,
    Other,
}

struct TopKeySeed;

impl<'de> DeserializeSeed<'de> for TopKeySeed {
    type Value = TopKey;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<TopKey, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for TopKeySeed {
    type Value = TopKey;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object key")
    }

    fn visit_str<E>(self, key: &str) -> Result<TopKey, E> {
        Ok(match key {
            "details" => TopKey::Details,
            "path" => TopKey::Path,
            "profile_ref" => TopKey::ProfileRef,
            "context_ref" => TopKey::ContextRef,
            _ => TopKey::Other,
        })
    }
}

pub(super) struct RowVisitor<'s, 'de> {
    pub(super) wanted: &'s Wanted,
    pub(super) slots: &'s mut [Option<&'de RawValue>],
}

impl<'s, 'de> Visitor<'de> for RowVisitor<'s, 'de> {
    type Value = Row<'de>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Row<'de>, A::Error> {
        let mut row = Row {
            profile_ref: None,
            context_ref: None,
            path: None,
            details: DetailsKind::Absent,
        };
        // A repeated member replaces the earlier one, as in a Python dict.
        while let Some(key) = map.next_key_seed(TopKeySeed)? {
            match key {
                TopKey::ProfileRef => row.profile_ref = Some(map.next_value()?),
                TopKey::ContextRef => row.context_ref = Some(map.next_value()?),
                TopKey::Path => row.path = Some(map.next_value()?),
                TopKey::Details => {
                    self.slots.iter_mut().for_each(|slot| *slot = None);
                    row.details = map.next_value_seed(DetailsSeed {
                        wanted: self.wanted,
                        slots: self.slots,
                    })?;
                }
                TopKey::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(row)
    }
}

struct DetailsSeed<'s, 'de> {
    wanted: &'s Wanted,
    slots: &'s mut [Option<&'de RawValue>],
}

impl<'s, 'de> DeserializeSeed<'de> for DetailsSeed<'s, 'de> {
    type Value = DetailsKind;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<DetailsKind, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'s, 'de> Visitor<'de> for DetailsSeed<'s, 'de> {
    type Value = DetailsKind;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<DetailsKind, A::Error> {
        while let Some(slot) = map.next_key_seed(SlotSeed {
            wanted: self.wanted,
        })? {
            match slot {
                Some(slot) => self.slots[slot] = Some(map.next_value()?),
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(DetailsKind::Object)
    }

    fn visit_unit<E>(self) -> Result<DetailsKind, E> {
        Ok(DetailsKind::Null)
    }

    fn visit_bool<E>(self, _: bool) -> Result<DetailsKind, E> {
        Ok(DetailsKind::Other)
    }

    fn visit_i64<E>(self, _: i64) -> Result<DetailsKind, E> {
        Ok(DetailsKind::Other)
    }

    fn visit_u64<E>(self, _: u64) -> Result<DetailsKind, E> {
        Ok(DetailsKind::Other)
    }

    fn visit_f64<E>(self, _: f64) -> Result<DetailsKind, E> {
        Ok(DetailsKind::Other)
    }

    fn visit_str<E>(self, _: &str) -> Result<DetailsKind, E> {
        Ok(DetailsKind::Other)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<DetailsKind, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(DetailsKind::Other)
    }
}

struct SlotSeed<'s> {
    wanted: &'s Wanted,
}

impl<'de> DeserializeSeed<'de> for SlotSeed<'_> {
    type Value = Option<usize>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Option<usize>, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for SlotSeed<'_> {
    type Value = Option<usize>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object key")
    }

    fn visit_str<E>(self, key: &str) -> Result<Option<usize>, E> {
        Ok(self.wanted.get(key).copied())
    }
}
