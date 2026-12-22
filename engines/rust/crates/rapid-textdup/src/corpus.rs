//! Texts interned as code point and token ids.

use std::collections::HashMap;

/// `str.isspace()` (what `str.split()` splits on): Unicode White_Space plus U+001C..U+001F.
fn is_python_space(ch: char) -> bool {
    ch.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&ch)
}

/// One text: code points and whitespace-separated tokens as corpus-wide ids.
pub(super) struct Text {
    /// Code points in order.
    pub(super) chars: Vec<u32>,
    /// `(id, occurrences)` sorted by id (`quick_ratio`'s multiset, `__chain_b`'s counts).
    pub(super) counts: Vec<(u32, u32)>,
    /// Distinct token ids, sorted (`set(text.split())`).
    pub(super) tokens: Vec<u32>,
}

/// Interned corpus. Ids only need equality, so interning cannot change a comparison.
pub struct Corpus {
    pub(super) texts: Vec<Text>,
    pub(super) char_ids: usize,
}

impl Corpus {
    pub fn new<S: AsRef<str>>(texts: &[S]) -> Self {
        let mut char_ids: HashMap<char, u32> = HashMap::new();
        let mut token_ids: HashMap<&str, u32> = HashMap::new();
        let mut out = Vec::with_capacity(texts.len());
        for text in texts {
            let text = text.as_ref();
            let mut chars = Vec::with_capacity(text.len());
            for ch in text.chars() {
                let next = char_ids.len() as u32;
                chars.push(*char_ids.entry(ch).or_insert(next));
            }
            let mut sorted = chars.clone();
            sorted.sort_unstable();
            let mut counts: Vec<(u32, u32)> = Vec::new();
            for id in sorted {
                match counts.last_mut() {
                    Some(last) if last.0 == id => last.1 += 1,
                    _ => counts.push((id, 1)),
                }
            }
            let mut tokens: Vec<u32> = text
                .split(is_python_space)
                .filter(|token| !token.is_empty())
                .map(|token| {
                    let next = token_ids.len() as u32;
                    *token_ids.entry(token).or_insert(next)
                })
                .collect();
            tokens.sort_unstable();
            tokens.dedup();
            out.push(Text {
                chars,
                counts,
                tokens,
            });
        }
        Self {
            texts: out,
            char_ids: char_ids.len(),
        }
    }

    pub fn len(&self) -> usize {
        self.texts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.texts.is_empty()
    }
}
