//! Windows path candidates in the UTF-16 text of a FILE record.

/// `extract_utf16_strings(blob)` of filesystem.py: runs of >= 4 printable-ASCII UTF-16 units.
fn extract_utf16_strings(blob: &[u8]) -> Vec<String> {
    const LIMIT: usize = 250;
    let mut strings: Vec<String> = Vec::new();
    let mut current = String::new();
    let flush = |current: &mut String, strings: &mut Vec<String>| -> bool {
        if current.len() >= 4 {
            let trimmed = current.trim_matches(' ');
            if !trimmed.is_empty() && !strings.iter().any(|seen| seen == trimmed) {
                strings.push(trimmed.to_string());
                if strings.len() >= LIMIT {
                    return true;
                }
            }
        }
        current.clear();
        false
    };
    for pair in blob.as_chunks::<2>().0 {
        let unit = u16::from_le_bytes(*pair);
        if (32..=126).contains(&unit) {
            current.push(char::from(unit as u8));
            continue;
        }
        if flush(&mut current, &mut strings) {
            return strings;
        }
    }
    flush(&mut current, &mut strings);
    strings
}

/// Length of a `WINDOWS_PATH_RE` match starting at `start` (ASCII text only):
/// `(?i)(?:[a-z]:\\|\\\\|\\device\\)[^\x00\r\n\t"'<>|]{4,260}`.
fn windows_path_match(text: &[u8], start: usize) -> Option<usize> {
    let rest = &text[start..];
    let prefixes = [
        rest.len() >= 3 && rest[0].is_ascii_alphabetic() && rest[1] == b':' && rest[2] == b'\\',
        rest.len() >= 2 && rest[0] == b'\\' && rest[1] == b'\\',
        rest.len() >= 8 && rest[..8].eq_ignore_ascii_case(b"\\device\\"),
    ];
    for (prefix_length, matched) in [3usize, 2, 8].into_iter().zip(prefixes) {
        if !matched {
            continue;
        }
        let body = rest[prefix_length..]
            .iter()
            .take(260)
            .take_while(|byte| !b"\x00\r\n\t\"'<>|".contains(byte))
            .count();
        if body >= 4 {
            return Some(prefix_length + body);
        }
    }
    None
}

/// `extract_path_candidates(extract_utf16_strings(record))[:10]` of filesystem.py.
pub(super) fn path_candidates(record: &[u8]) -> Vec<String> {
    let mut candidates: Vec<String> = Vec::new();
    for value in extract_utf16_strings(record) {
        let text = value.as_bytes();
        let mut position = 0;
        while position < text.len() {
            match windows_path_match(text, position) {
                Some(length) => {
                    let candidate = value[position..position + length]
                        .trim_end_matches(['.', ',', ')', ';', ']']);
                    if !candidates.iter().any(|seen| seen == candidate) {
                        candidates.push(candidate.to_string());
                    }
                    position += length;
                }
                None => position += 1,
            }
        }
    }
    candidates.truncate(10);
    candidates
}
