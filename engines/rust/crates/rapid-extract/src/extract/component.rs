//! Output path components: characters and device names Windows refuses.

/// `_safe_component`.
pub fn safe_component(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if "<>:\"/\\|?*".contains(c) || (c as u32) < 0x20 {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim_end_matches([' ', '.']);
    let chosen = if trimmed.is_empty() { "_" } else { trimmed };
    if cfg!(windows) && is_windows_device_name(chosen) {
        return format!("_{chosen}").chars().take(180).collect();
    }
    chosen.chars().take(180).collect()
}

/// `_is_windows_device_name`: Win32 opens the device, not a file in the output folder, for
/// `CON`, `nul.txt`, `COM1 .log`, ... (the name before the first dot, trailing spaces ignored).
pub fn is_windows_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let mut chars = stem.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    let digit = chars.next();
    (prefix == "COM" || prefix == "LPT")
        && digit.is_some_and(|d| "0123456789\u{b9}\u{b2}\u{b3}".contains(d))
        && chars.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::{is_windows_device_name, safe_component};

    #[test]
    fn safe_component_matches_python() {
        assert_eq!(safe_component("weird:name?.txt"), "weird_name_.txt");
        assert_eq!(safe_component("trailing dot. "), "trailing dot");
        assert_eq!(safe_component(".."), "_");
        assert_eq!(safe_component("a\u{1}b"), "a_b");
        assert_eq!(safe_component(&"가".repeat(200)).chars().count(), 180);
        let device = if cfg!(windows) { "_CON.txt" } else { "CON.txt" };
        assert_eq!(safe_component("CON.txt"), device);
    }

    #[test]
    fn windows_device_names_match_python() {
        for name in [
            "CON",
            "con.txt",
            "Nul",
            "COM1.log",
            "lpt9 .txt",
            "COM\u{b9}",
            "CONIN$",
        ] {
            assert!(is_windows_device_name(name), "{name}");
        }
        for name in ["CONSOLE", "COM10", "xCON", "aux_", "COM", "LPT0x.txt"] {
            assert!(!is_windows_device_name(name), "{name}");
        }
    }
}
