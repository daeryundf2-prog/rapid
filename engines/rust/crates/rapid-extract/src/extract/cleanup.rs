//! Removal of what a discarded parallel run wrote.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Every path under `dir` (symlinks not followed); empty when `dir` does not exist.
pub(super) fn snapshot(dir: &Path) -> HashSet<PathBuf> {
    let mut seen = HashSet::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                pending.push(path.clone());
            }
            seen.insert(path);
        }
    }
    seen
}

/// Remove everything under `dir` that `before` (a [`snapshot`]) does not list, at any depth.
pub(super) fn discard_new_paths(dir: &Path, before: &HashSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
        if before.contains(&path) {
            if is_dir {
                discard_new_paths(&path, before);
            }
        } else if is_dir {
            let _ = fs::remove_dir_all(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{discard_new_paths, snapshot};
    use std::fs;

    #[test]
    fn discard_removes_new_paths_at_any_depth() {
        let root =
            std::env::temp_dir().join(format!("rapid-extract-discard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("kept/inner")).unwrap();
        fs::write(root.join("kept/old.txt"), b"old").unwrap();
        let before = snapshot(&root);
        fs::write(root.join("kept/new.txt"), b"new").unwrap();
        fs::create_dir_all(root.join("kept/inner/fresh")).unwrap();
        fs::write(root.join("kept/inner/fresh/f"), b"f").unwrap();
        fs::create_dir_all(root.join("top")).unwrap();
        discard_new_paths(&root, &before);
        assert_eq!(snapshot(&root), before);
        fs::remove_dir_all(&root).unwrap();
    }
}
