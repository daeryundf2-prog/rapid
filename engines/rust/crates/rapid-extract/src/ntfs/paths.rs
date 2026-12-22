//! Paths of records, reparse targets and lookup by path.

use std::collections::HashSet;
use std::rc::Rc;

use super::attributes::{Attr, Parsed, TAG_MOUNT_POINT, TAG_SYMLINK};
use super::raw::utf16_strict;
use super::{Media, Ntfs, Record, Res};

impl<M: Media> Ntfs<M> {
    fn reparse(&self, record: &Record) -> Res<Option<Rc<Attr>>> {
        let attrs = self.attributes(record)?;
        Ok(attrs.get(0xC0).first().cloned())
    }

    fn reparse_tag(&self, record: &Record) -> Res<Option<u32>> {
        match self.reparse(record)? {
            None => Ok(None),
            Some(attr) => match &attr.parsed {
                Parsed::Reparse(info) => Ok(Some(info.tag)),
                _ => Err("reparse attribute without a parsed value".into()),
            },
        }
    }

    /// `MftRecord.reparse_point_record`.
    fn reparse_target(&self, record: &Record) -> Res<Record> {
        let attr = self.reparse(record)?.ok_or("not a reparse point")?;
        let Parsed::Reparse(info) = &attr.parsed else {
            return Err("reparse attribute without a parsed value".into());
        };
        let mut target = match &info.print_name {
            Some(bytes) => utf16_strict(bytes)?,
            None => return Err("no reparse target".into()),
        };
        if info.tag == TAG_SYMLINK && info.flags == Some(1) {
            let full = self
                .full_path(record)?
                .ok_or("no file name for relative reparse point")?;
            target = ntpath_join(&ntpath_dirname(&full), &target);
        }
        if target.is_empty() {
            return Err("no valid reparse target".into());
        }
        let root = self.mft_record(5)?;
        self.get_path(&root, &target)
    }

    /// `MftRecord.full_path()`.
    fn full_path(&self, record: &Record) -> Res<Option<String>> {
        let attrs = self.attributes(record)?;
        let mut paths: Vec<(u8, String)> = Vec::new();
        for attr in attrs.get(0x30) {
            let Parsed::FileName(info) = &attr.parsed else {
                return Err("FILE_NAME attribute without a parsed value".into());
            };
            paths.push((
                info.flags,
                self.get_full_path(&info.name, info.parent, info.parent_sequence),
            ));
        }
        paths.sort_by_key(|(flags, _)| *flags);
        Ok(paths.into_iter().next().map(|(_, p)| p))
    }

    /// `util.get_full_path`.
    fn get_full_path(&self, name: &str, parent: u64, parent_sequence: u16) -> String {
        let mut path = vec![name.to_string()];
        let mut seen = HashSet::new();
        let (mut parent, mut parent_sequence) = (parent, parent_sequence);
        loop {
            if parent == 5 {
                break;
            }
            if !seen.insert(parent) {
                path.push("<recursion>".into());
                break;
            }
            let step = (|| -> Res<Option<(String, u64, u16)>> {
                let record = self.mft_record(parent)?;
                let Some(filename) = self.filename(&record)?.filter(|n| !n.is_empty()) else {
                    return Err("No filename".into());
                };
                if record.sequence != parent_sequence {
                    return Ok(None);
                }
                let attrs = self.attributes(&record)?;
                let Some(Parsed::FileName(first)) = attrs.get(0x30).first().map(|a| &a.parsed)
                else {
                    return Err("No filename".into());
                };
                Ok(Some((filename, first.parent, first.parent_sequence)))
            })();
            match step {
                Ok(Some((filename, next, next_sequence))) => {
                    path.push(filename);
                    parent = next;
                    parent_sequence = next_sequence;
                }
                Ok(None) => {
                    path.push(format!("<broken_reference_0x{parent:x}#{parent_sequence}>"));
                    break;
                }
                Err(_) => {
                    path.push(format!("<unknown_segment_0x{parent:x}>"));
                    break;
                }
            }
        }
        path.reverse();
        path.join("\\")
    }

    /// `Mft._get_path(path, root)`.
    pub fn get_path(&self, root: &Record, path: &str) -> Res<Record> {
        let search_path = path.replace('/', "\\");
        let mut node: Option<Record> = None;
        for part in search_path.split('\\') {
            if part.is_empty() {
                continue;
            }
            let mut hops = 0;
            loop {
                let current = node.as_ref().unwrap_or(root);
                match self.reparse_tag(current)? {
                    Some(TAG_SYMLINK) | Some(TAG_MOUNT_POINT) => {
                        hops += 1;
                        if hops > 64 {
                            return Err("reparse point loop".into());
                        }
                        node = Some(self.reparse_target(current)?);
                    }
                    _ => break,
                }
            }
            let current = node.as_ref().unwrap_or(root);
            if !current.is_dir() {
                return Err(format!("Error finding path {path}: not a directory"));
            }
            let index = self.open_index(current)?;
            let entry = self.search(&index, part)?;
            node = Some(self.mft_record(entry.segment())?);
        }
        match node {
            Some(record) => Ok(record),
            None => self.mft_record(root.segment),
        }
    }
}

fn ntpath_split(path: &str) -> (String, String) {
    let (drive, rest) = if path.len() >= 2 && path.as_bytes()[1] == b':' {
        path.split_at(2)
    } else {
        ("", path)
    };
    let cut = rest.rfind(['\\', '/']).map(|i| i + 1).unwrap_or(0);
    let (head, tail) = rest.split_at(cut);
    let trimmed = head.trim_end_matches(['\\', '/']);
    let head = if trimmed.is_empty() { head } else { trimmed };
    (format!("{drive}{head}"), tail.to_string())
}

fn ntpath_dirname(path: &str) -> String {
    ntpath_split(path).0
}

fn ntpath_join(base: &str, target: &str) -> String {
    let absolute =
        target.starts_with(['\\', '/']) || (target.len() >= 2 && target.as_bytes()[1] == b':');
    if absolute || base.is_empty() {
        return target.to_string();
    }
    if base.ends_with(['\\', '/']) {
        format!("{base}{target}")
    } else {
        format!("{base}\\{target}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntpath_helpers() {
        assert_eq!(ntpath_dirname("a\\b\\c"), "a\\b");
        assert_eq!(ntpath_join("a\\b", "x"), "a\\b\\x");
        assert_eq!(ntpath_join("a", "C:\\x"), "C:\\x");
    }
}
