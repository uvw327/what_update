use crate::apk::Index;
use crate::filter::Filters;

/// Kind of change detected for one internal path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Added,
    Removed,
    Modified,
}

impl Status {
    /// The single character prefix used in the output.
    pub fn prefix(self) -> char {
        match self {
            Status::Added => '+',
            Status::Removed => '-',
            Status::Modified => 'M',
        }
    }
}

/// One difference between the two APKs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub status: Status,
    pub path: String,
}

/// Compares two APK indexes, returning the changes sorted by path.
///
/// Files present in both APKs with identical SHA-256 are omitted.
pub fn diff(old: &Index, new: &Index, filters: &Filters) -> Vec<Change> {
    let mut paths: Vec<&str> = Vec::with_capacity(old.len() + new.len());
    paths.extend(old.keys().map(String::as_str));
    paths.extend(new.keys().map(String::as_str));
    paths.sort_unstable();
    paths.dedup();

    let mut changes = Vec::new();
    for path in paths {
        match (old.get(path), new.get(path)) {
            (None, Some(new_entry)) => {
                if filters.matches(path, &[new_entry.magic.as_slice()]) {
                    changes.push(Change {
                        status: Status::Added,
                        path: path.to_owned(),
                    });
                }
            }
            (Some(old_entry), None) => {
                if filters.matches(path, &[old_entry.magic.as_slice()]) {
                    changes.push(Change {
                        status: Status::Removed,
                        path: path.to_owned(),
                    });
                }
            }
            (Some(old_entry), Some(new_entry)) => {
                if old_entry.sha256 != new_entry.sha256
                    && filters.matches(
                        path,
                        &[old_entry.magic.as_slice(), new_entry.magic.as_slice()],
                    )
                {
                    changes.push(Change {
                        status: Status::Modified,
                        path: path.to_owned(),
                    });
                }
            }
            (None, None) => {}
        }
    }

    changes
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::apk::FileEntry;

    fn entry(sha: &str) -> FileEntry {
        FileEntry {
            size: 1,
            sha256: sha.to_owned(),
            magic: Vec::new(),
        }
    }

    fn entry_with_magic(sha: &str, magic: &[u8]) -> FileEntry {
        FileEntry {
            size: magic.len() as u64,
            sha256: sha.to_owned(),
            magic: magic.to_vec(),
        }
    }

    fn index(files: &[(&str, FileEntry)]) -> Index {
        files
            .iter()
            .map(|(path, entry)| ((*path).to_owned(), entry.clone()))
            .collect::<BTreeMap<_, _>>()
    }

    fn render(changes: &[Change]) -> Vec<String> {
        changes
            .iter()
            .map(|change| format!("{} {}", change.status.prefix(), change.path))
            .collect()
    }

    fn no_filters() -> Filters {
        Filters::new(None, None, None).unwrap()
    }

    #[test]
    fn only_added_files() {
        let old = index(&[("/a", entry("1"))]);
        let new = index(&[("/a", entry("1")), ("/b", entry("2"))]);
        assert_eq!(render(&diff(&old, &new, &no_filters())), vec!["+ /b"]);
    }

    #[test]
    fn only_removed_files() {
        let old = index(&[("/a", entry("1")), ("/b", entry("2"))]);
        let new = index(&[("/a", entry("1"))]);
        assert_eq!(render(&diff(&old, &new, &no_filters())), vec!["- /b"]);
    }

    #[test]
    fn only_modified_files() {
        let old = index(&[("/a", entry("1"))]);
        let new = index(&[("/a", entry("2"))]);
        assert_eq!(render(&diff(&old, &new, &no_filters())), vec!["M /a"]);
    }

    #[test]
    fn identical_apks_produce_no_output() {
        let old = index(&[("/a", entry("1")), ("/b", entry("2"))]);
        let new = old.clone();
        assert!(diff(&old, &new, &no_filters()).is_empty());
        assert!(diff(&index(&[]), &index(&[]), &no_filters()).is_empty());
    }

    #[test]
    fn same_file_name_in_different_directories() {
        let old = index(&[("/x/a.lua", entry("1"))]);
        let new = index(&[("/y/a.lua", entry("1"))]);
        assert_eq!(
            render(&diff(&old, &new, &no_filters())),
            vec!["- /x/a.lua", "+ /y/a.lua"]
        );
    }

    #[test]
    fn output_is_sorted_by_path() {
        let old = index(&[("/z", entry("1")), ("/m", entry("1")), ("/b", entry("1"))]);
        let new = index(&[("/y", entry("1")), ("/a", entry("1"))]);
        assert_eq!(
            render(&diff(&old, &new, &no_filters())),
            vec!["+ /a", "- /b", "- /m", "+ /y", "- /z"]
        );
    }

    #[test]
    fn filters_apply_to_every_status() {
        let old = index(&[
            ("/assets/a.lua", entry("1")),
            ("/assets/b.bin", entry("1")),
            ("/assets/c.lua", entry("1")),
        ]);
        let new = index(&[
            ("/assets/a.lua", entry("2")),
            ("/assets/b.bin", entry("1")),
            ("/assets/d.lua", entry("1")),
        ]);
        let filters = Filters::new(Some("lua"), None, Some("/assets")).unwrap();
        assert_eq!(
            render(&diff(&old, &new, &filters)),
            vec!["M /assets/a.lua", "- /assets/c.lua", "+ /assets/d.lua"]
        );
    }

    #[test]
    fn magic_matches_either_version_of_a_modified_file() {
        let old = index(&[("/old", entry_with_magic("1", &[0xFA, 0xBE]))]);
        let new = index(&[("/old", entry_with_magic("2", &[0xAB, 0xCD]))]);

        let filters = Filters::new(None, Some("FABE"), None).unwrap();
        assert_eq!(render(&diff(&old, &new, &filters)), vec!["M /old"]);

        let filters = Filters::new(None, Some("FACE"), None).unwrap();
        assert!(diff(&old, &new, &filters).is_empty());
    }

    #[test]
    fn magic_applies_to_added_and_removed_entries_individually() {
        let old = index(&[("/gone", entry_with_magic("1", &[0xFA, 0xBE]))]);
        let new = index(&[("/fresh", entry_with_magic("1", &[0x01, 0x02]))]);

        let filters = Filters::new(None, Some("FABE"), None).unwrap();
        assert_eq!(render(&diff(&old, &new, &filters)), vec!["- /gone"]);
    }
}
