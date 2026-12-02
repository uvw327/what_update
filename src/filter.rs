use anyhow::{Result, bail};

/// Filters supplied on the command line.
///
/// Different filters are combined with AND, values inside one filter with OR.
#[derive(Debug, Default, Clone)]
pub struct Filters {
    /// Lower case extensions without the leading dot.
    extensions: Option<Vec<String>>,
    /// Raw magic byte sequences.
    magics: Option<Vec<Vec<u8>>>,
    /// Normalised internal path prefix, always starting with `/`.
    path_prefix: Option<String>,
}

impl Filters {
    pub fn new(ext: Option<&str>, magic: Option<&str>, path: Option<&str>) -> Result<Self> {
        Ok(Self {
            extensions: ext.map(parse_extensions).transpose()?,
            magics: magic.map(parse_magics).transpose()?,
            path_prefix: path.map(parse_path_prefix).transpose()?,
        })
    }

    /// Number of leading content bytes needed to test every magic filter.
    pub fn max_magic_len(&self) -> usize {
        self.magics
            .as_ref()
            .map_or(0, |magics| magics.iter().map(Vec::len).max().unwrap_or(0))
    }

    /// Returns `true` when a change matches all enabled filters.
    ///
    /// `magics` holds the content prefix of the involved entry (both versions
    /// for a modified file); a change matches the magic filter when any of them
    /// starts with any requested magic.
    pub fn matches(&self, path: &str, magics: &[&[u8]]) -> bool {
        if let Some(extensions) = &self.extensions {
            let Some(extension) = extension_of(path) else {
                return false;
            };
            if !extensions
                .iter()
                .any(|wanted| extension.eq_ignore_ascii_case(wanted))
            {
                return false;
            }
        }

        if let Some(prefix) = &self.path_prefix
            && !path_under(prefix, path)
        {
            return false;
        }

        if let Some(wanted) = &self.magics
            && !magics.iter().any(|content| {
                wanted
                    .iter()
                    .any(|magic| content.starts_with(magic.as_slice()))
            })
        {
            return false;
        }

        true
    }
}

/// Extension of the last path component, ignoring a leading dot (dot files
/// have no extension, like `std::path::Path::extension`).
fn extension_of(path: &str) -> Option<&str> {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    let (stem, extension) = file_name.rsplit_once('.')?;
    if stem.is_empty() {
        return None;
    }
    Some(extension)
}

/// Prefix match that respects directory boundaries.
fn path_under(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    if path == prefix {
        return true;
    }
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn parse_extensions(raw: &str) -> Result<Vec<String>> {
    let mut extensions = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            bail!("invalid --ext `{raw}`: empty extension");
        }
        let extension = part.strip_prefix('.').unwrap_or(part);
        if extension.is_empty() {
            bail!("invalid --ext `{raw}`: empty extension");
        }
        extensions.push(extension.to_ascii_lowercase());
    }
    Ok(extensions)
}

fn parse_magics(raw: &str) -> Result<Vec<Vec<u8>>> {
    let mut magics = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            bail!("invalid --magic `{raw}`: empty magic value");
        }
        if part.len() % 2 != 0 {
            bail!("invalid --magic `{part}`: hex string must have an even number of digits");
        }
        let mut bytes = Vec::with_capacity(part.len() / 2);
        for chunk in part.as_bytes().chunks(2) {
            let text = std::str::from_utf8(chunk).expect("hex chunks stay inside the ASCII string");
            let byte = u8::from_str_radix(text, 16).map_err(|_| {
                anyhow::anyhow!("invalid --magic `{part}`: not a hexadecimal string")
            })?;
            bytes.push(byte);
        }
        magics.push(bytes);
    }
    Ok(magics)
}

fn parse_path_prefix(raw: &str) -> Result<String> {
    // ZIP entry names always use `/`; accept the Windows spelling as well.
    let mut prefix = raw.trim().replace('\\', "/");
    if prefix.is_empty() {
        bail!("invalid --path `{raw}`: path must not be empty");
    }
    if !prefix.starts_with('/') {
        prefix.insert(0, '/');
    }
    while prefix.len() > 1 && prefix.ends_with('/') {
        prefix.pop();
    }
    Ok(prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filters(ext: Option<&str>, magic: Option<&str>, path: Option<&str>) -> Filters {
        Filters::new(ext, magic, path).expect("filters should parse")
    }

    #[test]
    fn no_filter_matches_everything() {
        let filters = filters(None, None, None);
        assert!(filters.matches("/assets/scripts/a.lua", &[b""]));
        assert!(filters.matches("/AndroidManifest.xml", &[b""]));
        assert_eq!(filters.max_magic_len(), 0);
    }

    #[test]
    fn single_extension() {
        let filters = filters(Some("lua"), None, None);
        assert!(filters.matches("/assets/a.lua", &[b""]));
        assert!(!filters.matches("/assets/a.bin", &[b""]));
    }

    #[test]
    fn multiple_extensions_are_ored() {
        let filters = filters(Some("lua,luac,png"), None, None);
        assert!(filters.matches("/a.lua", &[b""]));
        assert!(filters.matches("/a.luac", &[b""]));
        assert!(filters.matches("/a.png", &[b""]));
        assert!(!filters.matches("/a.json", &[b""]));
    }

    #[test]
    fn extension_is_case_insensitive() {
        let upper = filters(Some("LUA"), None, None);
        assert!(upper.matches("/a.lua", &[b""]));
        assert!(upper.matches("/a.LUA", &[b""]));
        assert!(upper.matches("/a.Lua", &[b""]));

        let lower = filters(Some("lua"), None, None);
        assert!(lower.matches("/a.LUA", &[b""]));
    }

    #[test]
    fn extension_accepts_leading_dot() {
        let filters = filters(Some(".lua"), None, None);
        assert!(filters.matches("/a.lua", &[b""]));
    }

    #[test]
    fn file_without_extension_never_matches() {
        let filters = filters(Some("lua"), None, None);
        assert!(!filters.matches("/assets/Makefile", &[b""]));
        assert!(!filters.matches("/assets/", &[b""]));
        assert!(!filters.matches("/assets/.lua", &[b""]));
    }

    #[test]
    fn only_last_extension_counts() {
        let gz = filters(Some("gz"), None, None);
        assert!(gz.matches("/a.tar.gz", &[b""]));

        let tar = filters(Some("tar"), None, None);
        assert!(!tar.matches("/a.tar.gz", &[b""]));

        let lua = filters(Some("lua"), None, None);
        assert!(lua.matches("/a.lua.bak.lua", &[b""]));
    }

    #[test]
    fn magic_prefix() {
        let filters = filters(None, Some("FABE"), None);
        assert_eq!(filters.max_magic_len(), 2);
        assert!(filters.matches("/a.bin", &[&[0xFA, 0xBE, 0x00]]));
        assert!(!filters.matches("/a.bin", &[&[0xFA, 0xBF]]));
        // Content shorter than the magic never matches.
        assert!(!filters.matches("/a.bin", &[&[0xFA]]));
        assert!(!filters.matches("/a.bin", &[b""]));
    }

    #[test]
    fn magic_is_case_insensitive_and_multiple_values_are_ored() {
        let filters = filters(None, Some("fabe,FACE"), None);
        assert_eq!(filters.max_magic_len(), 2);
        assert!(filters.matches("/a", &[&[0xfa, 0xbe]]));
        assert!(filters.matches("/a", &[&[0xFA, 0xCE]]));
        assert!(!filters.matches("/a", &[&[0xFA, 0xBF]]));
    }

    #[test]
    fn magic_of_different_lengths() {
        let filters = filters(None, Some("FABEFACE,0102"), None);
        assert_eq!(filters.max_magic_len(), 4);
        assert!(filters.matches("/a", &[&[0xFA, 0xBE, 0xFA, 0xCE]]));
        assert!(filters.matches("/a", &[&[0x01, 0x02]]));
        assert!(!filters.matches("/a", &[&[0x01]]));
    }

    #[test]
    fn magic_is_checked_on_any_given_version() {
        let filters = filters(None, Some("FABE"), None);
        // Only the old version matches: still reported for a modification.
        assert!(filters.matches("/a", &[&[0xFA, 0xBE], &[0xAB, 0xCD]]));
        // Only the new version matches.
        assert!(filters.matches("/a", &[&[0xAB, 0xCD], &[0xFA, 0xBE]]));
        // Neither matches.
        assert!(!filters.matches("/a", &[&[0xAB, 0xCD], &[0x01, 0x02]]));
    }

    #[test]
    fn invalid_magics_are_rejected() {
        assert!(Filters::new(None, Some(""), None).is_err());
        assert!(Filters::new(None, Some("F"), None).is_err());
        assert!(Filters::new(None, Some("FAB"), None).is_err());
        assert!(Filters::new(None, Some("FABE,"), None).is_err());
        assert!(Filters::new(None, Some("ZZ"), None).is_err());
        assert!(Filters::new(None, Some("FA BE"), None).is_err());
    }

    #[test]
    fn path_prefix_boundaries() {
        let filters = filters(None, None, Some("/assets/scripts"));
        assert!(filters.matches("/assets/scripts/a.lua", &[b""]));
        assert!(filters.matches("/assets/scripts/sub/a.lua", &[b""]));
        assert!(filters.matches("/assets/scripts", &[b""]));
        assert!(!filters.matches("/assets/scripts_backup/a.lua", &[b""]));
        assert!(!filters.matches("/assets/script/a.lua", &[b""]));
        assert!(!filters.matches("/assets/scripts2/a.lua", &[b""]));
        assert!(!filters.matches("/assets/a.lua", &[b""]));
    }

    #[test]
    fn path_prefix_forms() {
        // Root matches everything.
        let root = filters(None, None, Some("/"));
        assert!(root.matches("/a.lua", &[b""]));
        assert!(root.matches("/deep/nested/a.lua", &[b""]));

        // Trailing slash and missing leading slash are normalised.
        let trailing = filters(None, None, Some("/assets/"));
        assert!(trailing.matches("/assets/a.lua", &[b""]));
        assert!(!trailing.matches("/assets_backup/a.lua", &[b""]));

        let relative = filters(None, None, Some("assets/scripts"));
        assert!(relative.matches("/assets/scripts/a.lua", &[b""]));

        // Windows separators are accepted in the filter only.
        let windows = filters(None, None, Some("\\assets\\scripts"));
        assert!(windows.matches("/assets/scripts/a.lua", &[b""]));
    }

    #[test]
    fn empty_path_is_rejected() {
        assert!(Filters::new(None, None, Some("")).is_err());
        assert!(Filters::new(None, None, Some("/")).is_ok());
    }

    #[test]
    fn filters_are_combined_with_and() {
        let filters = filters(Some("lua,bin"), Some("FABE"), Some("/assets/scripts"));

        // All conditions match.
        assert!(filters.matches("/assets/scripts/a.lua", &[&[0xFA, 0xBE]]));
        assert!(filters.matches("/assets/scripts/a.bin", &[&[0xFA, 0xBE]]));
        // Wrong extension.
        assert!(!filters.matches("/assets/scripts/a.json", &[&[0xFA, 0xBE]]));
        // Wrong magic.
        assert!(!filters.matches("/assets/scripts/a.lua", &[&[0xAB, 0xCD]]));
        // Wrong directory.
        assert!(!filters.matches("/assets/other/a.lua", &[&[0xFA, 0xBE]]));
    }

    #[test]
    fn empty_extension_is_rejected() {
        assert!(Filters::new(Some(""), None, None).is_err());
        assert!(Filters::new(Some("lua,"), None, None).is_err());
    }
}
