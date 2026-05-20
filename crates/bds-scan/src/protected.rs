//! Protected-prefix policy.
//!
//! Determines whether a path is "system-owned" and therefore must
//! never be selectable for deletion. Tagged at scan time and rechecked
//! at delete time (M5).
//!
//! ## What's protected
//!
//! 1. **Windows known folders**, sourced from env vars set by the OS:
//!    `WINDIR`, `SYSTEMROOT`, `PROGRAMFILES`, `PROGRAMFILES(X86)`,
//!    `PROGRAMW6432`, `PROGRAMDATA`. Anything *at or under* one of these
//!    is protected.
//! 2. **Volume-root system files**: `pagefile.sys`, `hiberfil.sys`,
//!    `swapfile.sys`, `bootmgr`, `$Recycle.Bin`, `System Volume Information`,
//!    `Recovery`, etc. — protected only when they sit at the root of a
//!    volume (i.e., `C:\pagefile.sys`, not `C:\Users\me\pagefile.sys`).
//! 3. **Component blocklist**: paths containing `WindowsApps`,
//!    `WpSystem`, or `Config.Msi` as any path component are protected
//!    wherever they appear (these are system-managed even under user
//!    paths).
//!
//! ## Why env vars instead of `SHGetKnownFolderPath`
//!
//! Env vars keep this crate `#![forbid(unsafe_code)]`. They are reliable
//! for the user's own machine — the OS sets them at boot. A determined
//! attacker could spoof them in a process env, but BetterDirStat is a
//! user-run tool helping the user clean *their own* disk; that threat
//! model doesn't apply. The four other checks in the M5 delete pipeline
//! (canonicalization, drive-root sanity, reparse traversal, user
//! confirm) are the real defense in depth.

use std::path::{Component, Path};

/// Default set of volume-root filenames that are protected wherever they
/// sit at the root of a volume.
const DEFAULT_VOLUME_ROOT_NAMES: &[&str] = &[
    // Paging / hibernation / crashdump
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "dumpstack.log",
    "dumpstack.log.tmp",
    // Boot
    "bootmgr",
    "bootnxt",
    "bootsect.bak",
    // System dirs
    "$recycle.bin",
    "system volume information",
    "recovery",
    "$winreagent",
    "$getcurrent",
    "$sysreset",
];

/// Path components that are protected wherever they appear.
const DEFAULT_BLOCKED_COMPONENTS: &[&str] = &["windowsapps", "wpsystem", "config.msi"];

/// Env vars that resolve to protected directory prefixes.
const PROTECTED_DIR_ENV_VARS: &[&str] = &[
    "WINDIR",
    "SYSTEMROOT",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PROGRAMDATA",
];

#[derive(Debug, Clone)]
pub struct ProtectedPolicy {
    /// Lowercased, separator-normalized, no trailing separator. Match is
    /// `path == prefix` or `path` starts with `prefix + '\\'`.
    prefixes: Vec<String>,
    volume_root_names: Vec<&'static str>,
    blocked_components: Vec<&'static str>,
}

impl Default for ProtectedPolicy {
    fn default() -> Self {
        Self::detect()
    }
}

impl ProtectedPolicy {
    /// Build a policy from the current process environment.
    ///
    /// Always succeeds — missing env vars are simply skipped, but the
    /// volume-root and component-blocklist rules still apply.
    pub fn detect() -> Self {
        let mut prefixes: Vec<String> = PROTECTED_DIR_ENV_VARS
            .iter()
            .filter_map(|v| std::env::var(v).ok())
            .filter(|s| !s.is_empty())
            .map(|s| normalize_path(&s))
            .collect();

        prefixes.sort();
        prefixes.dedup();

        Self {
            prefixes,
            volume_root_names: DEFAULT_VOLUME_ROOT_NAMES.to_vec(),
            blocked_components: DEFAULT_BLOCKED_COMPONENTS.to_vec(),
        }
    }

    /// Used by tests and for deterministic construction.
    #[must_use]
    pub fn from_prefixes(prefixes: impl IntoIterator<Item = String>) -> Self {
        let mut prefixes: Vec<String> = prefixes.into_iter().map(|p| normalize_path(&p)).collect();
        prefixes.sort();
        prefixes.dedup();
        Self {
            prefixes,
            volume_root_names: DEFAULT_VOLUME_ROOT_NAMES.to_vec(),
            blocked_components: DEFAULT_BLOCKED_COMPONENTS.to_vec(),
        }
    }

    /// `true` if the path falls under any protected zone.
    ///
    /// The input should be an absolute path. Relative paths are
    /// conservatively treated as *not* protected — the caller (the
    /// scanner) only ever passes absolute paths, and treating a
    /// relative path as protected would silently lock the user out of
    /// their own files.
    pub fn is_protected(&self, path: &Path) -> bool {
        if !path.is_absolute() {
            return false;
        }
        let norm = normalize_path(&path.to_string_lossy());

        // 1. Prefix check.
        for pref in &self.prefixes {
            if matches_prefix(&norm, pref) {
                return true;
            }
        }

        // 2. Volume-root denylist. Take the first non-prefix component
        //    after the drive root, lowercase it, compare.
        if let Some(first) = first_component_after_root(path) {
            let lc = first.to_ascii_lowercase();
            if self.volume_root_names.iter().any(|n| *n == lc) {
                return true;
            }
        }

        // 3. Component blocklist anywhere in the path.
        for comp in path.components() {
            if let Component::Normal(s) = comp {
                let lc = s.to_string_lossy().to_ascii_lowercase();
                if self.blocked_components.iter().any(|b| *b == lc) {
                    return true;
                }
            }
        }

        false
    }
}

/// Normalize a Windows path string for prefix comparison:
/// lowercase ASCII, forward slashes → backslashes, strip `\\?\` and
/// `\\?\UNC\` prefixes, strip trailing separator (except keep `X:\`).
fn normalize_path(p: &str) -> String {
    let mut s = p.to_ascii_lowercase().replace('/', "\\");

    if let Some(rest) = s.strip_prefix(r"\\?\unc\") {
        s = format!(r"\\{rest}");
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }

    // Trim trailing backslashes but keep a single trailing slash on a
    // bare drive root like "c:\".
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s
}

/// `path` starts with `prefix` *as a whole path component*. Avoids
/// `C:\Windows` matching `C:\WindowsUpdate`.
fn matches_prefix(path: &str, prefix: &str) -> bool {
    if path == prefix {
        return true;
    }
    // Treat "c:\" (with separator) as its own case.
    if prefix.ends_with('\\') {
        return path.starts_with(prefix);
    }
    let mut with_sep = String::with_capacity(prefix.len() + 1);
    with_sep.push_str(prefix);
    with_sep.push('\\');
    path.starts_with(&with_sep)
}

/// Return the first `Normal` component after a `Prefix`/`RootDir` pair.
/// E.g. for `C:\System Volume Information\foo` → `Some("System Volume Information")`.
fn first_component_after_root(path: &Path) -> Option<String> {
    for c in path.components() {
        if let Component::Normal(s) = c {
            return Some(s.to_string_lossy().into_owned());
        }
        // Skip Prefix / RootDir / CurDir / ParentDir.
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn policy() -> ProtectedPolicy {
        ProtectedPolicy::from_prefixes([
            r"C:\Windows".to_string(),
            r"C:\Program Files".to_string(),
            r"C:\Program Files (x86)".to_string(),
            r"C:\ProgramData".to_string(),
        ])
    }

    #[test]
    fn protects_windows_dir() {
        let p = policy();
        assert!(p.is_protected(&PathBuf::from(r"C:\Windows")));
        assert!(p.is_protected(&PathBuf::from(r"C:\Windows\System32")));
        assert!(p.is_protected(&PathBuf::from(r"C:\WINDOWS\System32\drivers")));
    }

    #[test]
    fn does_not_overmatch_prefix() {
        let p = policy();
        // C:\WindowsUpdate is NOT C:\Windows.
        assert!(!p.is_protected(&PathBuf::from(r"C:\WindowsUpdate")));
        assert!(!p.is_protected(&PathBuf::from(r"C:\Program Files Extras\app")));
    }

    #[test]
    fn protects_program_files() {
        let p = policy();
        assert!(p.is_protected(&PathBuf::from(r"C:\Program Files\foo")));
        assert!(p.is_protected(&PathBuf::from(r"C:\Program Files (x86)\foo")));
    }

    #[test]
    fn user_paths_not_protected() {
        let p = policy();
        assert!(!p.is_protected(&PathBuf::from(r"C:\Users\me\Documents")));
        assert!(!p.is_protected(&PathBuf::from(r"C:\Users\me\Downloads\node_modules")));
        assert!(!p.is_protected(&PathBuf::from(r"D:\anything")));
    }

    #[test]
    fn volume_root_names_protected() {
        let p = policy();
        assert!(p.is_protected(&PathBuf::from(r"C:\pagefile.sys")));
        assert!(p.is_protected(&PathBuf::from(r"C:\hiberfil.sys")));
        assert!(p.is_protected(&PathBuf::from(r"D:\System Volume Information")));
        assert!(p.is_protected(&PathBuf::from(r"D:\System Volume Information\whatever")));
        assert!(p.is_protected(&PathBuf::from(r"C:\$Recycle.Bin\S-1-5-21-foo")));
    }

    #[test]
    fn volume_root_names_only_at_root() {
        let p = policy();
        // A file called pagefile.sys deep in a user folder is NOT
        // protected — it's just a user file with a weird name.
        assert!(!p.is_protected(&PathBuf::from(r"C:\Users\me\backup\pagefile.sys")));
    }

    #[test]
    fn component_blocklist_anywhere() {
        let p = policy();
        assert!(p.is_protected(&PathBuf::from(
            r"C:\Users\me\AppData\Local\Microsoft\WindowsApps\foo.exe"
        )));
        assert!(p.is_protected(&PathBuf::from(r"D:\some\dir\Config.Msi\foo")));
    }

    #[test]
    fn case_insensitive_throughout() {
        let p = policy();
        assert!(p.is_protected(&PathBuf::from(r"c:\windows\system32")));
        assert!(p.is_protected(&PathBuf::from(r"C:\PAGEFILE.SYS")));
    }

    #[test]
    fn relative_paths_not_protected() {
        // Relative paths bypass the policy — caller MUST canonicalize.
        let p = policy();
        assert!(!p.is_protected(&PathBuf::from(r"Windows\System32")));
        assert!(!p.is_protected(&PathBuf::from(r".\foo")));
    }

    #[test]
    fn normalize_strips_extended_prefix() {
        assert_eq!(normalize_path(r"\\?\C:\Windows"), r"c:\windows");
        assert_eq!(
            normalize_path(r"\\?\UNC\server\share\dir"),
            r"\\server\share\dir"
        );
    }

    #[test]
    fn normalize_drive_root_keeps_separator() {
        assert_eq!(normalize_path(r"C:\"), r"c:\");
        assert_eq!(normalize_path(r"C:\\"), r"c:\");
    }
}
