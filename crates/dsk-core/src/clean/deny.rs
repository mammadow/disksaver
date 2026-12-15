#![forbid(unsafe_code)]

//! Non-overridable safety deny-list for cleanup operations.
//!
//! Enforces compile-time forbid of unsafe code and strict component-boundary path
//! validation to prevent accidental or malicious deletion of critical operating system
//! directories, user profiles, personal libraries, and volume metadata.

use std::path::Path;

use crate::error::{DskError, Result};

/// Environment and profile context used to evaluate non-overridable cleanup deny rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyContext {
    pub system_drive: String,
    pub windows_dir: String,
    pub program_data: String,
    pub program_files: String,
    pub user_profiles: Vec<String>,
    pub local_app_data: Option<String>,
    /// Current (possibly redirected) locations of the personal libraries — Desktop, Documents,
    /// Pictures, Music, Videos — protected in addition to the `<profile>\<Library>` defaults.
    pub personal_libraries: Vec<String>,
}

impl DenyContext {
    /// Constructs a [`DenyContext`] with explicit path strings.
    pub fn new(
        system_drive: impl Into<String>,
        windows_dir: impl Into<String>,
        program_data: impl Into<String>,
        program_files: impl Into<String>,
        user_profiles: Vec<String>,
        local_app_data: Option<String>,
    ) -> Self {
        Self {
            system_drive: system_drive.into(),
            windows_dir: windows_dir.into(),
            program_data: program_data.into(),
            program_files: program_files.into(),
            user_profiles,
            local_app_data,
            personal_libraries: Vec::new(),
        }
    }

    /// Discovers system and user profile paths from the current process environment, plus the
    /// current Known Folder locations of the personal libraries.
    pub fn from_env() -> Self {
        fn canonicalize_if_exists(raw: &str) -> String {
            std::fs::canonicalize(raw)
                .ok()
                .map(|p| {
                    let s = p.to_string_lossy();
                    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
                })
                .unwrap_or_else(|| raw.to_string())
        }
        /// Both the literal and the canonical spelling: when they differ (junctions, 8.3 short
        /// names) either one may show up in a candidate path.
        fn push_both(out: &mut Vec<String>, raw: &str) {
            let canonical = canonicalize_if_exists(raw);
            if normalize_win_path_str(Path::new(raw))
                != normalize_win_path_str(Path::new(&canonical))
            {
                out.push(raw.to_string());
            }
            out.push(canonical);
        }

        let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let windows_dir = canonicalize_if_exists(
            &std::env::var("SystemRoot")
                .or_else(|_| std::env::var("windir"))
                .unwrap_or_else(|_| r"C:\Windows".into()),
        );
        let program_data = canonicalize_if_exists(
            &std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()),
        );
        let program_files = canonicalize_if_exists(
            &std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()),
        );
        let mut user_profiles = Vec::new();
        if let Ok(prof) = std::env::var("USERPROFILE") {
            push_both(&mut user_profiles, &prof);
        }
        let local_app_data = std::env::var("LOCALAPPDATA")
            .ok()
            .map(|lad| canonicalize_if_exists(&lad));

        let mut personal_libraries = Vec::new();
        for lib in crate::win::volume::personal_library_dirs() {
            push_both(&mut personal_libraries, &lib.to_string_lossy());
        }

        Self {
            system_drive,
            windows_dir,
            program_data,
            program_files,
            user_profiles,
            local_app_data,
            personal_libraries,
        }
    }

    /// Provides a deterministic context for unit tests.
    pub fn default_for_test() -> Self {
        Self {
            system_drive: "C:".into(),
            windows_dir: r"C:\Windows".into(),
            program_data: r"C:\ProgramData".into(),
            program_files: r"C:\Program Files".into(),
            user_profiles: vec![r"C:\Users\Alice".into()],
            local_app_data: Some(r"C:\Users\Alice\AppData\Local".into()),
            personal_libraries: Vec::new(),
        }
    }
}

impl Default for DenyContext {
    fn default() -> Self {
        Self::from_env()
    }
}

/// Reduces one path component to the name Win32 resolves it to: drops an alternate data stream
/// suffix (`name:stream`, `name::$INDEX_ALLOCATION`) and trailing dots and spaces, so
/// `Documents.`, `Documents ` and `Documents::$INDEX_ALLOCATION` all compare equal to `Documents`.
/// Over-normalizing is the safe direction here: it can only make more paths match a deny root.
fn canonical_component(seg: &str) -> &str {
    let base = seg.split(':').next().unwrap_or(seg);
    base.trim_end_matches(['.', ' '])
}

/// Resolves lexical `.` / `..` segments and canonicalizes every remaining component.
fn resolve_segments<'a>(segments: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut stack: Vec<&str> = Vec::new();
    for raw in segments {
        match raw {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            _ => {
                let seg = canonical_component(raw);
                if !seg.is_empty() {
                    stack.push(seg);
                }
            }
        }
    }
    stack
}

/// Normalizes a Windows path lexically without performing filesystem I/O.
///
/// Strips verbatim and device-namespace prefixes (`\\?\`, `\??\`, `\\.\` and their `UNC\`
/// forms), converts `/` to `\`, collapses redundant slashes, resolves lexical `.` and `..`
/// segments, drops alternate-data-stream suffixes and trailing dots/spaces from components,
/// uppercases characters, and strips non-root trailing backslashes (retaining drive roots like
/// `C:\`).
pub fn normalize_win_path_str(p: &Path) -> String {
    let raw = p.to_string_lossy();
    if raw.is_empty() {
        return String::new();
    }

    // Convert all forward slashes to backslashes
    let mut s = raw.replace('/', "\\");

    // Handle verbatim / device prefixes: \\?\UNC\, \??\UNC\, \\.\UNC\ and \\?\, \??\, \\.\
    let raw_bytes = s.as_bytes();
    let is_prefix = |prefix: &[u8], candidates: &[&[u8]]| {
        candidates.iter().any(|c| prefix.eq_ignore_ascii_case(c))
    };
    if let Some(prefix) = raw_bytes.get(..8)
        && is_prefix(prefix, &[br"\\?\UNC\", br"\??\UNC\", br"\\.\UNC\"])
    {
        s = format!(r"\\{}", &s[8..]);
    } else if let Some(prefix) = raw_bytes.get(..4)
        && is_prefix(prefix, &[br"\\?\", br"\??\", br"\\.\"])
    {
        s = s[4..].to_string();
    }

    if s.is_empty() {
        return String::new();
    }

    // Check if UNC path (starts with \\)
    if s.starts_with(r"\\") {
        let after_unc = s.trim_start_matches('\\');
        let parts: Vec<&str> = after_unc
            .split('\\')
            .filter(|seg| !seg.is_empty())
            .collect();

        if parts.is_empty() {
            return r"\\".to_string();
        }
        if parts.len() == 1 {
            return format!(r"\\{}", parts[0].to_uppercase());
        }

        let server = parts[0].to_uppercase();
        let share = parts[1].to_uppercase();

        let mut out = format!(r"\\{server}\{share}");
        for seg in resolve_segments(parts[2..].iter().copied()) {
            out.push('\\');
            out.push_str(&seg.to_uppercase());
        }
        return out;
    }

    // Check if drive path (e.g. C:\... or C:...)
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let stack = resolve_segments(s[2..].split('\\'));

        if stack.is_empty() {
            return format!("{drive}:\\");
        }

        let mut out = format!("{drive}:");
        for seg in stack {
            out.push('\\');
            out.push_str(&seg.to_uppercase());
        }
        return out;
    }

    // Generic / relative path
    let is_absolute_root = s.starts_with('\\');
    let stack = resolve_segments(s.split('\\'));

    if stack.is_empty() {
        if is_absolute_root {
            return "\\".to_string();
        }
        return String::new();
    }

    let mut out = if is_absolute_root {
        "\\".to_string()
    } else {
        String::new()
    };
    for (i, seg) in stack.iter().enumerate() {
        if i > 0 || is_absolute_root {
            out.push('\\');
        }
        out.push_str(&seg.to_uppercase());
    }
    out
}

/// Strict path-component prefix match.
///
/// Returns `true` if `candidate` equals `root` or is a component-delimited descendant of `root`.
/// Case-insensitive on Windows ASCII.
pub fn is_under_root(candidate: &Path, root: &Path) -> bool {
    let cand_norm = normalize_win_path_str(candidate);
    let root_norm = normalize_win_path_str(root);
    is_under_root_normalized(&cand_norm, &root_norm)
}

fn is_under_root_normalized(cand_norm: &str, root_norm: &str) -> bool {
    if cand_norm.is_empty() || root_norm.is_empty() {
        return false;
    }

    if cand_norm == root_norm {
        return true;
    }

    if root_norm.ends_with('\\') {
        cand_norm.starts_with(root_norm)
    } else {
        cand_norm.starts_with(root_norm)
            && cand_norm.as_bytes().get(root_norm.len()) == Some(&b'\\')
    }
}

fn normalize_drive_prefix(drive: &str) -> String {
    let trimmed = drive.trim();
    if let Some(ch) = trimmed.chars().next()
        && ch.is_ascii_alphabetic()
    {
        return format!("{}:", ch.to_ascii_uppercase());
    }
    "C:".to_string()
}

/// Deny reason for anything inside a personal library (Documents, Pictures, Desktop, Videos,
/// Music). Cleanup never touches these folders.
pub const PERSONAL_LIBRARY_REASON: &str = "user personal library is protected";

/// Deny check for the one owner-driven operation allowed inside personal libraries: recycling a
/// single regular file the owner selected after DiskSaver replaced it with a verified smaller copy
/// (video compression). Every other rule (system folders, profile roots, `$Recycle.Bin`, DiskSaver
/// data, ...) still applies; the caller must additionally reject directories.
pub fn is_denied_for_owner_replacement(path: &Path, ctx: &DenyContext) -> Option<&'static str> {
    match is_denied_path(path, ctx) {
        Some(PERSONAL_LIBRARY_REASON) => None,
        other => other,
    }
}

/// The volume a normalized absolute path lives on, and the path segments below that volume root.
enum VolumePath<'a> {
    /// `X:\...`
    Drive(Vec<&'a str>),
    /// `\\SERVER\SHARE\...` (fewer than two leading parts means the path names no share at all).
    Unc { has_share: bool, rest: Vec<&'a str> },
    /// `Volume{GUID}\...` (a stripped `\\?\Volume{GUID}\` path).
    VolumeGuid(Vec<&'a str>),
}

fn path_segments(s: &str) -> Vec<&str> {
    s.split('\\').filter(|x| !x.is_empty()).collect()
}

fn split_volume(p_norm: &str) -> Option<VolumePath<'_>> {
    let bytes = p_norm.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return Some(VolumePath::Drive(path_segments(&p_norm[3..])));
    }
    if let Some(rest) = p_norm.strip_prefix(r"\\") {
        let parts = path_segments(rest);
        return Some(if parts.len() < 2 {
            VolumePath::Unc {
                has_share: false,
                rest: Vec::new(),
            }
        } else {
            VolumePath::Unc {
                has_share: true,
                rest: parts[2..].to_vec(),
            }
        });
    }
    let parts = path_segments(p_norm);
    if let Some(first) = parts.first()
        && first.starts_with("VOLUME{")
        && first.ends_with('}')
    {
        return Some(VolumePath::VolumeGuid(parts[1..].to_vec()));
    }
    None
}

/// Normalizes `path` for deny evaluation. Relative and drive-less rooted paths (`..\Windows`,
/// `\Windows\System32`) are resolved against the current directory first, so they are judged by
/// the location they would actually open.
fn normalize_for_deny(path: &Path) -> String {
    if path.as_os_str().is_empty() {
        return String::new();
    }
    let norm = normalize_win_path_str(path);
    if split_volume(&norm).is_some() || first_segment(&norm) == "GLOBALROOT" {
        return norm;
    }
    match std::path::absolute(path) {
        Ok(abs) => {
            let abs_norm = normalize_win_path_str(&abs);
            if split_volume(&abs_norm).is_some() {
                abs_norm
            } else {
                norm
            }
        }
        Err(_) => norm,
    }
}

fn first_segment(p_norm: &str) -> &str {
    p_norm.split('\\').find(|s| !s.is_empty()).unwrap_or("")
}

/// Evaluates whether a given path is prohibited by the non-overridable deny list.
///
/// Returns `Some(&'static str)` describing the reason if denied, or `None` if permitted.
pub fn is_denied_path(path: &Path, ctx: &DenyContext) -> Option<&'static str> {
    let p_norm = normalize_for_deny(path);

    // 1. Empty path
    if p_norm.is_empty() {
        return Some("empty path is denied");
    }

    // 2. NT object-manager paths (`\\?\GLOBALROOT\Device\...`) bypass every drive-letter rule
    // below; nothing DiskSaver cleans is ever addressed that way.
    if first_segment(&p_norm) == "GLOBALROOT" {
        return Some("NT device namespace path is denied");
    }

    // 3. Volume roots and drive-level protected directories on ANY drive, UNC share or volume
    // GUID path: <root>\System Volume Information, <root>\$Extend, <root>\$Recycle.Bin.
    let below_volume_root = match split_volume(&p_norm) {
        Some(VolumePath::Drive(rest)) if rest.is_empty() => return Some("drive root is denied"),
        Some(VolumePath::Unc { has_share, rest }) if !has_share || rest.is_empty() => {
            return Some("UNC share root is denied");
        }
        Some(VolumePath::VolumeGuid(rest)) if rest.is_empty() => {
            return Some("volume root is denied");
        }
        Some(VolumePath::Drive(rest))
        | Some(VolumePath::Unc { rest, .. })
        | Some(VolumePath::VolumeGuid(rest)) => rest.first().copied(),
        None => None,
    };
    match below_volume_root {
        Some("SYSTEM VOLUME INFORMATION") => {
            return Some("System Volume Information is protected");
        }
        Some("$EXTEND") => return Some("$Extend NTFS metadata is protected"),
        Some("$RECYCLE.BIN") => return Some("$Recycle.Bin is protected"),
        _ => {}
    }

    // 4. Windows directory:
    // - Exact match on <win> root: DENIED
    // - Recursive subtree on protected subdirs: DENIED
    let win_norm = normalize_win_path_str(Path::new(&ctx.windows_dir));
    if !win_norm.is_empty() {
        if p_norm == win_norm {
            return Some("windows directory root is denied");
        }

        const PROTECTED_WIN_SUBDIRS: &[&str] = &[
            "SYSTEM32",
            "SYSWOW64",
            "WINSXS",
            "INSTALLER",
            "SERVICING",
            r"SOFTWAREDISTRIBUTION\DATASTORE",
        ];

        for sub in PROTECTED_WIN_SUBDIRS {
            let target = format!(r"{win_norm}\{sub}");
            if is_under_root_normalized(&p_norm, &target) {
                return Some("windows system directory is protected");
            }
        }
    }

    // 5. ProgramData:
    // Recursive: <program_data>\Package Cache
    let pdata_norm = normalize_win_path_str(Path::new(&ctx.program_data));
    if !pdata_norm.is_empty() {
        let pkg_cache = format!(r"{pdata_norm}\PACKAGE CACHE");
        if is_under_root_normalized(&p_norm, &pkg_cache) {
            return Some("ProgramData Package Cache is protected");
        }
    }

    // 6. ProgramFiles:
    // Recursive: <program_files>\WindowsApps
    let pfiles_norm = normalize_win_path_str(Path::new(&ctx.program_files));
    if !pfiles_norm.is_empty() {
        let win_apps = format!(r"{pfiles_norm}\WINDOWSAPPS");
        if is_under_root_normalized(&p_norm, &win_apps) {
            return Some("WindowsApps directory is protected");
        }
    }

    // 7. DiskSaver internal storage:
    // Recursive: <local_app_data>\DiskSaver
    if let Some(ref lad) = ctx.local_app_data {
        let lad_norm = normalize_win_path_str(Path::new(lad));
        if !lad_norm.is_empty() {
            let ds = format!(r"{lad_norm}\DISKSAVER");
            if is_under_root_normalized(&p_norm, &ds) {
                return Some("DiskSaver local data is protected");
            }
        }
    }

    // 8. Users root and dynamic user profiles under <system_drive>\Users:
    let sys_drive = normalize_drive_prefix(&ctx.system_drive);
    let users_dir = format!(r"{sys_drive}\USERS");
    if p_norm == users_dir {
        return Some("users directory root is denied");
    }

    let users_prefix = format!(r"{users_dir}\");
    if p_norm.starts_with(&users_prefix) {
        let remainder = &p_norm[users_prefix.len()..];
        let parts: Vec<&str> = remainder.split('\\').filter(|s| !s.is_empty()).collect();
        // Exact profile root: C:\Users\<name>
        if parts.len() == 1 {
            return Some("user profile root is denied");
        }
        if parts.len() >= 2 {
            let top_sub = parts[1];
            if matches!(
                top_sub,
                "DOCUMENTS" | "PICTURES" | "DESKTOP" | "VIDEOS" | "MUSIC"
            ) {
                return Some(PERSONAL_LIBRARY_REASON);
            }
            if parts.len() >= 4
                && parts[1] == "APPDATA"
                && parts[2] == "LOCAL"
                && parts[3] == "DISKSAVER"
            {
                return Some("DiskSaver local data is protected");
            }
        }
    }

    // 9. Configured user profiles in ctx.user_profiles:
    // Exact profile root: DENIED
    // Personal libraries: Documents, Pictures, Desktop, Videos, Music: DENIED
    // AppData\Local\DiskSaver: DENIED
    for prof in &ctx.user_profiles {
        let prof_norm = normalize_win_path_str(Path::new(prof));
        if prof_norm.is_empty() {
            continue;
        }
        if p_norm == prof_norm {
            return Some("user profile root is denied");
        }
        for lib in &["DOCUMENTS", "PICTURES", "DESKTOP", "VIDEOS", "MUSIC"] {
            let lib_path = format!(r"{prof_norm}\{lib}");
            if is_under_root_normalized(&p_norm, &lib_path) {
                return Some(PERSONAL_LIBRARY_REASON);
            }
        }
        let ds_path = format!(r"{prof_norm}\APPDATA\LOCAL\DISKSAVER");
        if is_under_root_normalized(&p_norm, &ds_path) {
            return Some("DiskSaver local data is protected");
        }
    }

    // 10. Personal libraries at their current (possibly redirected) Known Folder locations.
    for lib in &ctx.personal_libraries {
        let lib_norm = normalize_win_path_str(Path::new(lib));
        if is_under_root_normalized(&p_norm, &lib_norm) {
            return Some(PERSONAL_LIBRARY_REASON);
        }
    }

    None
}

/// Asserts that a target path is not blocked by the non-overridable deny list.
///
/// Returns `Ok(())` if permitted, or `Err(DskError::DeniedPath(...))` if blocked.
pub fn assert_not_denied(path: &Path, ctx: &DenyContext) -> Result<()> {
    if let Some(reason) = is_denied_path(path, ctx) {
        Err(DskError::DeniedPath(format!(
            "{} ({reason})",
            path.display()
        )))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_replacement_relaxes_only_personal_libraries() {
        let ctx = DenyContext::default_for_test();
        let video = Path::new(r"C:\Users\Alice\Videos\rec.mp4");
        assert_eq!(is_denied_path(video, &ctx), Some(PERSONAL_LIBRARY_REASON));
        assert_eq!(is_denied_for_owner_replacement(video, &ctx), None);
        for p in [
            r"C:\Windows\System32\x.mp4",
            r"C:\Users\Alice",
            r"C:\Users",
            r"D:\$Recycle.Bin\x.mp4",
            r"C:\Users\Alice\AppData\Local\DiskSaver\x.mp4",
            r"C:\",
        ] {
            assert!(
                is_denied_for_owner_replacement(Path::new(p), &ctx).is_some(),
                "{p} must stay denied"
            );
        }
    }

    #[test]
    fn blocks_system_roots_and_protected_dirs() {
        let ctx = DenyContext::default_for_test();

        let blocked = [
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:/Windows/WinSxS/foo",
            r"\\?\C:\ProgramData\Package Cache\bar",
            r"C:\Windows\SoftwareDistribution\DataStore\x",
            r"C:\System Volume Information",
            r"C:\$Recycle.Bin",
            r"C:\",
            "",
            r"\\server\share",
        ];

        for path in blocked {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_some(),
                "expected path '{path}' to be blocked"
            );
            assert!(
                assert_not_denied(Path::new(path), &ctx).is_err(),
                "expected assert_not_denied to return Err for '{path}'"
            );
        }
    }

    #[test]
    fn does_not_confuse_sibling_prefixes() {
        let ctx = DenyContext::default_for_test();

        let allowed = [
            r"C:\Windows\System32Cache",
            r"C:\Windows\Temp",
            r"C:\Windows\SystemTemp",
            r"C:\Windows\Logs\CBS",
            r"C:\Windows\Minidump",
            r"C:\Windows\LiveKernelReports",
            r"C:\Windows\Panther",
            r"C:\Windows\SoftwareDistribution\Download",
        ];

        for path in allowed {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_none(),
                "expected path '{path}' to be allowed"
            );
            assert!(
                assert_not_denied(Path::new(path), &ctx).is_ok(),
                "expected assert_not_denied to return Ok for '{path}'"
            );
        }
    }

    #[test]
    fn blocks_user_profile_and_personal_folders() {
        let ctx = DenyContext::default_for_test();

        let blocked = [
            r"C:\Users",
            r"C:\Users\Alice",
            r"C:\Users\Alice\Documents",
            r"C:\Users\Alice\Documents\tax.pdf",
            r"C:\Users\Alice\Desktop",
            r"C:\Users\Alice\Pictures\vacation.jpg",
            r"C:\Users\Alice\Videos\clip.mp4",
            r"C:\Users\Alice\Music\song.mp3",
            // Dynamic user on system drive not in ctx.user_profiles
            r"C:\Users\Bob",
            r"C:\Users\Bob\Documents\secret.docx",
        ];

        for path in blocked {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_some(),
                "expected path '{path}' to be blocked"
            );
            assert!(
                assert_not_denied(Path::new(path), &ctx).is_err(),
                "expected assert_not_denied to return Err for '{path}'"
            );
        }
    }

    #[test]
    fn allows_dev_and_temp_caches_under_appdata() {
        let ctx = DenyContext::default_for_test();

        let allowed = [
            r"C:\Users\Alice\AppData\Local\Temp\x",
            r"C:\Users\Alice\AppData\Local\Temp",
            r"C:\Users\Alice\AppData\Local\npm-cache",
        ];
        for path in allowed {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_none(),
                "expected path '{path}' to be allowed"
            );
            assert!(
                assert_not_denied(Path::new(path), &ctx).is_ok(),
                "expected assert_not_denied to return Ok for '{path}'"
            );
        }

        let blocked = [
            r"C:\Users\Alice\AppData\Local\DiskSaver\journal.db",
            r"C:\Users\Alice\AppData\Local\DiskSaver",
            r"C:\Users\Alice\AppData\Local\DiskSaver\cache\x",
        ];
        for path in blocked {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_some(),
                "expected path '{path}' to be blocked"
            );
            assert!(
                assert_not_denied(Path::new(path), &ctx).is_err(),
                "expected assert_not_denied to return Err for '{path}'"
            );
        }
    }

    #[test]
    fn blocks_lexical_dot_dot_traversal() {
        let ctx = DenyContext::default_for_test();

        let blocked = [
            r"C:\Windows\Temp\..\System32",
            r"C:\Windows\Temp\..\System32\cmd.exe",
            r"C:\Users\Alice\AppData\Local\Temp\..\..\..\Documents\secret.pdf",
            r"C:\Windows\..\Windows",
        ];

        for path in blocked {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_some(),
                "expected traversal path '{path}' to be blocked"
            );
        }
    }

    #[test]
    fn blocks_secondary_drive_recycle_bin_and_roots() {
        let ctx = DenyContext::default_for_test();

        let blocked = [
            r"D:\$Recycle.Bin",
            r"D:\$Recycle.Bin\S-1-5-21-123456789-1001",
            r"D:\System Volume Information",
            r"D:\$Extend",
            r"D:\$Extend\$UsnJrnl",
            r"D:\",
            r"E:\",
        ];

        for path in blocked {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_some(),
                "expected secondary drive path '{path}' to be blocked"
            );
        }

        let allowed = [r"D:\clean_target", r"D:\clean_target\temp.log"];
        for path in allowed {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_none(),
                "expected secondary drive clean target '{path}' to be allowed"
            );
        }
    }

    #[test]
    fn normalize_win_path_str_contract() {
        assert_eq!(normalize_win_path_str(Path::new("")), "");
        assert_eq!(normalize_win_path_str(Path::new(r"C:\")), r"C:\");
        assert_eq!(normalize_win_path_str(Path::new(r"C:")), r"C:\");
        assert_eq!(
            normalize_win_path_str(Path::new(r"C:\Windows\System32\")),
            r"C:\WINDOWS\SYSTEM32"
        );
        assert_eq!(
            normalize_win_path_str(Path::new(r"c:/windows/system32")),
            r"C:\WINDOWS\SYSTEM32"
        );
        assert_eq!(
            normalize_win_path_str(Path::new(r"\\?\C:\Windows\System32")),
            r"C:\WINDOWS\SYSTEM32"
        );
        assert_eq!(
            normalize_win_path_str(Path::new(r"\\?\UNC\server\share\sub\file.txt")),
            r"\\SERVER\SHARE\SUB\FILE.TXT"
        );
        assert_eq!(
            normalize_win_path_str(Path::new(r"\\server\share\")),
            r"\\SERVER\SHARE"
        );
        assert_eq!(
            normalize_win_path_str(Path::new(r"C:\a\b\..\c\.\d")),
            r"C:\A\C\D"
        );
        assert_eq!(
            normalize_win_path_str(Path::new(r"\\.\C:\Windows\System32")),
            r"C:\WINDOWS\SYSTEM32"
        );
        assert_eq!(
            normalize_win_path_str(Path::new(r"\\.\UNC\server\share\x")),
            r"\\SERVER\SHARE\X"
        );
        assert_eq!(
            normalize_win_path_str(Path::new(r"C:\a. \b...\c::$DATA")),
            r"C:\A\B\C"
        );
        assert_eq!(
            normalize_win_path_str(Path::new(r"C:\a\:stream\b")),
            r"C:\A\B"
        );
    }

    #[test]
    fn blocks_device_namespace_stream_and_trailing_dot_spellings() {
        let ctx = DenyContext::default_for_test();

        let blocked = [
            r"\\.\C:\Windows\System32\drivers",
            r"\\.\c:\Users\Alice\Documents\tax.pdf",
            r"\\.\UNC\server\share",
            r"\\?\GLOBALROOT\Device\HarddiskVolume3\Windows\System32",
            r"\\.\GLOBALROOT\Device\HarddiskVolume3\Temp\x",
            r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\",
            r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\$Recycle.Bin\x",
            r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\System Volume Information",
            r"C:\Users\Alice\Documents::$INDEX_ALLOCATION",
            r"C:\Users\Alice\Documents:hidden\x",
            r"C:\Users\Alice\Documents.\tax.pdf",
            r"C:\Users\Alice\Documents \tax.pdf",
            r"C:\Windows\System32.\cmd.exe",
            r"C:\Windows.\System32",
            r"C:\Windows\System32\..",
        ];
        for path in blocked {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_some(),
                "expected path '{path}' to be blocked"
            );
        }

        let allowed = [
            r"\\.\C:\Windows\Temp\x.tmp",
            r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\cache\x",
            r"C:\Users\Alice\AppData\Local\Temp\x.tmp:Zone.Identifier",
        ];
        for path in allowed {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_none(),
                "expected path '{path}' to be allowed"
            );
        }
    }

    #[test]
    fn resolves_relative_paths_before_judging_them() {
        let ctx = DenyContext::default_for_test();
        // Enough `..` to climb from any test working directory to its drive root.
        let to_root = vec![".."; 64].join(r"\");
        assert_eq!(
            is_denied_path(Path::new(&to_root), &ctx),
            Some("drive root is denied")
        );
    }

    #[test]
    fn blocks_redirected_personal_libraries() {
        let mut ctx = DenyContext::default_for_test();
        ctx.personal_libraries
            .push(r"D:\OneDrive\Documents".to_string());

        let doc = Path::new(r"D:\OneDrive\Documents\tax.pdf");
        assert_eq!(is_denied_path(doc, &ctx), Some(PERSONAL_LIBRARY_REASON));
        // Owner-approved video replacement is the one operation allowed inside a library.
        assert_eq!(is_denied_for_owner_replacement(doc, &ctx), None);
        assert!(
            is_denied_path(Path::new(r"D:\OneDrive\DocumentsArchive\x"), &ctx).is_none(),
            "sibling prefix must not match"
        );
    }

    #[test]
    fn handles_multibyte_utf8_paths_without_panic() {
        let ctx = DenyContext::default_for_test();

        let allowed = [
            r"C:\ü\foo",
            r"D:\日本語\temp",
            r"C:\Users\Ələkbər\AppData\Local\Temp",
        ];
        for path in allowed {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_none(),
                "expected path '{path}' to be allowed"
            );
        }

        let blocked = [
            r"C:\Users\Ələkbər\Documents\secret.pdf",
            r"C:\Users\Ələkbər",
        ];
        for path in blocked {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_some(),
                "expected path '{path}' to be blocked"
            );
        }
    }

    #[test]
    fn handles_multibyte_utf8_case_insensitive_profiles() {
        let mut ctx = DenyContext::default_for_test();
        ctx.user_profiles.push(r"D:\Profiles\Ələkbər".to_string());
        ctx.user_profiles.push(r"D:\Profiles\Müller".to_string());

        let blocked = [
            r"D:\Profiles\ƏLƏKBƏR",
            r"D:\Profiles\ələkbər\Documents\secret.pdf",
            r"D:\Profiles\ƏLƏKBƏR\Documents\secret.pdf",
            r"D:\Profiles\MÜLLER",
            r"D:\Profiles\MÜLLER\Desktop\notes.txt",
            r"D:\Profiles\müller\AppData\Local\DiskSaver\journal.db",
        ];
        for path in blocked {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_some(),
                "expected non-ASCII case-variant path '{path}' to be blocked"
            );
        }

        let allowed = [
            r"D:\Profiles\ƏLƏKBƏR\AppData\Local\Temp\cache.tmp",
            r"D:\Profiles\MÜLLER\AppData\Local\Temp\cache.tmp",
        ];
        for path in allowed {
            assert!(
                is_denied_path(Path::new(path), &ctx).is_none(),
                "expected non-ASCII temp path '{path}' to be allowed"
            );
        }
    }

    #[test]
    fn is_under_root_component_contract() {
        assert!(is_under_root(
            Path::new(r"C:\Windows\System32"),
            Path::new(r"C:\Windows\System32")
        ));
        assert!(is_under_root(
            Path::new(r"C:\Windows\System32\drivers"),
            Path::new(r"C:\Windows\System32")
        ));
        assert!(!is_under_root(
            Path::new(r"C:\Windows\System32Cache"),
            Path::new(r"C:\Windows\System32")
        ));
        assert!(!is_under_root(
            Path::new(r"C:\Windows\Temp"),
            Path::new(r"C:\Windows\System32")
        ));
    }
}
