//! Win32 runtime preconditions engine: processes, servicing, battery, and file locks.

use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustc_hash::FxHashSet;
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_MULTI_SZ, REG_VALUE_TYPE, RegOpenKeyExW,
    RegQueryValueExW,
};
use windows::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
    RmStartSession,
};
use windows::core::{PCWSTR, PWSTR};

use crate::clean::{CleanPlan, RuleMethod, SkippedRule};
use crate::error::Result;
use crate::win::util::{HandleGuard, RegKeyGuard, to_wide, win32_err};

/// RAII guard for Restart Manager sessions.
struct RmSessionGuard(u32);

impl Drop for RmSessionGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = RmEndSession(self.0);
            }
        }
    }
}

/// Snapshot of system preconditions probed before executing a cleanup plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemPreconditions {
    pub elevated: bool,
    pub running_processes: FxHashSet<String>,
    pub servicing_reason: Option<String>,
    pub battery_pct: Option<u8>,
    pub on_ac_power: bool,
}

/// Enumerates all currently running processes into a set of lowercased executable names.
pub fn running_processes() -> Result<FxHashSet<String>> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|e| win32_err("CreateToolhelp32Snapshot", e.code().0 as u32))?;
    let _guard = HandleGuard(snapshot);

    let mut entry = PROCESSENTRY32W {
        dwSize: core::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    let mut procs = FxHashSet::default();

    if unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok() {
        loop {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            if len > 0 {
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase();
                procs.insert(name);
            }

            if unsafe { Process32NextW(snapshot, &mut entry) }.is_err() {
                break;
            }
        }
    }

    Ok(procs)
}

/// Parses raw bytes of a `REG_MULTI_SZ` value, returning true if non-zero UTF-16 characters exist.
pub fn has_pending_file_renames(bytes: &[u8]) -> bool {
    if bytes.len() <= 2 {
        return false;
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .any(|&[b0, b1]| u16::from_ne_bytes([b0, b1]) != 0)
}

/// Checks whether Windows servicing, installers, or reboot-pending operations are busy.
pub fn servicing_busy(running: &FxHashSet<String>) -> Option<String> {
    // 1. Process check
    if running.contains("tiworker.exe") {
        return Some("tiworker.exe is running".to_string());
    }
    if running.contains("trustedinstaller.exe") {
        return Some("trustedinstaller.exe is running".to_string());
    }

    // 2. HKLM Component Based Servicing RebootPending
    let cbs_key_w = to_wide(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    );
    let mut hkey = HKEY::default();
    let res = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(cbs_key_w.as_ptr()),
            None,
            KEY_READ,
            &mut hkey,
        )
    };
    if res == ERROR_SUCCESS {
        let _guard = RegKeyGuard(hkey);
        return Some("CBS RebootPending".to_string());
    }

    // 3. HKLM WindowsUpdate Auto Update RebootRequired
    let wu_key_w = to_wide(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    );
    let mut hkey = HKEY::default();
    let res = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(wu_key_w.as_ptr()),
            None,
            KEY_READ,
            &mut hkey,
        )
    };
    if res == ERROR_SUCCESS {
        let _guard = RegKeyGuard(hkey);
        return Some("Windows Update RebootRequired".to_string());
    }

    // 4. HKLM Session Manager PendingFileRenameOperations
    let sm_key_w = to_wide(r"SYSTEM\CurrentControlSet\Control\Session Manager");
    let mut hkey = HKEY::default();
    let res = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sm_key_w.as_ptr()),
            None,
            KEY_READ,
            &mut hkey,
        )
    };
    if res == ERROR_SUCCESS {
        let _guard = RegKeyGuard(hkey);
        let val_name_w = to_wide("PendingFileRenameOperations");
        let mut val_type = REG_VALUE_TYPE(0);
        let mut size = 0u32;
        let q_res = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(val_name_w.as_ptr()),
                None,
                Some(&mut val_type),
                None,
                Some(&mut size),
            )
        };
        if q_res == ERROR_SUCCESS && size > 2 && val_type == REG_MULTI_SZ {
            let mut buf = vec![0u8; size as usize];
            let q2_res = unsafe {
                RegQueryValueExW(
                    hkey,
                    PCWSTR(val_name_w.as_ptr()),
                    None,
                    Some(&mut val_type),
                    Some(buf.as_mut_ptr()),
                    Some(&mut size),
                )
            };
            if q2_res == ERROR_SUCCESS && has_pending_file_renames(&buf[..size as usize]) {
                return Some("PendingFileRenameOperations".to_string());
            }
        }
    }

    None
}

/// Queries current power status returning `(on_ac_power, battery_pct_if_present)`.
///
/// Desktop systems without batteries cleanly map to `(true, None)`.
pub fn power_status() -> (bool, Option<u8>) {
    let mut sps = SYSTEM_POWER_STATUS::default();
    let ok = unsafe { GetSystemPowerStatus(&mut sps) };
    if ok.is_err() {
        return (true, None);
    }

    // BatteryFlag: bit 7 (128) = no system battery, 255 = unknown status
    // BatteryLifePercent: 255 = status unknown
    let no_battery = (sps.BatteryFlag & 128 != 0) || sps.BatteryLifePercent == 255;
    let on_ac = sps.ACLineStatus == 1 || sps.ACLineStatus == 255 || no_battery;
    let battery_pct = if no_battery {
        None
    } else {
        Some(sps.BatteryLifePercent)
    };

    (on_ac, battery_pct)
}

/// Files probed when a whole directory is checked for locks.
const MAX_LOCK_PROBE_FILES: usize = 2_000;

/// The files whose open handles stand for "`path` is in use": the file itself, or up to
/// [`MAX_LOCK_PROBE_FILES`] files below a directory (links are not followed).
fn lock_probe_files(path: &Path) -> Vec<PathBuf> {
    if !path.is_dir() {
        return vec![path.to_path_buf()];
    }
    let mut files = Vec::new();
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                files.push(entry.path());
                if files.len() >= MAX_LOCK_PROBE_FILES {
                    return files;
                }
            }
        }
    }
    files
}

/// Identifies processes holding locks on a file, or on files inside a directory.
///
/// The Restart Manager only accepts files (a registered directory never reports anyone), so a
/// directory is probed through the files it contains. A directory with more than
/// [`MAX_LOCK_PROBE_FILES`] files is sampled: an empty result is a hint, not a guarantee.
pub fn find_locking_processes(path: &Path) -> Vec<String> {
    let probe = lock_probe_files(path);
    if probe.is_empty() {
        return Vec::new();
    }
    let mut session_handle = 0u32;
    let mut session_key = [0u16; CCH_RM_SESSION_KEY as usize + 1];

    let start_res =
        unsafe { RmStartSession(&mut session_handle, None, PWSTR(session_key.as_mut_ptr())) };
    if start_res != ERROR_SUCCESS {
        return Vec::new();
    }
    let _session_guard = RmSessionGuard(session_handle);

    let wide: Vec<Vec<u16>> = probe
        .iter()
        .map(|p| p.as_os_str().encode_wide().chain([0]).collect())
        .collect();
    let files: Vec<PCWSTR> = wide.iter().map(|w| PCWSTR(w.as_ptr())).collect();

    let reg_res = unsafe { RmRegisterResources(session_handle, Some(&files), None, None) };
    if reg_res != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut n_needed = 0u32;
    let mut n_proc_info = 0u32;
    let mut reboot_reasons = 0u32;
    let mut proc_info: Vec<RM_PROCESS_INFO> = Vec::new();

    // Call RmGetList in a loop to handle ERROR_MORE_DATA
    for _ in 0..4 {
        let ptr = (!proc_info.is_empty()).then(|| proc_info.as_mut_ptr());

        let res = unsafe {
            RmGetList(
                session_handle,
                &mut n_needed,
                &mut n_proc_info,
                ptr,
                &mut reboot_reasons,
            )
        };

        if res == ERROR_SUCCESS {
            break;
        } else if res == ERROR_MORE_DATA {
            proc_info.resize_with(n_needed as usize, RM_PROCESS_INFO::default);
            n_proc_info = n_needed;
        } else {
            return Vec::new();
        }
    }

    let mut lock_names = Vec::new();
    let mut seen = FxHashSet::default();

    for proc in proc_info.iter().take(n_proc_info as usize) {
        let len = proc
            .strAppName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(proc.strAppName.len());
        if len > 0 {
            let app_name = String::from_utf16_lossy(&proc.strAppName[..len]);
            let pid = proc.Process.dwProcessId;
            let formatted = if pid != 0 {
                format!("{app_name} (PID {pid})")
            } else {
                app_name
            };
            if seen.insert(formatted.clone()) {
                lock_names.push(formatted);
            }
        }
    }

    lock_names
}

/// Probes the full system preconditions.
///
/// If the process list cannot be read, `running_processes` stays empty and
/// [`apply_preconditions`] treats every rule that depends on it as blocked.
pub fn probe_preconditions() -> SystemPreconditions {
    let elevated = crate::win::is_elevated();
    let running_proc_set = running_processes().unwrap_or_default();
    let servicing = servicing_busy(&running_proc_set);
    let (on_ac, bat_pct) = power_status();

    SystemPreconditions {
        elevated,
        running_processes: running_proc_set,
        servicing_reason: servicing,
        battery_pct: bat_pct,
        on_ac_power: on_ac,
    }
}

/// Applies runtime preconditions against a cleanup plan, moving ineligible rules to `plan.skipped`.
pub fn apply_preconditions(plan: &mut CleanPlan, pre: &SystemPreconditions, force_battery: bool) {
    let old_rules = std::mem::take(&mut plan.rules);
    let mut kept_rules = Vec::with_capacity(old_rules.len());

    for rule in old_rules {
        // 1. Elevation check
        if rule.requires_admin && !pre.elevated {
            plan.skipped.push(SkippedRule {
                rule_id: rule.rule_id,
                name: rule.name,
                reason: "requires elevation".to_string(),
            });
            continue;
        }

        // 2. Process check. At least this process is always running, so an empty list means the
        //    probe failed: skip rather than clean files an app may have open.
        let needs_process_list = !rule.preconditions.process_not_running.is_empty()
            || rule.preconditions.check_servicing;
        if needs_process_list && pre.running_processes.is_empty() {
            plan.skipped.push(SkippedRule {
                rule_id: rule.rule_id,
                name: rule.name,
                reason: "could not list running programs".to_string(),
            });
            continue;
        }
        let mut blocked_proc = None;
        for p in &rule.preconditions.process_not_running {
            let p_lower = p.to_lowercase();
            if pre.running_processes.contains(&p_lower) {
                blocked_proc = Some(p.clone());
                break;
            }
        }
        if let Some(p) = blocked_proc {
            plan.skipped.push(SkippedRule {
                rule_id: rule.rule_id,
                name: rule.name,
                reason: format!("process running: {p}"),
            });
            continue;
        }

        // 3. Servicing check
        if let (true, Some(reason)) = (rule.preconditions.check_servicing, &pre.servicing_reason) {
            plan.skipped.push(SkippedRule {
                rule_id: rule.rule_id,
                name: rule.name,
                reason: format!("Windows servicing / reboot pending: {reason}"),
            });
            continue;
        }

        // 4. Battery check
        let low_battery =
            !force_battery && !pre.on_ac_power && matches!(pre.battery_pct, Some(pct) if pct < 30);

        let is_heavy = matches!(
            rule.method,
            RuleMethod::OsHandler { .. } | RuleMethod::Command { .. }
        ) || rule.est_bytes > 100 * 1024 * 1024;

        if low_battery && is_heavy {
            plan.skipped.push(SkippedRule {
                rule_id: rule.rule_id,
                name: rule.name,
                reason: "on low battery (<30%)".to_string(),
            });
            continue;
        }

        kept_rules.push(rule);
    }

    plan.total_est_bytes = kept_rules
        .iter()
        .map(|r| r.os_handler_bytes.unwrap_or(r.est_bytes))
        .sum();
    plan.rules = kept_rules;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clean::PlannedRule;
    use crate::clean::rules::{PreconditionRule, RuleTier};
    use crate::scan::ScanMethod;

    #[test]
    fn enumerates_current_process() {
        let procs = running_processes().expect("must enumerate processes");
        assert!(!procs.is_empty(), "process list should not be empty");

        let current_exe = std::env::current_exe().expect("must get current exe path");
        let exe_name = current_exe
            .file_name()
            .and_then(|n| n.to_str())
            .expect("must get exe file name")
            .to_lowercase();

        assert!(
            procs.contains(&exe_name),
            "running_processes must include current test binary '{exe_name}', got: {procs:?}"
        );
    }

    #[test]
    fn power_status_does_not_fail() {
        let (on_ac, battery_pct) = power_status();
        // Smoke check: on AC or battery present, no panic or invalid state
        if let Some(pct) = battery_pct {
            assert!(pct <= 100, "battery percent must be <= 100, got {pct}");
        }
        let _ = on_ac;
    }

    #[test]
    fn pending_file_rename_operations_parser() {
        // Empty bytes
        assert!(!has_pending_file_renames(&[]));
        // Only 2 null bytes (\0)
        assert!(!has_pending_file_renames(&[0, 0]));
        // Double null (\0\0) in UTF-16
        assert!(!has_pending_file_renames(&[0, 0, 0, 0]));

        // Valid non-empty REG_MULTI_SZ: "C:\\foo\0\0"
        let sample: Vec<u16> = "C:\\foo"
            .encode_utf16()
            .chain(core::iter::once(0))
            .chain(core::iter::once(0))
            .collect();
        let bytes: Vec<u8> = sample.iter().flat_map(|&u| u.to_ne_bytes()).collect();
        assert!(has_pending_file_renames(&bytes));
    }

    #[test]
    fn find_locking_processes_smoke() {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let closed_file = temp_dir.path().join("unlocked.txt");
        std::fs::write(&closed_file, b"unlocked").expect("write file");

        // Closed file should have 0 locking processes
        let lockers = find_locking_processes(&closed_file);
        assert!(
            lockers.is_empty(),
            "expected 0 lockers on closed file, got {lockers:?}"
        );

        // NamedTempFile keeps an open handle, so Restart Manager should detect current test runner locking it
        let open_temp = tempfile::NamedTempFile::new().expect("temp file");
        let open_lockers = find_locking_processes(open_temp.path());
        assert!(
            open_lockers
                .iter()
                .any(|l| l.to_lowercase().contains("dsk_core")),
            "expected current test process to lock open temp file, got {open_lockers:?}"
        );
    }

    #[test]
    fn find_locking_processes_sees_open_files_inside_a_directory() {
        let dir = tempfile::tempdir().expect("temp dir");
        let nested = dir.path().join("a").join("b");
        std::fs::create_dir_all(&nested).expect("nested dirs");
        let held = nested.join("held.bin");
        std::fs::write(&held, b"x").expect("write");
        assert!(find_locking_processes(dir.path()).is_empty());

        let _open = std::fs::File::open(&held).expect("open");
        let lockers = find_locking_processes(dir.path());
        assert!(
            lockers
                .iter()
                .any(|l| l.to_lowercase().contains("dsk_core")),
            "expected the test process to be reported, got {lockers:?}"
        );
    }

    #[test]
    fn apply_preconditions_filters_elevation_process_servicing_and_battery() {
        let mut running = FxHashSet::default();
        running.insert("chrome.exe".to_string());

        let pre = SystemPreconditions {
            elevated: false,
            running_processes: running,
            servicing_reason: Some("CBS RebootPending".to_string()),
            battery_pct: Some(20),
            on_ac_power: false,
        };

        let mut plan = CleanPlan {
            version: 1,
            scanned_path: r"C:\".to_string(),
            volume_root: r"C:\".to_string(),
            scan_method: ScanMethod::Mft,
            total_est_bytes: 500 * 1024 * 1024,
            rules: vec![
                // Rule 1: Requires admin (should fail elevation)
                PlannedRule {
                    rule_id: "rule.admin".into(),
                    name: "Admin Rule".into(),
                    category: "sys".into(),
                    tier: RuleTier::Safe,
                    regenerable: true,
                    requires_admin: true,
                    method: RuleMethod::DeleteContents,
                    preconditions: PreconditionRule::default(),
                    explain: "test".into(),
                    est_bytes: 10 * 1024 * 1024,
                    item_count: 1,
                    roots: vec![],
                    os_handler_bytes: None,
                    estimate: Default::default(),
                },
                // Rule 2: Requires chrome not running (should fail process)
                PlannedRule {
                    rule_id: "rule.chrome".into(),
                    name: "Chrome Rule".into(),
                    category: "browsers".into(),
                    tier: RuleTier::Safe,
                    regenerable: true,
                    requires_admin: false,
                    method: RuleMethod::DeleteContents,
                    preconditions: PreconditionRule {
                        process_not_running: vec!["chrome.exe".into()],
                        check_servicing: false,
                        exclude_names: vec![],
                    },
                    explain: "test".into(),
                    est_bytes: 20 * 1024 * 1024,
                    item_count: 1,
                    roots: vec![],
                    os_handler_bytes: None,
                    estimate: Default::default(),
                },
                // Rule 3: Checks servicing (should fail servicing)
                PlannedRule {
                    rule_id: "rule.servicing".into(),
                    name: "Servicing Rule".into(),
                    category: "sys".into(),
                    tier: RuleTier::Safe,
                    regenerable: true,
                    requires_admin: false,
                    method: RuleMethod::DeleteContents,
                    preconditions: PreconditionRule {
                        process_not_running: vec![],
                        check_servicing: true,
                        exclude_names: vec![],
                    },
                    explain: "test".into(),
                    est_bytes: 30 * 1024 * 1024,
                    item_count: 1,
                    roots: vec![],
                    os_handler_bytes: None,
                    estimate: Default::default(),
                },
                // Rule 4: Heavy rule on battery (OsHandler or est_bytes > 100MB, should fail battery)
                PlannedRule {
                    rule_id: "rule.battery".into(),
                    name: "Battery Heavy Rule".into(),
                    category: "sys".into(),
                    tier: RuleTier::Safe,
                    regenerable: true,
                    requires_admin: false,
                    method: RuleMethod::OsHandler {
                        handler_key: "test_handler".into(),
                    },
                    preconditions: PreconditionRule::default(),
                    explain: "test".into(),
                    est_bytes: 0,
                    item_count: 0,
                    roots: vec![],
                    os_handler_bytes: Some(150 * 1024 * 1024),
                    estimate: Default::default(),
                },
                // Rule 5: Safe light rule that should pass!
                PlannedRule {
                    rule_id: "rule.pass".into(),
                    name: "Passing Rule".into(),
                    category: "apps".into(),
                    tier: RuleTier::Safe,
                    regenerable: true,
                    requires_admin: false,
                    method: RuleMethod::DeleteContents,
                    preconditions: PreconditionRule::default(),
                    explain: "test".into(),
                    est_bytes: 5 * 1024 * 1024,
                    item_count: 1,
                    roots: vec![],
                    os_handler_bytes: None,
                    estimate: Default::default(),
                },
            ],
            skipped: vec![],
        };

        apply_preconditions(&mut plan, &pre, false);

        assert_eq!(plan.rules.len(), 1);
        assert_eq!(plan.rules[0].rule_id, "rule.pass");
        assert_eq!(plan.total_est_bytes, 5 * 1024 * 1024);

        assert_eq!(plan.skipped.len(), 4);
        let skip_admin = plan
            .skipped
            .iter()
            .find(|s| s.rule_id == "rule.admin")
            .unwrap();
        assert_eq!(skip_admin.reason, "requires elevation");

        let skip_proc = plan
            .skipped
            .iter()
            .find(|s| s.rule_id == "rule.chrome")
            .unwrap();
        assert_eq!(skip_proc.reason, "process running: chrome.exe");

        let skip_serv = plan
            .skipped
            .iter()
            .find(|s| s.rule_id == "rule.servicing")
            .unwrap();
        assert_eq!(
            skip_serv.reason,
            "Windows servicing / reboot pending: CBS RebootPending"
        );

        let skip_bat = plan
            .skipped
            .iter()
            .find(|s| s.rule_id == "rule.battery")
            .unwrap();
        assert_eq!(skip_bat.reason, "on low battery (<30%)");

        // Test force_battery = true
        let mut plan2 = CleanPlan {
            version: 1,
            scanned_path: r"C:\".to_string(),
            volume_root: r"C:\".to_string(),
            scan_method: ScanMethod::Mft,
            total_est_bytes: 150 * 1024 * 1024,
            rules: vec![PlannedRule {
                rule_id: "rule.battery".into(),
                name: "Battery Heavy Rule".into(),
                category: "sys".into(),
                tier: RuleTier::Safe,
                regenerable: true,
                requires_admin: false,
                method: RuleMethod::OsHandler {
                    handler_key: "test_handler".into(),
                },
                preconditions: PreconditionRule::default(),
                explain: "test".into(),
                est_bytes: 0,
                item_count: 0,
                roots: vec![],
                os_handler_bytes: Some(150 * 1024 * 1024),
                estimate: Default::default(),
            }],
            skipped: vec![],
        };
        apply_preconditions(&mut plan2, &pre, true);
        assert_eq!(plan2.rules.len(), 1);
        assert_eq!(plan2.rules[0].rule_id, "rule.battery");
        assert_eq!(plan2.total_est_bytes, 150 * 1024 * 1024);
        assert!(plan2.skipped.is_empty());
    }

    #[test]
    fn unknown_process_list_blocks_rules_that_depend_on_it() {
        let rule = |id: &str, procs: Vec<String>| PlannedRule {
            rule_id: id.into(),
            name: id.into(),
            category: "apps".into(),
            tier: RuleTier::Safe,
            regenerable: true,
            requires_admin: false,
            method: RuleMethod::DeleteContents,
            preconditions: PreconditionRule {
                process_not_running: procs,
                check_servicing: false,
                exclude_names: vec![],
            },
            explain: "test".into(),
            est_bytes: 1,
            item_count: 1,
            roots: vec![],
            os_handler_bytes: None,
            estimate: Default::default(),
        };
        let mut plan = CleanPlan {
            version: 1,
            scanned_path: r"C:\".to_string(),
            volume_root: r"C:\".to_string(),
            scan_method: ScanMethod::Dir,
            total_est_bytes: 2,
            rules: vec![
                rule("needs.chrome.closed", vec!["chrome.exe".into()]),
                rule("independent", vec![]),
            ],
            skipped: vec![],
        };
        let pre = SystemPreconditions {
            elevated: false,
            running_processes: FxHashSet::default(),
            servicing_reason: None,
            battery_pct: None,
            on_ac_power: true,
        };
        apply_preconditions(&mut plan, &pre, false);
        assert_eq!(plan.rules.len(), 1);
        assert_eq!(plan.rules[0].rule_id, "independent");
        assert_eq!(plan.skipped[0].reason, "could not list running programs");
    }

    #[test]
    fn probe_preconditions_smoke() {
        let pre = probe_preconditions();
        // Running processes should contain current exe
        assert!(!pre.running_processes.is_empty());
    }
}
