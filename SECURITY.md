# Security Policy

## Supported Versions

Only the [latest release](https://github.com/mammadow/disksaver/releases/latest) gets security fixes.

## Reporting a Vulnerability

If you discover a security vulnerability in DiskSaver—especially around:
- Elevated helper IPC (`dsk-helper.exe`) named-pipe ACLs or client verification,
- `install-dir` DACL hardening or path-traversal / TOCTOU checks,
- Safe cleanup (`DenyContext`, File ID pinning, canonical path containment, or Recycle Bin veto handling),

please **do not** open a public issue with exploit details. Instead, report it privately through [GitHub Security Advisories](https://github.com/mammadow/disksaver/security/advisories/new).

## Security Architecture & Boundaries

- **100% Offline Execution:** DiskSaver makes zero outbound network calls and collects zero telemetry.
- **Immutable Safety Deny List (`DenyContext`):** Hardcoded, non-overridable checks block operations targeting Windows system roots, protected program directories, drive roots, volume metadata folders, and personal user libraries (`Desktop`, `Documents`, `Pictures`, `Music`, `Videos`) both under the profile and at their current Known Folder location (e.g. redirected to OneDrive or another drive). Paths are normalized before matching, so device-namespace (`\\.\`, `\\?\`), alternate-data-stream (`name::$INDEX_ALLOCATION`), trailing-dot/space and relative spellings cannot sidestep a rule; `\\?\GLOBALROOT` object-manager paths are refused outright.
- **Cloud Files Are Never Deleted:** Cleanup skips dehydrated placeholders (recall/offline attributes) and any file carrying a Cloud Files or OneDrive reparse tag, because deleting even a fully hydrated synced file also removes the cloud copy.
- **Handle-Based Anti-TOCTOU Deletion:** Targeted cleanup files are opened with `FILE_FLAG_OPEN_REPARSE_POINT`, verified via `GetFinalPathNameByHandleW` containment and `GetFileInformationByHandleEx(FileIdInfo)` inode pinning, and deleted via `FileDispositionInfoEx`.
- **Changes During Long Operations:** Moving a folder to another drive compares the original with the state recorded before copying, after it has been moved out of reach of other programs. If anything was saved meanwhile, the move is rolled back. Duplicate removal re-checks both files right before the copy goes to the Recycle Bin.
- **Intent-Only Elevated Helper:** `dsk-helper.exe` accepts only clients whose executable sits in its own directory, over hardened named pipes. Clients in turn talk only to a pipe owned by Administrators or SYSTEM, so another program running as the same user cannot pose as the helper. The helper accepts structured intents rather than arbitrary paths or command lines, never launches `PATH`-resolved external tools, and impersonates the caller when writing the SQLite journal. If the client disconnects mid-request (cancel, crash, closed window) the helper stops the scan or cleanup at its next checkpoint instead of continuing elevated work unattended.
- **Portable Release Integrity:** Pre-built release archives are unsigned portable binaries; always verify downloads against the published `SHA256SUMS.txt` before running. From 0.2.0 on, each archive also has a signed build record: `gh attestation verify <archive> --repo mammadow/disksaver` confirms that the release workflow in this repository built it.
