<div align="center">

<img src="assets/logo.png" width="96" alt="DiskSaver icon">

# DiskSaver

**See what fills your Windows drives, and get the space back without losing anything you need.**

[![CI](https://github.com/mammadow/disksaver/actions/workflows/ci.yml/badge.svg)](https://github.com/mammadow/disksaver/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mammadow/disksaver)](https://github.com/mammadow/disksaver/releases/latest)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20x64-0078D6.svg)](#install)
[![Rust](https://img.shields.io/badge/rust-1.95%2B-orange.svg)](#build-from-source)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

[Download](https://github.com/mammadow/disksaver/releases/latest) · [First steps](#first-steps) · [Commands](#commands) · [Safety](#safety) · [Changelog](CHANGELOG.md)

</div>

![DiskSaver showing a folder as a treemap next to its folder tree](assets/screenshot-explore.png)

DiskSaver is a desktop app, a command-line tool, and a small tray agent for Windows 10 and 11. It
works offline, collects nothing, and is written in Rust.

## What it does

- **Scans fast and counts correctly.** Reads the NTFS file table directly when run as
  administrator, or walks folders in parallel without it. Hard links, compressed files, sparse
  files, and cloud placeholders are counted by the space they really use.
- **Shows where space can come from.** One ranked list covers caches, old build output, leftover app
  data, duplicates, installers, games, AI models, and Windows settings such as hibernation. Every
  byte is counted once, so the total is what you can expect to get back.
- **Cleans safely.** Rules are marked Safe, Review, or Advanced. You can preview every cleanup, and
  each deletion is written to a local journal.
- **Shrinks what you keep.** Compacts WSL and Docker disks, applies Windows transparent
  compression, turns duplicates into links, and moves folders to another drive.
- **Re-encodes large videos.** Uses your own `ffmpeg` to convert to AV1 or HEVC, and replaces an
  original only after checking the length, streams, size, and picture quality of the result.
- **Keeps watch.** The tray agent (under 20 MiB of memory) warns about low space and fast-growing
  folders, and can run the safe cleanup on a schedule.

## Install

1. Download `disksaver-v<version>-windows-x86_64.zip` from the
   [latest release](https://github.com/mammadow/disksaver/releases/latest).
2. Extract it to a folder you like and start `disksaver-gui.exe`.

The programs are not code-signed, so Windows SmartScreen can show a warning the first time. To check
a download, compare its hash with `SHA256SUMS.txt`, or let the
[GitHub CLI](https://cli.github.com/) confirm that GitHub built it from this repository (0.2.0 and
later):

```powershell
Get-FileHash .\disksaver-v0.2.0-windows-x86_64.zip -Algorithm SHA256
gh attestation verify .\disksaver-v0.2.0-windows-x86_64.zip --repo mammadow/disksaver
```

Some features need administrator rights. To use them from a normal window (`--use-helper`), or on a
PC with several users, install into `%ProgramFiles%\DiskSaver`, where only administrators can change
the programs. Run this from an administrator prompt:

```powershell
.\disksaver.exe install-dir --dry-run
.\disksaver.exe install-dir
```

## First steps

In the app, pick a drive on the **Overview** tab and scan it. **Explore** shows the folders and the
treemap, **Cleanup** lists what can go, and **Optimize**, **Insights**, and **Videos** cover the
rest. **History** shows everything DiskSaver has removed.

The same from a terminal:

```powershell
disksaver scan C:\ --stats            # what uses the space
disksaver reclaim C:\ --dry-run       # what you could get back
disksaver clean --tier safe --dry-run # preview the safe cleanup
disksaver clean --tier safe --yes     # run it
```

The app can also open a folder or a tab directly: `disksaver-gui.exe D:\Projects --tab explore`.

## Commands

`disksaver <command> --help` lists every option. Most commands also print JSON with `--json`.

| Command | Purpose | Example |
|---|---|---|
| `scan` | Show the largest folders and files | `disksaver scan C:\ --method auto --stats` |
| `reclaim` | List everything you could get back, largest first | `disksaver reclaim C:\ --dry-run` |
| `hunt` | Find large removable items and folders with very many files | `disksaver hunt C:\ --many --top 30` |
| `plan` | Write a cleanup plan to a file | `disksaver plan C:\ --tier safe --out plan.json` |
| `clean` | Preview (`--dry-run`) or run (`--yes`) a cleanup | `disksaver clean --plan plan.json --dry-run` |
| `sweep` | Remove old Cargo and Next.js build output | `disksaver sweep D:\Projects --keep-days 14 --dry-run` |
| `optimize` | Shrink virtual disks, compress, tune Windows, free cloud files, move folders | `disksaver optimize tunables --advise` |
| `dupes` | Find duplicates and recycle, link, or clone them | `disksaver dupes D:\ --min-bytes 16777216 --dry-run` |
| `insights` | Look at projects, AI models, games, leftovers, and unused files | `disksaver insights C:\ --section all` |
| `videos` | Find large videos and re-encode them | `disksaver videos D:\Videos --min-size 200MiB` |
| `growth` | Show which folders grew in the last day or week | `disksaver growth --window 24h` |
| `history` | Show what was cleaned and recycled | `disksaver history --limit 20` |
| `uninstall` | Start an app's own uninstaller | `disksaver uninstall "App Name"` |
| `move-library` | Move a Windows folder such as Videos or Downloads | `disksaver move-library videos D:\Videos` |
| `install-dir` | Install into Program Files with protected permissions | `disksaver install-dir --dry-run` |

### Tray agent

```powershell
# One low-space check, printed as JSON
disksaver-tray --check-once --json

# Add or remove a weekly safe cleanup for your account
disksaver-tray --schedule-clean --volume C:\ --time 03:00
disksaver-tray --unschedule-clean

# Keep at least 25 GiB free on the system drive (safe cleanup, at most daily, on AC power)
disksaver-tray --budget 25
disksaver-tray --budget off
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Scan, I/O, database, or runtime execution error |
| `2` | CLI usage error, insufficient privileges for `--method mft`, or safety refusal gate (`clean` without `--yes` / `--dry-run`) |
| `130` | Cancelled via `Ctrl+C` (press once to stop gracefully after the current item; press again to force-exit immediately) |

## Safety

- **Protected places.** Cleanup never touches Windows folders, drive roots, your profile folder, or
  Desktop, Documents, Pictures, Music, and Videos, also when they were moved to OneDrive or another
  drive. No option turns this off. The one exception is a video you chose to re-encode: its original
  goes to the Recycle Bin or a folder you pick.
- **The file checked is the file deleted.** DiskSaver opens each file, confirms its identity and
  real location, and deletes it through that same handle, so a swapped file or link is not followed.
- **Cloud files are left alone.** Deleting a synced file would delete the cloud copy too.
- **The Recycle Bin is guarded.** If Windows cannot put an item into the Recycle Bin, the operation
  stops and the item stays where it is.
- **Little runs as administrator.** `dsk-helper.exe` starts only when needed, accepts a fixed set of
  requests, and stops when the app that started it goes away.
- **Everything stays on your PC.** No network connections and no telemetry. Snapshots and the journal
  are in `%LOCALAPPDATA%\DiskSaver`; tray settings are in `%APPDATA%\DiskSaver`.

[SECURITY.md](SECURITY.md) has the details and explains how to report a problem.

## How it works

<details>
<summary><b>Scanning</b></summary>

- `--method mft` parses the NTFS Master File Table from raw volume reads (needs administrator
  rights). `--method dir` lists folders in parallel with `GetFileInformationByHandleEx`, tuned for
  SSDs or hard disks. `--method auto` picks between them.
- Administrator scans of a whole NTFS drive are saved as `.dsi` snapshots (`zstd`, with a `blake3`
  checksum). The next scan applies only the changes from the NTFS USN journal, and falls back to a
  full scan when the journal is not complete.
- Junctions, symlinks, and cloud placeholders are detected and never followed or downloaded.

</details>

<details>
<summary><b>Reclaim ledger</b></summary>

- Opportunities are grouped as *Invisible* (compression, disk compaction, links), *Sizing*
  (hibernation, page file, CompactOS), *Regenerable* (caches, old build output), *Leftover* (orphaned
  app data, duplicates, installers), and *Decision* (apps, games, models, recordings).
- Estimates are corrected over time with the free space measured before and after real cleanups.

</details>

<details>
<summary><b>Cleanup and optimization</b></summary>

- Files are opened with `FILE_FLAG_OPEN_REPARSE_POINT`, pinned by file ID, checked with
  `GetFinalPathNameByHandleW`, and deleted with `FileDispositionInfoEx`.
- Built-in rules are TOML files in [crates/dsk-core/rules](crates/dsk-core/rules). The official
  Windows cleanup handlers (`IEmptyVolumeCache`) are used as well.
- Duplicates are matched with BLAKE3 and can be recycled, hard-linked, or cloned (ReFS).
- Transparent compression samples files first to estimate the savings, and `--undo` reverses it.
- Moving a folder leaves a junction behind and rolls back if files change meanwhile.

</details>

<details>
<summary><b>Workspace</b></summary>

| Crate | Binary / Output | Description |
|---|---|---|
| `dsk-core` | `lib` | NTFS `$MFT` parser, parallel Win32 scanner, SoA index, `.dsi` + USN cache, reclaim ledger, hunt, safe cleanup engine, optimizers, insights, video compressor, and Win32/COM wrappers |
| `dsk-cli` | `disksaver.exe` | 15-subcommand CLI with human and `--json` reporting |
| `dsk-gui` | `disksaver-gui.exe` | `eframe` + `wgpu` desktop GUI with 7 tabs, custom vector UI kit, cushion treemap, and virtualized filesystem tree (`#![forbid(unsafe_code)]`) |
| `dsk-helper` | `dsk-helper.exe` | On-demand elevated IPC helper over ACL-hardened Windows named pipes (`#![forbid(unsafe_code)]`) |
| `dsk-tray` | `disksaver-tray.exe` | Windowless `< 20 MiB` system-tray monitor and scheduler (`#![forbid(unsafe_code)]`) |
| `dsk-fixture` | `dsk-fixture.exe` | Synthetic NTFS fixture generator for MFT-vs-Win32 equivalence testing (`#![forbid(unsafe_code)]`) |

</details>

## Performance

Measured on Windows 11 with an NVMe SSD, release build:

- **Full System Drive Directory Scan (`1.78M` files, `318K` folders):** `3.77 s` (~`464,000 files/sec`)
- **Index Memory Footprint:** `109.3 B / file` heap (`92.7 B / node`), `228.2 B / file` peak working set
- **1,000,000-Node Cushion Treemap Layout & GPU Mesh:** `850.7 µs` (`4,000` capped visual tiles, single batched mesh)
- **System Tray Agent Footprint:** `< 20 MiB` peak working set (`disksaver-tray.exe --check-once --json`)

## Build from source

You need Windows 10 or 11 (x64), [Rust 1.95 or newer](https://rustup.rs/), and the Visual Studio C++
Build Tools with the Windows SDK.

```powershell
cargo build --release --workspace --locked
```

The programs are written to `target\release`. To make the same archive as a release, in
`target\dist`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package-release.ps1
```

## Contributing

Bug reports and ideas are welcome in [Issues](https://github.com/mammadow/disksaver/issues). See
[CONTRIBUTING.md](CONTRIBUTING.md) for how to build and test, and [SECURITY.md](SECURITY.md) for
security problems.

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option.
