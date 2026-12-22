# Changelog

All notable changes to DiskSaver are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

Data safety:

- Moving a folder to another drive (`optimize relocate`) no longer loses files saved while the
  copy was running. The original is compared again once no program can write to it, and the move is
  rolled back if anything changed. `undo-relocate` has the same protection.
- The "folder is in use" check never found anything, because Windows only answers it for files. It
  now looks at the files inside the folder.
- Removing duplicates checks both files again right before the copy goes to the Recycle Bin.
- Steam Workshop content counts as orphaned only when no Steam library has a manifest for the
  game. Unreadable manifests and libraries on other drives used to be missed.
- The NuGet rule clears only the HTTP cache, as described, and leaves restored packages alone.
- Cleanup rules and `sweep` that need certain programs to be closed are skipped when the list of
  running programs cannot be read.
- A video that cannot take its original's name puts the original back.

Crashes and wrong results:

- Looking up a path with non-ASCII letters (for example `C:\əlnur`) could crash the app.
- `optimize vhdx` compacts a virtual disk before making it sparse; Windows refuses the other order.
- ReFS duplicate cloning works for files over 4 GiB and keeps timestamps and attributes.
- Cold-app detection recognizes programs in the Windows run history (BAM, UserAssist) by folder and
  ignores blank history entries, so apps in daily use are no longer listed as unused.
- Shadow-copy storage sizes are read from the format current Windows versions print, also with
  translated labels.
- The Downloads analysis follows a moved Downloads folder.
- Folders that could be read only in part are counted as skipped.
- `videos --json` prints JSON in every case, and a video named together with its folder is handled
  once.
- Uninstallers that need administrator rights start with the usual Windows prompt.

App and tray:

- A failed background task in the desktop app reports an error; its tab no longer stays busy.
  Closing the window waits briefly for file operations to stop cleanly.
- The tray icon comes back after Explorer restarts, only one tray agent runs at a time, and its
  menu stays responsive while folders are measured.
- `disksaver-tray --budget` refuses units other than GiB (`50TB` used to mean 50 GiB).

### Security

- The CLI and the desktop app talk only to a helper pipe created by an elevated process.
- Cleanup tools are never looked up through empty or relative `PATH` entries.
- A cleanup tool that is stopped takes the processes it started with it.
- The release workflow passes tag names as data and pins the publishing action.

## [0.1.0] - 2026-11-25

First public release: `$MFT` and Win32 scanners, reclaim ledger, safe cleanup with audit journal,
storage optimizers, insights, video compressor, desktop app, elevated helper, and tray agent.

[Unreleased]: https://github.com/mammadow/disksaver/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/mammadow/disksaver/releases/tag/v0.1.0
