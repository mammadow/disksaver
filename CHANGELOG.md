# Changelog

All notable changes to DiskSaver are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.1] - 2026-12-24

### Changed

- Updated the libraries DiskSaver is built with, among them the window toolkit, SQLite, and `zstd`.

### Fixed

- Files that Windows compressed (`compact /exe`, CompactOS, or "Compress Folder" on the Optimize tab)
  show their real size in scans without administrator rights. They were listed as 0 bytes. They also
  have the `WOF` mark now, and compression skips them.
- With administrator rights, small or nearly empty NTFS drives use the fast `$MFT` scan. The check
  after the scan counted space that Windows only reserves, rejected the correct result, and scanned
  the folders one by one instead.
- A sample of a video no longer replaces the sample of another video with the same name in a
  different folder. Opening the first sample could show the wrong video.
- Long file names in the Explore map end in "…". Both ends used to be cut off.
- An empty list on the Cleanup tab says why it is empty.
- Nothing is cut off or covered any more in a window of the smallest or the default width:
  - Overview: the drive cards continue on the next line. They used to push the "Find Space" and
    "Explore →" buttons out of the window. Long titles in "Find Space" wrap, so that the buttons
    after them stay visible.
  - Explore: "Extensions Breakdown" and "Biggest Removable" fit in their cards.
  - Insights, Overview, and History: long descriptions no longer run under the buttons next to them.
  - Videos: the "Originals" choices stay together on one line.
  - History: the runs and the items of a run take two lines each when there is little room.
  - The running jobs at the top of the window no longer cover the name of the scanned folder.
  - Collapsed sidebar: the buttons for administrator rights, the theme, and the keyboard shortcuts
    are at the bottom again and no longer cover each other.
- History shows the items of a run as soon as they are loaded. It could say "Showing 0 items" until
  the mouse moved. While they load, it now says so, and an error while reading them is reported.
- History shows a different short ID for every run. Runs of the same weeks all had the same one. The
  full ID is in the tooltip.
- Badges on the Optimize tab no longer cover the buttons next to them in a small window. The buttons
  move to their own line when there is not enough room, for example "Enable" in the "Windows
  Reserved Storage" row.
- The "Source Folder" and "Target Parent Dir" fields on the Optimize tab are wide enough to read and
  type a path. They were only a few pixels wide.

## [0.2.0] - 2026-12-23

This version fixes several ways to lose data and closes gaps around the administrator helper.
Everyone on 0.1.0 should update.

### Added

- All four programs have an icon and version details in Explorer, Task Manager, and the
  administrator prompt. The tray agent shows the DiskSaver icon.
- Release archives come with a signed record of the GitHub build that made them. Check it with
  `gh attestation verify`.

### Changed

- Stopping an elevated scan or cleanup, or closing the window that started it, now stops the
  administrator helper too.
- Pressing `Ctrl+C` twice exits at once with code 130.
- `disksaver-tray --budget` refuses units other than GiB (`50TB` used to mean 50 GiB).
- Error messages include the explanation from Windows.

### Fixed

Data safety:

- Cleanup never deletes files that belong to OneDrive or another cloud provider, also when they are
  fully downloaded, because that would delete the cloud copy too.
- Desktop, Documents, Pictures, Music, Videos, and Windows folders stay protected when they were
  moved to another place or when a path is written in an unusual form.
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

- Looking up a path with non-ASCII letters (for example `C:\şəkil`) could crash the app.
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

- The Explore tab shows the treemap and the folder tree. Its top bar used to fill the whole
  page, and so did error messages.
- A failed background task in the desktop app reports an error; its tab no longer stays busy.
  Closing the window waits briefly for file operations to stop cleanly.
- The tray icon comes back after Explorer restarts, only one tray agent runs at a time, and its
  menu stays responsive while folders are measured.

### Security

- Updated `serde_json` and `url` to versions without known vulnerabilities. Crafted JSON could crash
  a program that read it.
- The CLI and the desktop app talk only to a helper pipe created by an elevated process.
- Cleanup tools are never looked up through empty or relative `PATH` entries.
- A cleanup tool that is stopped takes the processes it started with it.
- The release workflow passes tag names as data and pins the publishing action.

## [0.1.0] - 2026-11-25

First public release: `$MFT` and Win32 scanners, reclaim ledger, safe cleanup with audit journal,
storage optimizers, insights, video compressor, desktop app, elevated helper, and tray agent.

[Unreleased]: https://github.com/mammadow/disksaver/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/mammadow/disksaver/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/mammadow/disksaver/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mammadow/disksaver/releases/tag/v0.1.0
