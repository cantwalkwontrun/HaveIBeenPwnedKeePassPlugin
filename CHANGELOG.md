---
lang: en-GB
---

# Changelog
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.12.0] - 2026-12-14

### Fixed
- Reject partial range responses and invalid response encodings without clearing existing breach information.
- Skip registered Unicode placeholders and explain skipped manual checks. Use KeePass-managed dialogs that follow Fluent Theme and close on lock.

### Changed
- Resolve whole-field KeePass password references by UUID, including chains. Skip unsupported or changed references and preserve their previous breach information.
- Reuse recent HIBP ranges during a bulk scan. Queue automatic checks one at a time and combine list refreshes.
- Add **Cancel scan** and **Resume automatic checks**. Cancel outstanding requests when the active database closes, locks or changes.
- Exclude Recycle Bin entries and subgroups by default, with an explicit option to include them in checks and affected-account results.
- Identify the checked entry and group in local single-entry notifications, and distinguish main-scan breach counts from the final number of flagged accounts.
- Explain entry timestamp requirements and merge-direction effects when synchronising breach tags and counts between databases.

## [0.11.0] - 2026-11-13
### Added
- Display accounts with recorded breached-password results in KeePass's native entry list after bulk checks.
- Add a menu action to reopen those results without contacting HIBP. Preserve native entry ownership, password masking and database locking behaviour.
- Explain that skipped entries can retain previous results and that a password match does not prove an account breach.

## [0.10.1] - 2026-11-13
### Fixed
- Discard obsolete asynchronous results and editor/history-copy checks; marshal automatic entry events to the UI context.
- Preserve breach information after request failures and reject malformed or oversized responses.
- Correct breach counts, progress, UTC dates, dirty-state timing and status cleanup.
- Retain automatic checks queued during bulk scans, synchronise menu copies and report repeated manual failures.

### Changed
- Keep HTTP/TLS policy local to each client, clear temporary password-byte buffers and refresh theme details after metadata changes.
- Fork releases provide a DLL and SHA-256 checksum; update notifications remain disabled and updates are manual.

## [0.10.0] - 2025-11-19
### Changed
 - When checking for passwords, inherited 'pwned-ignore' tags are now honored (group tags)

## [0.9.0] - 2025-03-04
### Changed
 - When checking for passwords, empty passwords now get skipped

## [0.8.0] - 2024-04-21
### Added
 - Added support for TLS 1.3

### Changed
 - Improved the reproducibility of the release build
 - The debug symbols of the release builds are now embedded (Embedded Portable PDB)

## [0.7.1] - 2021-11-04
### Fixed
 - The current selection could be lost if the entry list was refreshed after performing a HIBP search

## [0.7.0] - 2021-03-09
### Added
 - Added a new option to enable date changes for the password entries when any breach information gets added or removed

## [0.6.0] - 2020-07-12
### Added
 - Added a new option to enable a good news (no breach) message, when an entry is manually checked ('check current password')
 - When a password entry has the tag 'pwned-ignore', it will be ignored on all automatic checks (Can be toggled via context menu)

## [0.5.0] - 2020-04-26
### Added
 - New status indicator and counts in the status bar while checking the whole database for pwned passwords

## [0.4.0] - 2020-03-05
### Changed
 - Enhanced privacy by supporting the new [pwned passwords padding](https://www.troyhunt.com/enhancing-pwned-passwords-privacy-with-padding/) by [Troy Hunt], [Junade Ali] and [Matt Weir]

## [0.3.1] - 2020-01-10
### Changed
 - If there are connection problems with the HIBP API, the automatic check when changing an entry is disabled
 - Improved response handling for breach count to make it more cross-platform compatible

### Fixed
 - Added a message for connectivity issues with the HIBP API

## [0.3.0] - 2019-10-23
### Added
 - Option for skipping expired entries (enabled by default)

## [0.2.0] - 2019-01-29
### Added
 - Added .NET requirements to Readme 
 - Publish a release on GitHub

### Changed
 - Improved handling of "has database been modified" (only indicate it if there is really any change)
 - Removed dependency on System.ValueTuple (target .NET 4.7.2)

## [0.1.0] - Initial release
### Added
 - Search againgst the Pwned Passwords service of [HIBP](https://haveibeenpwned.com) with the [k-Anonymity model](https://blog.cloudflare.com/validating-leaked-passwords-with-k-anonymity/)
 - Search the whole database against HIBP Pnwed Passwords
 - Search current selected entry against HIBP Pwned Passwords
 - Check HIBP Pnwed Passwords service when an entry gets modified (optional)
 - Big thanks to [Troy Hunt] and [Junade Ali] who make this possible!

[0.12.0]: https://github.com/cantwalkwontrun/HaveIBeenPwnedKeePassPlugin/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/cantwalkwontrun/HaveIBeenPwnedKeePassPlugin/releases/tag/v0.11.0
[0.10.0]: https://github.com/kapsiR/HaveIBeenPwnedKeePassPlugin/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/kapsiR/HaveIBeenPwnedKeePassPlugin/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/kapsiR/HaveIBeenPwnedKeePassPlugin/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/kapsiR/HaveIBeenPwnedKeePassPlugin/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/kapsiR/HaveIBeenPwnedKeePassPlugin/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/kapsiR/HaveIBeenPwnedKeePassPlugin/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/kapsiR/HaveIBeenPwnedKeePassPlugin/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/kapsiR/HaveIBeenPwnedKeePassPlugin/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/kapsiR/HaveIBeenPwnedKeePassPlugin/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/kapsiR/HaveIBeenPwnedKeePassPlugin/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/kapsiR/HaveIBeenPwnedKeePassPlugin/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/kapsiR/HaveIBeenPwnedKeePassPlugin/releases/tag/v0.1.0

[Troy Hunt]: https://www.troyhunt.com
[Junade Ali]: https://icyapril.com
[Matt Weir]: https://reusablesec.blogspot.com/
