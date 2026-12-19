# Changelog

## 1.0.0 — 2026-12-19

First public release, as **Security Check for HA** (it was called Security
Checker while it was being built). The internal ID is still `security_checker`,
so an existing install keeps its settings, ignores and recovery key.

### Changed
- New name, icon and banner.

## 0.7.1 — 2026-12-19

### Added
- Ignoring a finding with the reason **"Doesn't affect my setup"** now counts as
  passed and shows a grey tick. Other reasons keep it red.
- Starlink note in the router walkthrough.

## 0.7.0 — 2026-12-19

### Added
- Four tabs: **Overview** (score, tool tiles and a gauge per area), **Checks**,
  **Activity** and **Help**.
- 28-day activity log: bans, unbans, wrong logins, bursts, lockdowns, recovery
  page use, router changes, alerts, fixes and ignores. Recovery keys are never
  logged.
- Ignored findings listed on the Activity tab with their reason, note and date.
- New router detection. A router that hasn't been seen before resets the router
  checks, and each router keeps its own ticks.

## 0.5.1 — 2026-12-19

### Added
- Ignore asks for a reason and an optional note.

## 0.5.0 — 2026-12-19

### Added
- Ignore one vulnerability finding at a time. Ignored findings send no alerts
  or Repairs notices, and an update brings them back as new.

## 0.4.0 — 2026-12-19

### Added
- Vulnerability scan: Home Assistant advisories, custom integration libraries
  (OSV.dev), and removed, archived or abandoned custom integration projects.
- Phone alerts for checks turning red, bans and bursts of wrong logins.

## 0.3.0 — 2026-12-19

### Added
- Lockdown: switch off remote access for 1, 6 or 24 hours, with automatic
  restore.

## 0.2.0 — 2026-12-19

### Added
- Banned IP list with Unban for each address and Unban all.
- Short recovery page address, `/recover`.

## 0.1.0 — 2026-12-19

- First version: security checks with ticks and crosses, Fix buttons, router
  walkthroughs for each remote access method, and a one-time recovery key.
