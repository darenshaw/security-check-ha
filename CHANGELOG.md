# Changelog

## 1.2.1 — 2027-01-01

### Added
- Ignore an update, with a reason, straight from its notice in Settings > Repairs.
  The notice also shows how risky each one is to skip.

### Fixed
- The "Updates are waiting" notice stayed for up to 6 hours after an update was
  installed outside the Security Check page. Checks now run again about a minute
  after an update appears, is installed or is skipped.
- Ignoring something while a check was already running could leave its notice showing.
- Other notices now link to the Security Check page, where their buttons are.

## 1.2.0 — 2026-12-29

### Added
- Well-known keys (GitHub, Google, Amazon, OpenAI, Anthropic, Slack, Stripe,
  Telegram, Discord, Home Assistant and private keys) are found by how they look,
  whatever they're called, in YAML, scripts, JSON and text files. Only the file and
  line are shown, never the key, and nothing is sent anywhere.
- Old YAML copies, such as `lights.yaml.bak`, are checked for passwords too.
- Long-lived tokens in use that belong to an admin, or are used from outside your
  home, are listed with a risk label.

### Changed
- Passwords, keys and tokens can be ignored one by one with a reason. "Revoke
  unused tokens" keeps the ones you've ignored.

### Fixed
- Tokens could be called abandoned when they were still in use, because Home
  Assistant only records token use from 2026.12 on. A token with no recorded use is
  now only called abandoned after being watched for 90 days.
- Updates from the built-in Marketplace are rated medium risk to skip, not low, and
  links open the Marketplace.

## 1.1.0 — 2026-12-29

### Added
- New check: device updates that are switched off, set to manual, or skipped in
  Home Assistant, each with a low, medium or high risk label. It also lists
  devices that can't say whether they're up to date.
- New check: private files that open without a login. It looks through `www` and
  any other folder Home Assistant hands out, for backups, databases, logs, keys,
  config files and camera pictures, and warns if the whole config folder is open.

### Changed
- Accounts without two-factor login are listed one by one with a risk label. One
  that only works on your home network can be accepted with a reason, and comes back
  if it becomes an admin, works from anywhere, or the wrong-password block is off.
  An account that can log in from anywhere can't be ignored.
- Each waiting update has its own **Upgrade** and **Ignore** button, replacing
  "Install updates", which installed everything at once.
- Ignoring an update needs a reason. A newer version asks again.
- Ignoring an update because it has a known bug, or would break something, leaves
  it out of the score. Any other reason still counts.
- Each update shows whether skipping it is low, medium or high risk, and why.
- Updates are installed one after another. If one fails, the error shows next to it.
- Repairs notices list the findings you haven't ignored.

### Fixed
- Weekly and custom-day backups no longer fail after 3 days. The limit now follows
  your schedule.
- Going offline no longer makes old alerts repeat or Repairs notices disappear.
- The password check now finds names like `wifi_password` and `bot_token`, logins
  inside addresses, authorization headers and ESPHome keys, in every config folder.
- Add-ons that share Home Assistant's network are now listed under add-on ports,
  and each one can be ignored with a reason.
- The recovery page no longer treats visitors arriving through Home Assistant
  Cloud, or a remote access add-on, as being on your home network.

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
