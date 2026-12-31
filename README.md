<p align="center"><img src="docs/images/banner.png" alt="Security Check for HA: checks your Home Assistant security, fixes what it can, and scans integrations for known holes" width="100%"></p>

# Security Check for HA — a security check-up for Home Assistant

[![HACS: custom](https://img.shields.io/badge/HACS-custom-41BDF5.svg)](https://hacs.xyz/docs/faq/custom_repositories)
[![Validate](https://github.com/darenshaw/security-check-ha/actions/workflows/validate.yml/badge.svg)](https://github.com/darenshaw/security-check-ha/actions/workflows/validate.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

When you add it, it asks **"Do you want me to check your security?"**. Then it
shows every check with a green tick or a red cross, a **Fix** button next to
anything it can repair, and plain step-by-step instructions for everything else.

Everything runs on your own Home Assistant. There's no account and no cloud
service. The only things it looks up online are public vulnerability
databases, and it never sends them anything about your setup.

Nothing changes unless you press a button.

<p align="center"><img src="docs/images/tabs-1-overview.png" alt="Overview tab: score gauge, tools and one card per area" width="80%"></p>

## What you get

- **Over 20 checks in four areas**: accounts and logins, remote access and network,
  updates and add-ons, and backups and config. Each area gets its own % gauge.
- **One-press fixes** where it's safe: revoke abandoned access tokens, encrypt
  backups, turn add-on protection back on, and create a recovery key.
- **Updates one at a time**: each waiting update, device firmware included, has
  its own **Upgrade** and **Ignore** button. Ignoring needs a reason, such as a
  known bug, and a newer version asks again. Holding one back because it would
  break something doesn't lower your score; any other reason still counts. Each
  one shows whether skipping it is low, medium or high risk, and why.
- **Walkthroughs that fit your setup.** During setup you say how you reach Home
  Assistant from outside: home only, Nabu Casa, Homeway, a VPN, router port
  forwarding or a reverse proxy. The router steps change to match. Port
  forwarding gets a full guide, including a CGNAT warning for Starlink and 4G/5G.
- **Vulnerability scan**: checks published security advisories for your Home
  Assistant Core, frontend, OS and Supervisor versions, the Python libraries
  your custom integrations install (from OSV.dev), and custom integrations
  that were pulled from HACS, archived, deleted or abandoned.
- **Ignore, or accept, one finding at a time**, with a reason and a note. "Doesn't
  affect my setup" counts as passed (shown with a grey tick). Any other reason
  stays red but stops alerting. An update to the integration or library brings
  it back as new.
- **Recovery key** for lockouts: a one-time key that unbans every address, or
  turns off two-factor login for one account, from a page on your home network.
- **Banned IP list** with Unban for each address or all of them at once, with
  no restart needed.
- **Lockdown**: switch off all remote access for 1, 6 or 24 hours if you think
  you're under attack. It comes back on by itself.
- **Phone alerts** when a check turns red, an address gets banned, or there's a
  burst of wrong logins.
- **New router detection**: on a router it hasn't seen before, the router checks
  ask to be ticked again. Each router keeps its own ticks, which is handy in a
  caravan or motorhome.
- **Activity log**: bans, wrong logins, lockdowns, fixes, alerts and router
  changes, kept for 28 days, even after a ban is cleared.

## The four tabs

| Overview | Checks | Activity | Help |
|---|---|---|---|
| Score, tools and a gauge per area. Tap an area to jump to it. | The full list with ticks, crosses, Fix buttons and steps. | Bans, ignored findings with their notes, and the 28-day log. | What each check looks at and why it matters. |

<p align="center">
<img src="docs/images/tabs-2-checks.png" alt="Checks tab" width="49%">
<img src="docs/images/tabs-3-activity.png" alt="Activity tab" width="49%">
</p>

## What it checks

| Area | Check | Fix |
|---|---|---|
| Accounts | Two-factor login on every account | Walkthrough |
| Accounts | Long-lived access tokens unused for 90+ days | **One-press revoke** |
| Accounts | IP ban on, with a sensible attempt limit | Walkthrough |
| Accounts | Recovery key exists for lockouts | **One-press create** |
| Accounts | No password-less logins (trusted_networks bypass) | Walkthrough |
| Accounts | Only people who need it are admins | Walkthrough |
| Remote access | Router and remote access set up safely for *your* method | Router walkthrough + confirm |
| Remote access | Internet address uses HTTPS | Walkthrough |
| Remote access | Trusted proxies, CORS and framing not wide open | Walkthrough |
| Remote access | Public IPv6 address blocked by the router | Walkthrough + confirm |
| Remote access | No private files open without a login (`www` and similar) | Walkthrough |
| Remote access | Smart gadgets on their own network | Walkthrough + confirm |
| Remote access | Two-factor login on linked cloud accounts | Walkthrough + confirm |
| Updates | Core, OS, Supervisor, add-ons, HACS and devices up to date | **Upgrade or ignore each one** (backup first where supported) |
| Updates | Device updates switched off, set to manual or skipped | Walkthrough, or ignore with a reason |
| Updates | Published advisories for your Home Assistant versions | Update |
| Updates | Known holes in custom integration libraries | Update, or ignore with a reason |
| Updates | Custom integration projects removed, archived or abandoned | Replace, or ignore with a reason |
| Add-ons | Protection mode on | **One-press fix** |
| Add-ons | No add-on ports open on your network | Walkthrough |
| System | Supervisor reports supported and healthy | Walkthrough |
| System | Custom integrations reviewed | Confirm |
| Backups | Automatic, recent and stored off the machine | Walkthrough |
| Backups | Encrypted in every location | **One-press fix** |
| Config | No plain-text passwords in YAML | Walkthrough |
| Config | allowlist_external_dirs not too broad | Walkthrough |

Checks run 30 seconds after start-up, every 6 hours, about a minute after an update
appears or is installed, and whenever you press **Run checks**.

## Install

**HACS (recommended)**

1. HACS > ⋮ > Custom repositories > add `https://github.com/darenshaw/security-check-ha`, type **Integration**.
2. Install **Security Check for HA**, then restart Home Assistant.
3. Settings > Devices & services > Add integration > **Security Check for HA**.

**Manual**: copy `custom_components/security_checker` into `/config/custom_components/`,
restart, then add the integration as above.

Requires Home Assistant **2026.12** or newer. The add-on, IPv6 and system health
checks need Home Assistant OS or Supervised. On other installs they show as
"not available here".

## Where you see it

- **Security Check** in the sidebar (admins only).
- **Settings > Repairs**: critical and high failures appear there too, with a Fix button.
  Waiting updates can be ignored there, with a reason.
- Entities: a **Security score** sensor and one problem `binary_sensor` per check,
  for your own automations and dashboards.

## Recovery key

Create one from the Overview tab and save it in your password manager. It's
shown once, only a salted hash is stored, and it works once.

If you're locked out, open `http://<your-HA-address>/recover` **from another
device on your home network**. A banned device is blocked by Home Assistant
before any page loads. With the key you can unban every address and/or turn off
two-factor login for one account.

Safety rails:
- It works from your local network only, by default.
- A wrong key counts as a failed login, so IP ban applies.
- There's a 2-second delay after each wrong attempt.
- Keys are 160-bit and random.
- You get a notification whenever the key is used.
- The key itself is never logged.

## Lockdown

Pick 1, 6 or 24 hours after a clear warning. Lockdown stops every running
remote access add-on (Homeway, Cloudflare Tunnel, Nginx Proxy Manager, NGINX
SSL proxy, Tailscale, ZeroTier, WireGuard, ngrok) and disconnects Home
Assistant Cloud remote.

When the time is up, they start again automatically, even after a restart. To
finish early, press **End lockdown** from home. Logging in at home, your
automations and the recovery page keep working. Router port forwards can't be
switched off from Home Assistant.

## Phone alerts

Under the integration's **Configure**, pick your phone (the Home Assistant
app). You'll get a notification when a check turns red, an address is banned,
or there are 10 or more wrong logins in 10 minutes. Checks that were already
red when you turned alerts on don't alert. Use **Send test** on the Overview
tab to make sure it works.

## Limits

- The vulnerability scan finds **known, published** problems only. It can't
  read code for new ones.
- Router settings can't be read from Home Assistant. The router checks are a
  guided walkthrough that you confirm, and they ask again after 6 months or on
  a new router.

## Licence

MIT, see [LICENSE](LICENSE). Changes are listed in the [changelog](CHANGELOG.md).
Report problems [here](https://github.com/darenshaw/security-check-ha/issues).
