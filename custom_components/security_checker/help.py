"""Plain-language help for every check, shown on the Help tab."""

from __future__ import annotations

AREAS = {
    "Accounts and logins": "Who can log in, how, and what happens when someone guesses passwords.",
    "Remote access and network": "How Home Assistant is reached from outside, and what your router lets in.",
    "Updates and add-ons": "Known security holes in Home Assistant, add-ons and custom integrations.",
    "Backups and config": "Getting your setup back after a disaster, and keeping secrets out of config files.",
}

# check id -> (what it checks, why it matters)
HELP: dict[str, tuple[str, str]] = {
    "mfa": (
        "Whether every user account has an authenticator app code on top of the password. An account that only works on your home network can be accepted with a reason; one that works from anywhere can't.",
        "A stolen or guessed password alone can't get in. This is the single biggest protection for a home that's reachable from outside.",
    ),
    "admins": (
        "How many accounts are administrators.",
        "Admins can change everything, install code and read every password. Fewer admins means fewer accounts worth attacking.",
    ),
    "tokens": (
        "Long-lived access tokens (used by apps and scripts): ones unused for 90 days, and ones that belong to an admin or are used from outside your home.",
        "Tokens never expire and skip two-factor login. A forgotten one sitting in an old script or app is a key under the doormat.",
    ),
    "login_ban": (
        "That IP ban is on and blocks an address after a few wrong passwords.",
        "Without it, anyone can try passwords forever. With it, guessing stops after 5 tries.",
    ),
    "recovery_key": (
        "Whether you've made a one-time recovery key.",
        "If you ban yourself or lose your 2FA phone, the key (used at home) unbans everyone or turns 2FA off for one account.",
    ),
    "trusted_networks": (
        "Login methods that let people in without a password.",
        "A trusted network that skips the login is fine for one wall tablet, but dangerous if it covers your whole network or a proxy.",
    ),
    "remote_access": (
        "Your router settings: no port forwards to Home Assistant, UPnP off, admin password changed, firmware updated.",
        "The router is the front door. A forgotten port forward exposes Home Assistant to the whole internet, even if you use Homeway or Nabu Casa.",
    ),
    "external_url": (
        "That Home Assistant's internet address uses https.",
        "Plain http sends your password across the internet unencrypted.",
    ),
    "http_hardening": (
        "Web server settings: trusted proxies, CORS and framing.",
        "Settings that are too open let other websites or fake proxies pretend to be you.",
    ),
    "ipv6": (
        "Whether this machine has a public IPv6 address, and that your router's IPv6 firewall blocks incoming connections.",
        "With IPv6, every device can have its own internet address. Port forwarding rules don't protect it; only the router's firewall does.",
    ),
    "iot_network": (
        "Whether cheap Wi-Fi gadgets (plugs, cameras, TVs) are on a separate guest or IoT network.",
        "Cheap gadgets rarely get security updates. On their own network, a hacked plug can't reach your laptop or Home Assistant directly.",
    ),
    "cloud_accounts": (
        "Two-factor login on the cloud accounts Home Assistant uses (Homeway, OneDrive, Google, Tuya and so on).",
        "Anyone who gets into one of these accounts can often control your devices or read your backups without touching Home Assistant.",
    ),
    "updates": (
        "Updates waiting for Home Assistant, the operating system, add-ons, HACS and your devices. Each one has its own Upgrade and Ignore button.",
        "Most security fixes arrive as updates. Staying current closes holes before they are widely used.",
    ),
    "device_updates": (
        "Update sensors that are switched off, automatic update switches that are off, and updates someone pressed Skip on. It also lists devices that can't say whether they're up to date.",
        "Home Assistant only tells you about updates it's allowed to see. A device with updates switched off can sit with a known hole for years and still look fine.",
    ),
    "addon_protection": (
        "That every add-on runs with protection mode on.",
        "Protection mode keeps an add-on in its box. Without it, a bad or buggy add-on can control the whole machine.",
    ),
    "addon_ports": (
        "Add-ons that open their own ports on your network, or share Home Assistant's network.",
        "Each open port is another way in that skips Home Assistant's login. Most add-ons work fine through the sidebar instead.",
    ),
    "supervisor_health": (
        "Whether the Supervisor says the system is supported and healthy.",
        "Unsupported or unhealthy systems may stop getting updates, including security fixes.",
    ),
    "ha_advisories": (
        "Published security advisories for your exact versions of Home Assistant Core, the frontend, the OS and the Supervisor (from OSV.dev and GitHub).",
        "These are real, documented holes. If one matches your version, updating is the fix.",
    ),
    "library_vulns": (
        "Known security holes (from OSV.dev) in the Python libraries your custom integrations install.",
        "Custom integrations bring their own libraries, which Home Assistant doesn't update for you. You can ignore a finding that doesn't apply to your setup; it alerts again after an update.",
    ),
    "integration_health": (
        "Whether each custom integration's project was removed from HACS, archived, deleted or abandoned.",
        "Removed projects sometimes contained malware; abandoned ones never get security fixes.",
    ),
    "custom_code": (
        "The list of custom integrations you've installed.",
        "Custom code runs with full access to Home Assistant. Fewer, well-known, maintained integrations means less risk.",
    ),
    "backups_automatic": (
        "That automatic backups run and are stored somewhere other than this machine.",
        "If the disk dies or the box is stolen, a backup on the same box goes with it.",
    ),
    "backups_encrypted": (
        "That every backup location is encrypted.",
        "Backups contain every password and token in your setup. Unencrypted copies in the cloud or on a USB stick can be read by anyone who gets them.",
    ),
    "plaintext_secrets": (
        "Passwords, tokens, keys and camera logins written straight into YAML files, ESPHome included, instead of secrets.yaml. It also spots well-known keys, such as GitHub, Google and OpenAI ones, in scripts and JSON files by how they look.",
        "Config files get shared, copied into Git and pasted into forums. secrets.yaml keeps the sensitive parts in one place.",
    ),
    "exposed_files": (
        "Files in folders Home Assistant hands out without a login, such as www: backups, databases, logs, keys, config files and camera pictures. It also checks that your main config folder isn't open.",
        "A backup or passwords file in one of these folders can be opened by anyone who can reach your Home Assistant and guesses its name.",
    ),
    "allowlist_dirs": (
        "Which folders integrations are allowed to read and send.",
        "Allowing / or /config lets an integration read your secrets and backups.",
    ),
}
