"""Step-by-step walkthroughs shown next to checks that need the user's hands."""

from __future__ import annotations

from .const import (
    REMOTE_HOMEWAY,
    REMOTE_NABU_CASA,
    REMOTE_NONE,
    REMOTE_PROXY,
    REMOTE_ROUTER,
    REMOTE_VPN,
)

MFA = [
    "Install an authenticator app on your phone (Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden or Authy).",
    "In Home Assistant, click your name at the bottom of the sidebar, then open the Security tab.",
    "Under Multi-factor authentication modules, press Enable next to Authenticator app.",
    "Scan the QR code with the app, type in the 6-digit code it shows and press Submit.",
    "Stay logged in. Open a private browser window and log in again to prove the code works before you close anything.",
    "Log in as every other person with an account and repeat. Then create a recovery key on the Security panel, in case a phone is lost.",
    "For a wall panel or shared screen, two-factor login can be a nuisance. Under Settings > People > Users, make the account local network only and not an admin, give it a long password, then press Ignore and say why.",
]

TOKENS = [
    "Work out what each token is for. The name is what you typed when you made it.",
    "Not sure, or don't need it? Log in as that user, click your name at the bottom of the sidebar, open the Security tab and delete it under Long-lived access tokens.",
    "If an app only needs to see or control a few things, make it a separate user that isn't an admin and create the token there.",
    "If a token may have been copied or shared, delete it and make a new one.",
    "Still need it as it is? Press Ignore and say what it's for.",
]

LOGIN_BAN = [
    "Open Settings > System > Network and find the HTTP server section.",
    "Turn on IP ban, and set Login attempts threshold to 5.",
    "If you use Homeway, a reverse proxy or another add-on that forwards logins, make sure its address is listed in Trusted proxies, or a few bad logins could ban the add-on itself.",
    "Save. Home Assistant restarts, then asks you to confirm the new settings within 5 minutes. Confirm once you can log in, or it puts the old settings back.",
    "Create a recovery key on this panel so you can unban yourself if you are ever locked out.",
]

BACKUP_PASSWORD = [
    "Open Settings > System > Backups and press Configure backup settings.",
    "Under Encryption key, download the emergency kit and store it in your password manager. Without it, encrypted backups cannot be restored.",
    "Then come back here and press Fix to turn on encryption for every backup location.",
]

AUTO_BACKUPS = [
    "Open Settings > System > Backups and press Configure backup settings.",
    "Turn on automatic backups, daily, and keep at least 3 copies.",
    "Tick at least one location that is not this machine (Home Assistant Cloud, OneDrive, Google Drive, a NAS share or a USB drive), so a dead disk does not take your backups with it.",
    "Download the emergency kit and keep it in your password manager.",
]

SSH = [
    "Open Settings > Add-ons > Terminal & SSH (or Advanced SSH & Web Terminal) > Configuration.",
    "Remove the password and paste your public SSH key into Authorized keys instead.",
    "If you only use the terminal inside Home Assistant, clear the port under Network so SSH is not reachable on your network at all.",
    "Never forward port 22 on your router.",
    "Save and restart the add-on.",
]

ADDON_PORTS = [
    "Open each add-on listed above under Settings > Add-ons > (add-on) > Configuration > Network.",
    "If you only use the add-on from inside Home Assistant, clear the port box so it is only reachable through Home Assistant.",
    "Add-ons that share Home Assistant's network have no port box to clear. Many need it to find devices. If you need the add-on, press Ignore and say why.",
    "Uninstall add-ons you no longer use.",
]

TRUSTED_NETWORKS = [
    "Open configuration.yaml and find the homeassistant: auth_providers: section.",
    "Remove the trusted_networks provider, or at least remove allow_bypass_login: true and narrow trusted_networks to single device addresses.",
    "Keep the homeassistant provider first in the list so normal logins still work.",
    "Check the configuration under Developer tools > YAML, then restart.",
]

ALLOWLIST = [
    "Open configuration.yaml and find homeassistant: allowlist_external_dirs.",
    "Replace broad folders such as / or /config with only the folders integrations really need, for example /media. Files in /config/www can be opened without a login, so avoid it for camera pictures.",
    "Check the configuration under Developer tools > YAML, then restart.",
]

HTTP_PROXY = [
    "Open Settings > System > Network > HTTP server.",
    "Under Trusted proxies, remove 0.0.0.0/0 or ::/0 and list only the real address of your proxy (for example 172.30.33.0/24 for an add-on, or 127.0.0.1).",
    "Remove * from CORS allowed origins.",
    "Save and confirm the new settings within 5 minutes once you can still log in.",
]

EXTERNAL_URL_HTTPS = [
    "Open Settings > System > Network.",
    "Set the Home Assistant URL (Internet) to an https:// address. With Nabu Casa or Homeway, use the address they give you.",
    "If you forward a port on your router, set up a certificate first (see the router walkthrough on this panel). Never expose plain http:// to the internet.",
]

EXPOSED_FILES = [
    "Anything in the www folder can be opened at /local/ without a login. Only keep things there that you'd be happy for a stranger to see.",
    "Move each private file out of www using File editor or the Samba share. Pictures and videos can go in /media, which needs a login.",
    "If something still needs the file, update the card or automation that uses it.",
    "If a file held a password, token or key, change that password too. Moving the file doesn't undo it being seen.",
    "If your whole config folder is open, find the integration that opened it and remove it, then restart Home Assistant.",
    "If a file is meant to be public, press Ignore and say why.",
]

PLAINTEXT_SECRETS = [
    "Open secrets.yaml in your config folder (create it if it does not exist).",
    "Move each password, token or API key shown above into it, for example: wifi_password: MySecret",
    "In the original file, replace the value with !secret wifi_password",
    "Check the configuration under Developer tools > YAML, then restart.",
    "ESPHome has its own secrets.yaml in the esphome folder, so put ESPHome passwords there.",
    "If the login is part of an address, move the whole address into secrets.yaml.",
    "If a key was ever shared or put online, moving it isn't enough. Make a new one on the maker's site and delete the old one.",
    "Delete old copies such as .yaml.bak files once you don't need them, as they hold the same passwords.",
    "Some files must hold their own key, such as a Google service account file. If so, press Ignore and say why.",
    "If the config is in Git, make sure secrets.yaml is in .gitignore.",
]

SUPERVISOR = [
    "Open Settings > System > Repairs and look at the items Home Assistant itself raised.",
    "Unsupported or unhealthy systems stop receiving some security updates. Follow the linked Home Assistant help for each reason.",
]

CUSTOM_COMPONENTS = [
    "Open HACS (or the custom_components folder) and look at each item listed above.",
    "Remove anything you no longer use. Custom code runs with full access to Home Assistant.",
    "Prefer integrations with many users, recent updates and an open GitHub repository.",
]

USERS = [
    "Open Settings > People > Users (turn on Advanced mode in your profile if you cannot see it).",
    "Give family members and wall tablets ordinary user accounts, not Administrator.",
    "Tick Can only log in from the local network for accounts that never need remote access, such as wall tablets.",
    "Deactivate accounts that are no longer used.",
]

ROUTER_BASICS = [
    "Log in to your router. The address is usually printed on its sticker, for example 192.168.1.1 or 192.168.0.1.",
    "Change the router admin password from the one on the sticker, and turn off remote management of the router from the internet.",
    "Update the router firmware. Most routers have this under Advanced > System or Firmware.",
]

ROUTER_NO_FORWARD = [
    "Find the port forwarding page. It is often called Port Forwarding, Virtual Servers, NAT or Applications & Gaming (BT Hub: Advanced settings > Firewall > Port forwarding; Sky: Advanced > Security > Services; Virgin Hub: Advanced settings > Security > Port forwarding).",
    "Delete any rule that points at your Home Assistant address, especially ports 8123, 443, 80, 22, 1883 and 445. Your remote access service does not need them.",
    "Turn off UPnP (often under Advanced > UPnP). It lets devices open ports without asking.",
    "If your router shows an IPv6 firewall, make sure inbound IPv6 is blocked, or allowed only for replies to outgoing traffic.",
    "Starlink router: there is no port forwarding, UPnP or admin password page to check (Starlink uses CGNAT and is managed through the Starlink app). Just make sure your Starlink account has a strong password and two-factor login.",
]

ROUTER_FORWARD = [
    "Ask yourself first whether you really need port forwarding. Nabu Casa, Homeway, Tailscale or WireGuard give remote access with no open ports and are much safer.",
    "Check your connection can be port forwarded at all. Starlink, most 4G/5G routers and some broadband providers use CGNAT, which blocks incoming connections. If your router's WAN address starts with 100.64 to 100.127, or differs from what whatismyip.com shows, you are behind CGNAT and should use one of the options above.",
    "Give Home Assistant a fixed address on your router (DHCP reservation or a static IP in Settings > System > Network).",
    "Get a domain name: install the DuckDNS add-on (Settings > Add-ons > Add-on store) and turn on its Let's Encrypt option, or use your own domain.",
    "Open Settings > System > Network > HTTP server and set the SSL certificate to /ssl/fullchain.pem and the SSL key to /ssl/privkey.pem. Save and confirm within 5 minutes.",
    "On the router's port forwarding page, add one rule: external TCP port 443 to your Home Assistant address, internal port as shown in the HTTP server settings (normally 8123). Only TCP. Do not forward 22, 1883, 445 or any add-on ports.",
    "Turn off UPnP on the router.",
    "Set the Home Assistant URL (Internet) under Settings > System > Network to https://yourname.duckdns.org",
    "Check that IP ban is on with a threshold of 5 and that every account uses two-factor authentication (both are checks on this panel).",
    "Test from your phone on mobile data, not Wi-Fi: https://yourname.duckdns.org should show the login page with a padlock.",
]

ROUTER_PROXY = [
    "Make sure the proxy only forwards HTTPS (port 443) and redirects plain HTTP to HTTPS.",
    "In Settings > System > Network > HTTP server, turn on Use X-Forwarded-For and list only the proxy's own address under Trusted proxies.",
    "Keep IP ban on with a threshold of 5, and use two-factor authentication on every account.",
    "Make sure port 8123 itself is not forwarded on the router; only the proxy should be reachable.",
]

REMOTE_SERVICE_ACCOUNT = {
    REMOTE_NABU_CASA: "Turn on two-factor authentication for your Nabu Casa account at account.nabucasa.com.",
    REMOTE_HOMEWAY: "Turn on two-factor authentication for your Homeway account at homeway.io > Account, and remove devices you no longer use.",
    REMOTE_VPN: "Turn on two-factor authentication for your Tailscale (or VPN) account, and remove old devices from it.",
}

IOT_NETWORK = [
    "Check if your router supports a guest network or VLANs.",
    "Put smart plugs, cameras, TVs and other cloud gadgets on the guest/IoT network, away from your laptops and phones.",
    "Leave Home Assistant on the main network, or allow it to reach the IoT network through the router's firewall.",
    "Zigbee, Z-Wave, Thread and Bluetooth devices do not use Wi-Fi and need no changes.",
]

CLOUD_ACCOUNTS = [
    "List the cloud accounts Home Assistant uses: Nabu Casa, Homeway, Google, Amazon, OneDrive, Tuya, and so on.",
    "Turn on two-factor authentication for each one, using its account security page.",
    "Use a unique password for each, ideally from a password manager.",
]


def remote_access_guide(mode: str) -> list[str]:
    """Return the router walkthrough for the chosen remote access mode."""
    if mode == REMOTE_ROUTER:
        return ROUTER_BASICS + ROUTER_FORWARD
    if mode == REMOTE_PROXY:
        return ROUTER_BASICS + ROUTER_PROXY
    steps = ROUTER_BASICS + ROUTER_NO_FORWARD
    if mode in REMOTE_SERVICE_ACCOUNT:
        steps = [*steps, REMOTE_SERVICE_ACCOUNT[mode]]
    if mode == REMOTE_NONE:
        steps = [
            *steps,
            "You told the checker you do not use Home Assistant away from home, so nothing on the router should point to it at all.",
        ]
    return steps


DEVICE_UPDATES = [
    "Update sensor off: open the device under Settings > Devices & services, find the update sensor under Diagnostic or Configuration, open its settings and turn on Enabled.",
    "Automatic updates off: turn the switch on from the device's page. If you'd rather choose when to update, press Ignore and say why.",
    "Skipped update: open the update from Settings > Updates > the menu > Show skipped updates, then install it or clear the skip.",
    "For devices that don't report updates, check the maker's own app every few months.",
]

UPDATES = [
    "Read the release notes first, and look for breaking changes or known problems.",
    "On the Security Check page, press Upgrade next to the update you want. Only that one is installed.",
    "Not ready for it? Press Ignore and pick a reason. You'll be asked again when a newer version comes out.",
]

HA_ADVISORIES = [
    "Open Settings > System > Updates and install the Home Assistant Core update.",
    "Read the release notes first for breaking changes. A backup is taken before the update.",
    "The advisories listed above explain what each hole allows and which version fixes it.",
]

LIBRARY_VULNS = [
    "Look at which custom integration uses the library (shown in brackets above).",
    "Update that integration in HACS. Newer versions often pull in a fixed library.",
    "If no update fixes it, check the integration's GitHub issues, or ask the author to update the library.",
    "If the hole is serious and the integration is not essential, remove it until it is fixed.",
]

INTEGRATION_HEALTH = [
    "Removed from HACS: read the reason shown. If it mentions security or malware, remove the integration now.",
    "Archived or deleted projects get no more fixes. Look for a maintained replacement (often a built-in integration) and switch.",
    "Not updated for a long time: fine if it still works, but prefer an alternative that is maintained.",
    "To remove one: delete its integration entry under Settings > Devices & services, then remove it in HACS and restart.",
]
