// Security Checker panel. Plain web component, no build step.
const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

const ICON = {
  pass: { sym: "✓", cls: "pass", label: "Passed" },
  fail: { sym: "✕", cls: "fail", label: "Needs fixing" },
  warn: { sym: "!", cls: "warn", label: "Worth a look" },
  manual: { sym: "?", cls: "manual", label: "Check and confirm" },
  unknown: { sym: "–", cls: "unknown", label: "Not available here" },
  accepted: { sym: "✓", cls: "accepted", label: "Accepted: doesn't affect your setup" },
};

const NOT_AFFECTED = "Doesn't affect my setup";

const REMOTE = {
  none: "Home only (no remote access)",
  nabu_casa: "Home Assistant Cloud (Nabu Casa)",
  homeway: "Homeway",
  vpn: "Tailscale / WireGuard / VPN",
  router_port_forward: "Port forwarding on the router",
  reverse_proxy: "Reverse proxy",
};

const IGNORE_REASONS = [
  "Doesn't affect my setup",
  "No fix available yet",
  "Waiting for the author to fix it",
  "I need this and accept the risk",
  "Other",
];

// These don't lower the score. Keep in step with BREAKING_REASONS in checks.py.
const BREAKING_REASONS = ["Known bug in this update", "It would break something I use"];
const UPDATE_REASONS = [
  "Waiting to see how others get on",
  "I'll do it later",
  "Doesn't affect my setup",
  "Other",
];

const RISK = { low: "Low risk to skip", medium: "Medium risk to skip", high: "High risk to skip" };

const riskLabel = (it) => (it.update ? RISK[it.risk] : it.risk ? `${it.risk[0].toUpperCase()}${it.risk.slice(1)} risk` : "") || "";

// What ignoring a finding does to the score: [label, counts as passed or left out].
const effect = (it) => {
  const reason = it.why?.reason;
  if (it.update) return BREAKING_REASONS.includes(reason) ? ["On hold · doesn't lower your score", true] : ["Ignored · still counts", false];
  return reason === NOT_AFFECTED ? ["Accepted · counts as passed", true] : ["Ignored · no alerts, stays red", false];
};

class SecurityCheckerPanel extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._data = null;
    this._open = new Set();
    this._confirming = null;
    this._busy = null;
    this._message = null;
    this._secret = null;
    this._tab = localStorage.getItem("security_checker_tab") || "overview";
    this._filter = "all";
  }

  set hass(hass) {
    const first = !this._hass;
    this._hass = hass;
    if (first) this._load();
  }
  set narrow(v) { this._narrow = v; }
  set panel(v) { this._panel = v; }

  async _ws(type, extra = {}) {
    return this._hass.callWS({ type: `security_checker/${type}`, ...extra });
  }

  connectedCallback() { this._watch(); }
  disconnectedCallback() { clearTimeout(this._timer); }

  // While an update is running, refresh every few seconds until it's done.
  _watch() {
    clearTimeout(this._timer);
    const busy = Object.keys(this._data?.updates?.installing || {}).length
      || this._data?.results?.some((r) => r.items?.some((it) => it.update?.in_progress));
    if (!busy) return;
    this._timer = setTimeout(async () => {
      if (this._confirming || this._busy) return this._watch(); // don't wipe a half-written note
      try {
        const data = await this._ws("results");
        if (!this._confirming && !this._busy) {
          this._data = data;
          this._render();
        }
      } catch (err) { /* Home Assistant is probably restarting; try again */ }
      this._watch();
    }, 5000);
  }

  async _update(ref) {
    const [cid, idx] = ref.split("#");
    const item = this._data?.results?.find((r) => r.id === cid)?.items?.[Number(idx)];
    if (!item?.update) return;
    this._busy = `update:${ref}`;
    this._confirming = null;
    this._render();
    try {
      const res = await this._ws("update", { entity_id: item.update.entity_id });
      this._data = res;
      this._message = { type: "ok", text: res.message };
    } catch (err) {
      this._message = { type: "bad", text: err.message || String(err) };
    }
    this._busy = null;
    this._scroll = true;
    this._render();
    this._watch();
  }

  async _load() {
    try {
      this._data = await this._ws("results");
    } catch (err) {
      this._data = { error: err.message || String(err) };
    }
    this._render();
    this._watch();
  }

  async _run() {
    this._busy = "run";
    this._message = null;
    this._render();
    try {
      this._data = await this._ws("run");
    } catch (err) {
      this._message = { type: "bad", text: err.message || String(err) };
    }
    this._busy = null;
    this._render();
  }

  async _ignore(ref, ignore, reason = "", note = "") {
    const [cid, idx] = ref.split("#");
    const item = this._data?.results?.find((r) => r.id === cid)?.items?.[Number(idx)];
    if (!item) return;
    this._busy = `ignore:${ref}`;
    this._confirming = null;
    this._render();
    try {
      this._data = await this._ws("ignore", { key: item.key, ignore, reason, note });
      this._message = { type: "ok", text: ignore && item.update ? "Ignored. You won't get alerts for this version. A newer one will ask again." : ignore ? "Ignored. It stays red, but you won't get alerts for it. If an update changes it, it alerts again." : "No longer ignored." };
    } catch (err) {
      this._message = { type: "bad", text: err.message || String(err) };
    }
    this._busy = null;
    this._render();
  }

  async _fix(id) {
    this._busy = id;
    this._confirming = null;
    this._render();
    try {
      const res = await this._ws("fix", { check_id: id });
      this._data = res;
      if (id === "recovery_key") {
        const m = res.message.match(/key is ([A-Z2-7-]+)/);
        this._secret = m ? m[1] : null;
        this._message = { type: "ok", text: "Recovery key created. Copy it now; it won't be shown again." };
      } else {
        this._message = { type: "ok", text: res.message };
      }
    } catch (err) {
      this._message = { type: "bad", text: err.message || String(err) };
    }
    this._busy = null;
    this._scroll = true;
    this._render();
  }

  async _unconfirm(id) {
    this._data = await this._ws("unconfirm", { check_id: id });
    this._render();
  }

  async _unban() {
    this._busy = "unban";
    this._render();
    try {
      const res = await this._ws("unban_all");
      if (this._data) this._data.bans = res.bans;
      this._message = { type: "ok", text: res.message };
    } catch (err) {
      this._message = { type: "bad", text: err.message || String(err) };
    }
    this._busy = null;
    this._render();
  }

  async _unbanOne(ip) {
    this._busy = `unban:${ip}`;
    this._render();
    try {
      const res = await this._ws("unban", { ip });
      if (this._data) this._data.bans = res.bans;
      this._message = { type: "ok", text: res.message };
    } catch (err) {
      this._message = { type: "bad", text: err.message || String(err) };
    }
    this._busy = null;
    this._render();
  }

  async _refreshBans() {
    try {
      const bans = await this._ws("bans");
      if (this._data) this._data.bans = bans;
    } catch (err) { /* ignore */ }
    this._render();
  }

  _bansSection(b) {
    if (!b) return "";
    if (!b.enabled) {
      return `<div class="row"><div class="icon warn">!</div><div class="main"><div class="title">Banned IP addresses</div>
        <div class="summary">IP ban is turned off, so nobody gets banned. Turn it on under "Wrong passwords get blocked" on the Checks tab.</div></div></div>`;
    }
    const when = (iso) => new Date(iso).toLocaleString();
    const rows = b.bans.map((x) => `<div class="banrow">
        <div><code>${esc(x.ip)}</code> <span class="tag ${x.where === "internet" ? "net" : ""}">${esc(x.where)}</span>
        <div class="small">Banned ${esc(when(x.banned_at))}</div></div>
        <button class="secondary" data-act="unban-one" data-id="${esc(x.ip)}" ${this._busy === `unban:${x.ip}` ? "disabled" : ""}>Unban</button>
      </div>`).join("");
    const failed = b.failed.length ? `<div class="small pad2">Failed logins not banned yet: ${b.failed.map((f) => `<code>${esc(f.ip)}</code> (${f.count}, ${esc(f.where)})`).join(", ")}</div>` : "";
    return `<div class="row"><div class="icon ${b.bans.length ? "fail" : "pass"}">${b.bans.length ? "🚫" : "✓"}</div><div class="main">
        <div class="title">Banned IP addresses (${b.bans.length})</div>
        <div class="summary">${b.bans.length ? "These addresses typed a wrong password too many times. Internet addresses you don't recognise are best left banned." : "Nobody is banned right now."}
          Unbanning works straight away, no restart.</div>
        ${rows ? `<div class="banlist">${rows}</div>` : ""}${failed}</div>
        <div class="act"><button class="link" data-act="refresh-bans">Refresh</button>
          ${b.bans.length > 1 ? `<button class="secondary" data-act="unban" ${this._busy === "unban" ? "disabled" : ""}>Unban all</button>` : ""}</div></div>`;
  }

  async _lockdown(hours) {
    this._busy = "lockdown";
    this._confirming = null;
    this._render();
    try {
      const res = hours ? await this._ws("lockdown_start", { hours }) : await this._ws("lockdown_end");
      this._data = res;
      this._message = { type: "ok", text: res.message };
    } catch (err) {
      this._message = { type: "bad", text: err.message || String(err) };
    }
    this._busy = null;
    this._render();
  }

  _lockdownSection(l) {
    if (!l) return "";
    const busy = this._busy === "lockdown";
    if (l.active) {
      const until = new Date(l.until).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" });
      const what = [...l.stopped, ...(l.cloud ? ["Home Assistant Cloud remote"] : [])].join(", ");
      return `<div class="row lock"><div class="icon fail">🔒</div><div class="main">
          <div class="title">Lockdown is on until ${esc(until)}</div>
          <div class="summary">Switched off: ${esc(what)}. Nobody can log in from outside your home until then. It turns back on by itself.</div></div>
          <div class="act"><button class="fix" data-act="lockdown-end" ${busy ? "disabled" : ""}>${busy ? "Ending…" : "End lockdown"}</button></div></div>`;
    }
    const remoteNow = !/^(\d+\.){3}\d+$|^\[|\.local$|^localhost$/.test(location.hostname);
    const confirm = this._confirming === "lockdown" ? `<div class="confirm pad warnbox">
        <p><b>⚠️ Lockout warning</b></p>
        <ul class="details">
          <li>Everyone outside your home will be locked out, including you on mobile data and the Home Assistant app away from home.</li>
          <li>Remote access add-ons (such as Homeway) and Home Assistant Cloud remote are switched off until the time is up.</li>
          <li>Anything else that goes through those services stops too, such as Alexa or Google voice control via Homeway.</li>
          <li>Ending it early only works from a device on your home network.</li>
          <li>Logging in at home, your automations and the recovery page keep working.</li>
          ${remoteNow ? "<li><b>You seem to be connected from outside right now. This page will disconnect as soon as you press a button below.</b></li>" : ""}
        </ul>
        <p>Lock down for:</p>
        ${l.hours.map((h) => `<button class="danger" data-act="lockdown-start" data-id="${h}">${h} hour${h > 1 ? "s" : ""}</button>`).join(" ")}
        <button class="link" data-act="cancel">Cancel</button></div>` : "";
    return `<div class="row"><div class="icon manual">🔒</div><div class="main">
        <div class="title">Lockdown</div>
        <div class="summary">If you think someone is attacking (lots of banned addresses or failed logins), switch off all remote access for a while. Wrong passwords are already blocked per address, so you rarely need this.</div></div>
        <div class="act"><button class="secondary" data-act="ask" data-id="lockdown" ${busy ? "disabled" : ""}>${busy ? "Starting…" : "Start lockdown…"}</button></div></div>${confirm}`;
  }

  async _testAlert() {
    this._busy = "alert";
    this._render();
    try {
      const res = await this._ws("test_alert");
      this._message = { type: "ok", text: res.message };
    } catch (err) {
      this._message = { type: "bad", text: err.message || String(err) };
    }
    this._busy = null;
    this._scroll = true;
    this._render();
  }

  _alertsSection(a) {
    if (!a) return "";
    const on = !!a.service;
    const what = [a.checks ? "a check turns red" : "", a.bans ? "an address is banned or lots of wrong logins" : ""].filter(Boolean).join(", or ");
    return `<div class="row"><div class="icon ${on ? "pass" : "manual"}">🔔</div><div class="main">
        <div class="title">Phone alerts ${on ? "are on" : "are off"}</div>
        <div class="summary">${on ? `Sent to <code>${esc(a.service)}</code> when ${esc(what || "nothing (both alert types are switched off)")}.` : "Get a notification on your phone when a check turns red, an address is banned, or there's a burst of wrong logins."}</div></div>
        <div class="act">${on ? `<button class="link" data-act="test-alert" ${this._busy === "alert" ? "disabled" : ""}>Send test</button>` : ""}
          <button class="secondary" data-act="go" data-id="/config/integrations/integration/security_checker">${on ? "Change" : "Set up"}</button></div></div>`;
  }

  _goTab(tab, anchor) {
    this._tab = tab;
    localStorage.setItem("security_checker_tab", tab);
    this._confirming = null;
    this._render();
    const target = anchor && this.shadowRoot.getElementById(anchor);
    if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
    else window.scrollTo({ top: 0 });
  }

  _navigate(path) {
    history.pushState(null, "", path);
    window.dispatchEvent(new CustomEvent("location-changed", { detail: { replace: false } }));
  }

  _onClick(ev) {
    const el = ev.target.closest("[data-act]");
    if (!el) return;
    const { act, id } = el.dataset;
    if (act === "run") this._run();
    else if (act === "tab") this._goTab(id);
    else if (act === "area") this._goTab("checks", `area-${id}`);
    else if (act === "help") this._goTab("help", `help-${id}`);
    else if (act === "filter") {
      this._filter = id;
      this._render();
    }
    else if (act === "toggle") {
      this._open.has(id) ? this._open.delete(id) : this._open.add(id);
      this._render();
    } else if (act === "ask") {
      this._confirming = id;
      this._open.add(id);
      this._render();
    } else if (act === "cancel") {
      this._confirming = null;
      this._render();
    } else if (act === "fix") this._fix(id);
    else if (act === "unconfirm") this._unconfirm(id);
    else if (act === "go") this._navigate(id);
    else if (act === "unban") this._unban();
    else if (act === "unban-one") this._unbanOne(id);
    else if (act === "refresh-bans") this._refreshBans();
    else if (act === "lockdown-start") this._lockdown(Number(id));
    else if (act === "lockdown-end") this._lockdown(0);
    else if (act === "test-alert") this._testAlert();
    else if (act === "ask-ignore") {
      this._confirming = `ignore:${id}`;
      this._render();
    } else if (act === "ignore") {
      const box = el.closest(".confirm");
      const reason = box?.querySelector("select")?.value || "";
      const note = box?.querySelector("textarea")?.value || "";
      if (box?.dataset.update !== undefined && (!reason || (reason === "Other" && !note.trim()))) {
        box.querySelector(".need").textContent = reason ? "Please add a note saying why." : "Please pick a reason first.";
        return;
      }
      this._ignore(id, true, reason, note);
    } else if (act === "ask-update") {
      this._confirming = `update:${id}`;
      this._render();
    } else if (act === "update") {
      this._update(id);
    }
    else if (act === "unignore") this._ignore(id, false);
    else if (act === "copy") {
      navigator.clipboard?.writeText(this._secret || "");
      el.textContent = "Copied";
    } else if (act === "hide-secret") {
      this._secret = null;
      this._render();
    } else if (act === "dismiss") {
      this._message = null;
      this._render();
    }
  }

  // One waiting update, with its own Upgrade and Ignore buttons.
  _updateItem(it, ref, why) {
    const u = it.update;
    const state = this._data?.updates?.installing?.[u.entity_id] || (u.in_progress ? "running" : "");
    const error = this._data?.updates?.errors?.[u.entity_id];
    const off = this._busy ? "disabled" : "";
    const upgrade = u.can_install ? `<button class="fix" data-act="ask-update" data-id="${ref}" ${off}>Upgrade</button>` : `<span class="small">Update this one on the device or in its own app.</span>`;
    const [label, good] = effect(it);
    const risk = `<span class="tag risk ${esc(it.risk)}">${esc(RISK[it.risk] || "")}</span>`;
    const buttons = state
      ? `<span class="tag">${state === "queued" ? "⏳ Waiting its turn" : "⏳ Updating…"}</span>`
      : it.ignored
        ? `<span class="tag ${good ? "acc" : ""}">${label}</span>
           ${upgrade} <button class="link" data-act="unignore" data-id="${ref}" ${off}>Stop ignoring</button>`
        : `${upgrade} <button class="secondary" data-act="ask-ignore" data-id="${ref}" ${off}>Ignore</button>`;
    const notes = u.url ? `<a href="${esc(u.url)}" target="_blank" rel="noopener noreferrer">Release notes ↗</a>` : "";
    let ask = "";
    if (!state && this._confirming === `update:${ref}`) {
      ask = `<div class="confirm"><p>Upgrade <b>${esc(it.text)}</b>?</p><ul class="details">
          ${u.restarts ? "<li>Home Assistant restarts, so it goes offline for a few minutes.</li>" : ""}
          ${u.firmware ? "<li>This is device firmware. Keep the device powered on; it drops offline while it updates.</li>" : ""}
          <li>${u.backup ? "A backup is taken first." : "No backup is taken first for this one."}</li>
          <li>Only this one is installed.</li></ul>
          <button class="fix" data-act="update" data-id="${ref}">Yes, upgrade</button> <button class="link" data-act="cancel">Cancel</button></div>`;
    } else if (!state && this._confirming === `ignore:${ref}`) {
      ask = `<div class="confirm" data-update>
          <p class="riskbox ${esc(it.risk)}"><b>${it.risk === "high" ? "⚠️ " : ""}${esc(RISK[it.risk] || "")}.</b> ${esc(it.risk_why)}</p>
          <p>Ignore this version? You won't get alerts for it. When a newer version comes out, you'll be asked again.</p>
          <label class="lbl">Why? (needed)
            <select><option value="">Pick a reason…</option><optgroup label="It would cause a problem (score not lowered)">${BREAKING_REASONS.map((x) => `<option>${esc(x)}</option>`).join("")}</optgroup>
              <optgroup label="Any other reason (still counts)">${UPDATE_REASONS.map((x) => `<option>${esc(x)}</option>`).join("")}</optgroup></select></label>
          <label class="lbl">Note (needed for "Other")
            <textarea rows="2" maxlength="500" placeholder="For example: drops Bluetooth connections, see issue #494"></textarea></label>
          <p class="need" role="alert"></p>
          <button class="fix" data-act="ignore" data-id="${ref}">Yes, ignore it</button> <button class="link" data-act="cancel">Cancel</button></div>`;
    }
    return `<li class="upd ${it.ignored ? "ignored" : ""}"><div><b>${esc(it.text)}</b> ${notes}</div><div class="small">${risk} ${esc(it.risk_why)}</div>${why}
      ${error ? `<div class="need">Last try failed: ${esc(error)}</div>` : ""}<div class="actions">${buttons}</div>${ask}</li>`;
  }

  _row(r) {
    const ic = ICON[r.accepted ? "accepted" : r.status] || ICON.unknown;
    const open = this._open.has(r.id) || this._confirming === r.id;
    const busy = this._busy === r.id;
    let action = "";
    if (r.fix === "auto") {
      action = `<button class="fix" data-act="ask" data-id="${r.id}" ${busy ? "disabled" : ""}>${busy ? "Fixing…" : esc(r.fix_label || "Fix")}</button>`
        + (r.items?.length ? ` <button class="link" data-act="toggle" data-id="${r.id}">${open ? "Less" : "More"}</button>` : "");
    } else if (r.fix === "confirm") {
      action = `<button class="secondary" data-act="toggle" data-id="${r.id}">${open ? "Hide steps" : "Walk me through it"}</button>`;
    } else if (r.fix === "guide") {
      action = `<button class="secondary" data-act="toggle" data-id="${r.id}">${r.id === "updates" ? (open ? "Hide updates" : "Show updates") : open ? "Hide steps" : "How to fix"}</button>`;
    } else if (r.details?.length || r.guide?.length || r.items?.length) {
      action = `<button class="link" data-act="toggle" data-id="${r.id}">${open ? "Less" : "More"}</button>`;
    }

    let body = "";
    if (open) {
      const items = r.items?.length ? `<ul class="details items">${r.items.map((it, i) => {
        const ref = `${r.id}#${i}`;
        const busyIt = this._busy === `ignore:${ref}`;
        const why = it.ignored && it.why ? `<div class="why">📝 ${esc(it.why.reason || "No reason given")}${it.why.note ? `: ${esc(it.why.note)}` : ""}${it.why.date ? ` <span class="small">(${esc(it.why.date)})</span>` : ""}</div>` : "";
        if (it.update) return this._updateItem(it, ref, why);
        const btn = it.locked ? "" : it.ignored
          ? `<span class="tag ${it.why?.reason === NOT_AFFECTED ? "acc" : ""}">${it.why?.reason === NOT_AFFECTED ? "Accepted · counts as passed" : "Ignored · no alerts, stays red"}</span> <button class="link" data-act="unignore" data-id="${ref}" ${busyIt ? "disabled" : ""}>Stop ignoring</button>`
          : `<button class="link" data-act="ask-ignore" data-id="${ref}">Ignore</button>`;
        const ask = this._confirming === `ignore:${ref}` ? `<div class="confirm">
            <p>Ignore this one? It stays red here, but you won't get alerts or a Repairs notice for it. If it changes or updates, it counts as new and alerts again.</p>
            <p>Pick <b>${esc(NOT_AFFECTED)}</b> only if you've checked it isn't a risk to you: then it counts as passed (grey tick) and stops pulling your score down. Any other reason keeps it red.</p>
            <label class="lbl">Why?
              <select>${IGNORE_REASONS.map((x) => `<option>${esc(x)}</option>`).join("")}</select></label>
            <label class="lbl">Note (optional, a reminder for later)
              <textarea rows="2" maxlength="500" placeholder="For example: only used for Bluetooth pairing, author knows (issue #494)"></textarea></label>
            <button class="fix" data-act="ignore" data-id="${ref}">Yes, ignore it</button> <button class="link" data-act="cancel">Cancel</button></div>` : "";
        return `<li class="${it.ignored ? "ignored" : ""}">${it.risk ? `<span class="tag risk ${esc(it.risk)}">${esc(riskLabel(it))}</span> ` : ""}${esc(it.text)}${it.risk_why ? `. ${esc(it.risk_why)}` : ""} ${btn}${why}${ask}</li>`;
      }).join("")}</ul>` : "";
      const details = (r.details?.length ? `<ul class="details">${r.details.map((d) => `<li>${esc(d)}</li>`).join("")}</ul>` : "") + items;
      const steps = r.guide?.length && r.status !== "pass" ? `<ol class="steps">${r.guide.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>` : "";
      let confirm = "";
      if (this._confirming === r.id) {
        confirm = `<div class="confirm">${r.fix_warning ? `<p>⚠️ ${esc(r.fix_warning)}</p>` : ""}
          <button class="fix" data-act="fix" data-id="${r.id}">Yes, ${esc((r.fix_label || "fix it").toLowerCase())}</button>
          <button class="link" data-act="cancel">Cancel</button></div>`;
      }
      let confirmManual = "";
      if (r.fix === "confirm") {
        confirmManual = `<button class="fix" data-act="fix" data-id="${r.id}" ${busy ? "disabled" : ""}>${esc(r.fix_label || "Done")}</button>`;
      }
      if (r.status === "pass" && ["remote_access", "ipv6", "iot_network", "cloud_accounts", "custom_code"].includes(r.id)) {
        confirmManual = `<button class="link" data-act="unconfirm" data-id="${r.id}">Ask me again</button>`;
      }
      const link = (r.link ? `<button class="link" data-act="go" data-id="${esc(r.link)}">Open the setting ↗</button>` : "")
        + (this._data?.help?.[r.id] ? `<button class="link" data-act="help" data-id="${r.id}">What's this?</button>` : "");
      body = `<div class="body">${details}${steps}${confirm}<div class="actions">${confirmManual}${link}</div></div>`;
    }
    return `<div class="row ${ic.cls}">
      <div class="icon ${ic.cls}" title="${ic.label}">${ic.sym}</div>
      <div class="main">
        <div class="title">${esc(r.title)} ${r.status === "pass" || r.status === "unknown" ? "" : `<span class="sev ${r.severity}">${esc(r.severity)}</span>`}</div>
        <div class="summary">${esc(r.summary)}</div>
        ${body}
      </div>
      <div class="act">${action}</div>
    </div>`;
  }

  _areas(d) {
    const order = ["Accounts and logins", "Remote access and network", "Updates and add-ons", "Backups and config", "Other"];
    const cats = [];
    d.results.forEach((r) => { if (!cats.includes(r.category)) cats.push(r.category); });
    cats.sort((a, b) => order.indexOf(a) - order.indexOf(b));
    return cats.map((name) => {
      const rows = d.results.filter((r) => r.category === name);
      const scored = rows.filter((r) => ["pass", "fail", "warn", "manual"].includes(r.status) && !r.unscored);
      const pass = scored.filter((r) => r.status === "pass").length;
      return {
        name,
        slug: name.toLowerCase().replace(/[^a-z]+/g, "-"),
        rows,
        total: scored.length,
        pass,
        fail: rows.filter((r) => r.status === "fail" && !r.all_ignored).length,
        ignored: rows.filter((r) => r.status === "fail" && r.all_ignored).length,
        todo: rows.filter((r) => r.status === "warn" || r.status === "manual").length,
        pct: scored.length ? Math.round((100 * pass) / scored.length) : 100,
      };
    });
  }

  _gauge(pct, size = "big") {
    const c = pct >= 85 ? "var(--success-color,#43a047)" : pct >= 60 ? "var(--warning-color,#ffa000)" : "var(--error-color,#db4437)";
    return `<div class="score ${size}" style="--c:${c};--p:${pct}"><span>${pct}%</span></div>`;
  }

  _tools(d) {
    const l = d.lockdown || {};
    const a = d.alerts || {};
    const rec = d.recovery || {};
    const b = this._busy;
    return `<div class="tools">
      <button class="tool" data-act="run" ${b ? "disabled" : ""}><span>🔄</span>${b === "run" ? "Checking…" : "Run checks"}</button>
      ${l.active
        ? `<button class="tool on-red" data-act="lockdown-end" ${b === "lockdown" ? "disabled" : ""}><span>🔓</span>End lockdown</button>`
        : `<button class="tool" data-act="ask" data-id="lockdown" ${b === "lockdown" ? "disabled" : ""}><span>🔒</span>Lockdown</button>`}
      ${a.service
        ? `<button class="tool on" data-act="test-alert" title="Alerts go to ${esc(a.service)}. Press to send a test."><span>🔔</span>Alerts on<small>send test</small></button>`
        : `<button class="tool" data-act="go" data-id="/config/integrations/integration/security_checker"><span>🔕</span>Alerts off<small>set up</small></button>`}
      <button class="tool" data-act="ask" data-id="recovery_key_new"><span>🔑</span>Recovery key<small>${rec.exists ? "replace" : "create"}</small></button>
      <button class="tool wide" data-act="go" data-id="/config/integrations/integration/security_checker"><span>🌐</span>${esc(REMOTE[d.remote_access] || d.remote_access)}<small>change</small></button>
    </div>`;
  }

  _toolPanels(d) {
    const rec = d.recovery || {};
    let out = "";
    if (this._confirming === "lockdown" || d.lockdown?.active) out += `<section>${this._lockdownSection(d.lockdown)}</section>`;
    if (this._confirming === "recovery_key_new") {
      out += `<section><div class="confirm pad top"><p>Create a new recovery key${rec.exists ? " and cancel the old one" : ""}?
        The recovery page is <code>${esc(rec.short_url || rec.url || "")}</code> (bookmark it on your phone).</p>
        <button class="fix" data-act="fix" data-id="recovery_key">Yes, create it</button> <button class="link" data-act="cancel">Cancel</button></div></section>`;
    }
    if (this._secret) {
      out += `<div class="secret"><h3>🔑 Your recovery key</h3><code>${esc(this._secret)}</code>
        <p>Save it in your password manager now. It is shown only once and works only once.<br>
        If you are ever locked out (banned IP or lost 2FA phone), open <code>${esc(rec.short_url || "/recover")}</code> from another device on your home network. Bookmark it on your phone now.</p>
        <button class="fix" data-act="copy">Copy</button> <button class="link" data-act="hide-secret">I've saved it, hide</button></div>`;
    }
    return out;
  }

  _overview(d, areas) {
    const counts = { pass: 0, fail: 0, warn: 0, manual: 0, ignored: 0 };
    d.results.forEach((r) => {
      const k = r.accepted ? "accepted" : r.status === "fail" && r.all_ignored ? "ignored" : r.status;
      counts[k] = (counts[k] || 0) + 1;
    });
    const last = d.last_run ? new Date(d.last_run).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "never";
    const cards = areas.filter((a) => a.name !== "Other").map((a) => `
      <button class="area" data-act="area" data-id="${a.slug}">
        ${this._gauge(a.pct, "small")}
        <div class="areamain">
          <div class="title">${esc(a.name)} ${a.fail ? `<span class="tri" title="${a.fail} to fix">⚠️ ${a.fail}</span>` : ""}</div>
          <div class="summary">${a.pass} of ${a.total} sorted${a.todo ? ` · ${a.todo} to check` : ""}${a.ignored ? ` · ${a.ignored} ignored` : ""}</div>
        </div>
      </button>`).join("");
    const bans = d.bans?.bans?.length || 0;
    const recent = (d.activity || []).filter((e) => Date.now() - new Date(e.at) < 86400000 && ["ban", "failed_login", "burst"].includes(e.kind)).length;
    return `
      <div class="summarycard">
        <div class="hero2">
          ${this._gauge(d.score)}
          <div class="counts">
            <div><b class="fail">${counts.fail}</b> to fix</div>
            <div><b class="warn">${counts.warn}</b> worth a look</div>
            <div><b class="manual">${counts.manual}</b> to check</div>
            <div><b class="pass">${counts.pass + (counts.accepted || 0)}</b> passed${counts.accepted ? ` (${counts.accepted} accepted)` : ""}${counts.ignored ? ` · <b class="ign">${counts.ignored}</b> ignored` : ""}</div>
            <div class="small">Checked ${esc(last)}</div>
          </div>
        </div>
        ${this._tools(d)}
      </div>
      ${this._toolPanels(d)}
      <div class="areas">${cards}</div>
      <button class="area wide" data-act="tab" data-id="activity">
        <div class="bigicon">${bans ? "🚫" : "🛡️"}</div>
        <div class="areamain"><div class="title">Logins and bans ${bans ? `<span class="tri">⚠️ ${bans}</span>` : ""}</div>
          <div class="summary">${bans ? `${bans} address${bans > 1 ? "es" : ""} banned right now.` : "Nobody is banned right now."}
            ${recent ? `${recent} login event${recent > 1 ? "s" : ""} in the last 24 hours.` : "No wrong logins in the last 24 hours."}</div></div>
      </button>`;
  }

  _checks(d, areas) {
    return areas.map((a) => `<section id="area-${a.slug}"><h3>${esc(a.name)} <span class="hsmall">${a.pass} of ${a.total} sorted</span></h3>
      ${a.rows.map((r) => this._row(r)).join("")}</section>`).join("");
  }

  _activity(d) {
    const ev = d.activity || [];
    const groups = { all: () => true, logins: (e) => ["ban", "unban", "failed_login", "burst", "recovery", "lockdown"].includes(e.kind), changes: (e) => ["fix", "ignore", "router", "alert"].includes(e.kind) };
    const shown = ev.filter(groups[this._filter] || groups.all);
    const n = (k) => ev.filter((e) => e.kind === k).length;
    const wrong = ev.filter((e) => e.kind === "failed_login").reduce((t, e) => t + (parseInt(e.text, 10) || 1), 0);
    const byDay = {};
    shown.forEach((e) => {
      const day = new Date(e.at).toLocaleDateString([], { weekday: "short", day: "numeric", month: "short" });
      (byDay[day] = byDay[day] || []).push(e);
    });
    const list = Object.entries(byDay).map(([day, items]) => `<div class="day">${esc(day)}</div>${items.map((e) => `
      <div class="ev ${e.kind}"><span class="evicon">${e.icon}</span>
        <span class="evtime">${new Date(e.at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</span>
        <span class="evtext"><b>${esc(e.label)}</b> ${esc(e.text)}</span>
        ${e.kind === "ban" && d.bans?.bans?.some((b) => b.ip === e.ip) ? `<button class="link" data-act="unban-one" data-id="${esc(e.ip)}">Unban</button>` : ""}
      </div>`).join("")}`).join("");
    const chip = (id, label) => `<button class="chip ${this._filter === id ? "sel" : ""}" data-act="filter" data-id="${id}">${label}</button>`;
    const ignored = [];
    d.results.forEach((r) => (r.items || []).forEach((it, i) => { if (it.ignored) ignored.push({ r, it, ref: `${r.id}#${i}` }); }));
    const notes = `<section><h3>Ignored findings <span class="hsmall">${ignored.length} ignored · none of them alert</span></h3>
      ${ignored.length ? ignored.map(({ r, it, ref }) => `<div class="row"><div class="icon ${effect(it)[1] ? "accepted" : "fail"}">${effect(it)[1] ? "✓" : "📝"}</div><div class="main">
          <div class="title">${esc(it.why?.reason || "No reason given")}</div>
          <div class="summary">${esc(it.text)}</div>
          ${it.why?.note ? `<div class="why">Note: ${esc(it.why.note)}</div>` : ""}
          <div class="small">Ignored ${esc(it.why?.date || "")} · from "${esc(r.title)}" · ${it.risk ? `${esc(riskLabel(it))} · ` : ""}${effect(it)[0]} · asks again if it changes or updates</div></div>
          <div class="act"><button class="link" data-act="unignore" data-id="${ref}" ${this._busy === `ignore:${ref}` ? "disabled" : ""}>Stop ignoring</button></div></div>`).join("")
        : `<div class="empty pad16">Nothing ignored. Use Ignore on a finding in the Checks tab, with a reason and a note as a reminder.</div>`}</section>`;
    return `
      <section>${this._bansSection(d.bans)}</section>
      ${notes}
      <section>
        <h3>Last 28 days <span class="hsmall">${n("ban")} bans · ${wrong} wrong logins · ${n("alert")} alerts · ${n("lockdown")} lockdown events</span></h3>
        <div class="chips">${chip("all", "Everything")}${chip("logins", "Logins and bans")}${chip("changes", "Fixes, alerts and changes")}</div>
        <div class="evlist">${list || `<div class="empty">Nothing recorded yet. Bans, wrong logins, lockdowns, new routers, fixes and alerts appear here and are kept for 28 days, even after you clear a ban.</div>`}</div>
      </section>`;
  }

  _help(d, areas) {
    const help = d.help || {};
    return `<div class="intro">What each check looks at, and why it matters. Tap a check's name to see it on the Checks tab.</div>` + areas.filter((a) => a.name !== "Other").map((a) => `
      <section><h3>${esc(a.name)}</h3><div class="areaintro">${esc(d.areas?.[a.name] || "")}</div>
      ${a.rows.filter((r) => help[r.id]).map((r) => {
        const ic = ICON[r.accepted ? "accepted" : r.status] || ICON.unknown;
        return `<div class="helprow" id="help-${r.id}">
          <div class="icon ${ic.cls}" title="${ic.label}">${ic.sym}</div>
          <div class="main"><button class="link title helptitle" data-act="area" data-id="${a.slug}">${esc(r.title)}</button>
            <div class="what"><b>Checks:</b> ${esc(help[r.id].what)}</div>
            <div class="what"><b>Why it matters:</b> ${esc(help[r.id].why)}</div></div></div>`;
      }).join("")}</section>`).join("");
  }

  _render() {
    const d = this._data;
    let content;
    let tabs = "";
    if (!d) {
      content = `<div class="hero"><p>Loading…</p></div>`;
    } else if (d.error) {
      content = `<div class="hero"><h2>Security Checker isn't set up</h2><p>${esc(d.error)}</p>
        <button class="fix" data-act="go" data-id="/config/integrations/dashboard">Open integrations</button></div>`;
    } else if (!d.results.length) {
      content = `<div class="hero">
        <div class="shield">🛡️</div>
        <h2>Do you want me to check your security?</h2>
        <p>I'll look at accounts, logins, remote access, add-ons, updates and backups.<br>Nothing changes unless you press a Fix button.</p>
        <button class="fix big" data-act="run" ${this._busy ? "disabled" : ""}>${this._busy ? "Checking…" : "Yes, check now"}</button>
      </div>`;
    } else {
      const areas = this._areas(d);
      const fails = d.results.filter((r) => r.status === "fail" && !r.all_ignored).length;
      const bans = d.bans?.bans?.length || 0;
      const tab = (id, label, badge) => `<button class="tab ${this._tab === id ? "sel" : ""}" data-act="tab" data-id="${id}">${label}${badge ? `<span class="badge">${badge}</span>` : ""}</button>`;
      tabs = `<div class="tabs">${tab("overview", "Overview")}${tab("checks", "Checks", fails)}${tab("activity", "Activity", bans)}${tab("help", "Help")}</div>`;
      const lockBanner = d.lockdown?.active && this._tab !== "overview" ? `<section>${this._lockdownSection(d.lockdown)}</section>` : "";
      content = lockBanner + (
        this._tab === "checks" ? this._checks(d, areas)
        : this._tab === "activity" ? this._activity(d)
        : this._tab === "help" ? this._help(d, areas)
        : this._overview(d, areas));
    }
    const msg = this._message ? `<div class="msg ${this._message.type}">${esc(this._message.text)} <button class="link" data-act="dismiss">✕</button></div>` : "";
    this.shadowRoot.innerHTML = `<style>${CSS}</style>
      <div class="toolbar"><ha-menu-button></ha-menu-button><span>🛡️ Security Check</span></div>
      <div class="wrap">${tabs}${msg}${content}</div>`;
    const menu = this.shadowRoot.querySelector("ha-menu-button");
    if (menu) { menu.hass = this._hass; menu.narrow = this._narrow; }
    this.shadowRoot.querySelector(".wrap").onclick = (e) => this._onClick(e);
    if (this._scroll) {
      this._scroll = false;
      (this.shadowRoot.querySelector(".secret") || this.shadowRoot.querySelector(".msg"))?.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }
}

const CSS = `
:host{display:block;background:var(--primary-background-color);min-height:100vh;color:var(--primary-text-color);font-family:var(--paper-font-body1_-_font-family,system-ui,sans-serif)}
.toolbar{display:flex;align-items:center;height:56px;padding:0 12px;font-size:20px;background:var(--app-header-background-color,var(--primary-color));color:var(--app-header-text-color,#fff)}
.wrap{max-width:900px;margin:0 auto;padding:16px}
.hero{text-align:center;padding:48px 16px;background:var(--card-background-color);border-radius:12px}
.hero .shield{font-size:64px}.hero h2{margin:8px 0}
.summarycard{display:flex;gap:24px;align-items:center;flex-wrap:wrap;background:var(--card-background-color);border-radius:12px;padding:16px 20px;margin-bottom:16px}
.score{width:96px;height:96px;border-radius:50%;display:grid;place-items:center;background:conic-gradient(var(--c) calc(var(--p)*1%),var(--divider-color,#ddd) 0)}
.score span{width:76px;height:76px;border-radius:50%;background:var(--card-background-color);display:grid;place-items:center;font-size:22px;font-weight:600}
.counts div{margin:2px 0}.meta{margin-left:auto;text-align:right}
.small{font-size:13px;color:var(--secondary-text-color);margin-top:6px}
section{background:var(--card-background-color);border-radius:12px;margin-bottom:16px;overflow:hidden}
section h3{margin:0;padding:12px 16px;font-size:15px;border-bottom:1px solid var(--divider-color)}
.row{display:flex;gap:12px;padding:12px 16px;border-bottom:1px solid var(--divider-color);align-items:flex-start}
.row:last-child{border-bottom:0}
.icon{flex:0 0 28px;height:28px;border-radius:50%;display:grid;place-items:center;font-weight:700;color:#fff;font-size:15px}
.icon.pass{background:var(--success-color,#43a047)}.icon.fail{background:var(--error-color,#db4437)}
.icon.accepted{background:var(--disabled-text-color,#9e9e9e)}.tag.acc{background:rgba(67,160,71,.18);color:var(--primary-text-color)}
.icon.warn{background:var(--warning-color,#ffa000)}.icon.manual{background:var(--info-color,#039be5)}.icon.unknown{background:var(--disabled-text-color,#9e9e9e)}
b.pass{color:var(--success-color,#43a047)}b.fail{color:var(--error-color,#db4437)}b.warn{color:var(--warning-color,#ffa000)}b.manual{color:var(--info-color,#039be5)}
.main{flex:1;min-width:0}.title{font-weight:600}.summary{color:var(--secondary-text-color);font-size:14px;margin-top:2px}
.sev{font-size:11px;font-weight:500;text-transform:uppercase;padding:1px 6px;border-radius:8px;margin-left:6px;background:var(--divider-color);color:var(--secondary-text-color)}
.sev.critical{background:var(--error-color,#db4437);color:#fff}.sev.high{background:#f4511e;color:#fff}
.act{flex:0 0 auto}
button{font:inherit;cursor:pointer;border-radius:6px;padding:7px 14px;border:0}
button[disabled]{opacity:.6;cursor:default}
.fix{background:var(--primary-color);color:var(--text-primary-color,#fff)}.fix.big{font-size:17px;padding:12px 24px}
.secondary{background:transparent;color:var(--primary-color);border:1px solid var(--primary-color)}
.link{background:none;color:var(--primary-color);padding:4px 6px}
.body{margin-top:8px;font-size:14px}.details{margin:6px 0;padding-left:18px;color:var(--secondary-text-color)}
.steps{margin:8px 0;padding-left:20px;line-height:1.5}.steps li{margin-bottom:6px}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:6px}
.confirm{background:var(--secondary-background-color);border-radius:8px;padding:10px;margin:8px 0}.confirm.pad{margin:0 16px 12px}
.msg{padding:10px 14px;border-radius:8px;margin-bottom:12px;display:flex;justify-content:space-between;align-items:center;gap:8px}
.msg.ok{background:rgba(67,160,71,.15)}.msg.bad{background:rgba(219,68,55,.15)}
.secret.pad{margin:0 16px 12px}
.secret{background:var(--card-background-color);border:2px solid var(--warning-color,#ffa000);border-radius:12px;padding:16px;margin-bottom:16px}
.secret code{font-size:18px;letter-spacing:1px;word-break:break-all}
code{background:var(--secondary-background-color);padding:1px 4px;border-radius:4px}
.banlist{margin-top:8px;border:1px solid var(--divider-color);border-radius:8px}
.banrow{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:8px 10px;border-bottom:1px solid var(--divider-color)}
.banrow:last-child{border-bottom:0}.pad2{margin-top:8px}
.tag{font-size:11px;padding:1px 6px;border-radius:8px;background:var(--divider-color);color:var(--secondary-text-color)}
.tag.net{background:#f4511e;color:#fff}
.items li{margin:4px 0}.items li.ignored{opacity:.8}
.items .tag{white-space:nowrap}
.items li.upd{list-style:none;margin:0 0 0 -18px;padding:10px 0;border-bottom:1px solid var(--divider-color)}.items li.upd:last-child{border-bottom:0}
.upd b{color:var(--primary-text-color)}.upd a{color:var(--primary-color);white-space:nowrap}.upd .actions{align-items:center}
.tag.risk.medium{background:var(--warning-color,#ffa000);color:#000}.tag.risk.high{background:var(--error-color,#db4437);color:#fff}
.riskbox{border-left:4px solid var(--divider-color);padding-left:8px}.riskbox.medium{border-color:var(--warning-color,#ffa000)}.riskbox.high{border-color:var(--error-color,#db4437)}
.need{color:var(--error-color,#db4437);font-size:13px;margin:4px 0}
.why{font-size:13px;margin-top:2px;color:var(--primary-text-color)}
.lbl{display:block;margin:6px 0;font-size:13px}.lbl select,.lbl textarea{display:block;width:100%;max-width:520px;margin-top:3px;font:inherit;padding:4px;box-sizing:border-box;border-radius:6px;border:1px solid var(--divider-color);background:var(--card-background-color);color:var(--primary-text-color)}
.danger{background:var(--error-color,#db4437);color:#fff;margin:4px 4px 4px 0}
.warnbox{border:1px solid var(--error-color,#db4437)}.warnbox ul{margin:4px 0 8px}
.row.lock{background:rgba(219,68,55,.08)}
.tabs{display:flex;gap:4px;margin-bottom:14px;background:var(--card-background-color);border-radius:12px;padding:4px;position:sticky;top:0;z-index:2}
.tab{flex:1;background:none;color:var(--secondary-text-color);font-weight:500;padding:9px 6px;border-radius:8px}
.tab.sel{background:var(--primary-color);color:var(--text-primary-color,#fff)}
.badge{display:inline-block;min-width:18px;margin-left:6px;padding:0 5px;border-radius:9px;background:var(--error-color,#db4437);color:#fff;font-size:12px;line-height:18px}
.hero2{display:flex;gap:22px;align-items:center}
.tools{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-left:auto;min-width:300px}
.tool{display:flex;flex-direction:column;align-items:flex-start;gap:2px;background:var(--secondary-background-color);color:var(--primary-text-color);text-align:left;padding:10px 12px;font-size:14px;font-weight:500;border-radius:10px}
.tool span{font-size:18px}.tool small{font-weight:400;font-size:12px;color:var(--secondary-text-color)}.tool.wide{grid-column:1/-1}
b.ign{color:var(--secondary-text-color)}
.tool.on{background:rgba(67,160,71,.15)}.tool.on-red{background:var(--error-color,#db4437);color:#fff}
.score.small{width:58px;height:58px}.score.small span{width:44px;height:44px;font-size:14px}
.areas{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:12px;margin-bottom:12px}
.area{display:flex;gap:14px;align-items:center;text-align:left;background:var(--card-background-color);color:var(--primary-text-color);border-radius:12px;padding:14px 16px;width:100%}
.area.wide{margin-bottom:16px}.area:hover{outline:2px solid var(--primary-color)}
.areamain{flex:1;min-width:0}.bigicon{font-size:36px;width:58px;text-align:center}
.tri{color:var(--error-color,#db4437);font-weight:700;margin-left:4px;white-space:nowrap}
.hsmall{font-weight:400;font-size:13px;color:var(--secondary-text-color);margin-left:6px}
.chips{display:flex;gap:6px;flex-wrap:wrap;padding:10px 16px 0}
.chip{background:var(--secondary-background-color);color:var(--primary-text-color);border-radius:16px;padding:5px 12px;font-size:13px}
.chip.sel{background:var(--primary-color);color:var(--text-primary-color,#fff)}
.evlist{padding:6px 16px 14px}.day{font-weight:600;font-size:13px;margin:12px 0 4px;color:var(--secondary-text-color)}
.ev{display:flex;gap:8px;align-items:baseline;padding:5px 0;border-bottom:1px solid var(--divider-color);font-size:14px}
.ev:last-child{border-bottom:0}.evicon{width:22px;text-align:center}.evtime{color:var(--secondary-text-color);font-variant-numeric:tabular-nums;width:46px}
.evtext{flex:1;min-width:0}.ev.ban .evtext b,.ev.burst .evtext b{color:var(--error-color,#db4437)}
.empty{color:var(--secondary-text-color);padding:12px 0}.empty.pad16{padding:12px 16px}
.intro{color:var(--secondary-text-color);margin:0 4px 12px}.areaintro{padding:10px 16px 0;color:var(--secondary-text-color);font-size:14px}
.helprow{display:flex;gap:12px;padding:12px 16px;border-bottom:1px solid var(--divider-color)}.helprow:last-child{border-bottom:0}
.helptitle{padding:0;text-align:left;font-weight:600}.what{font-size:14px;margin-top:4px}
.confirm.top{margin:12px 16px}
@media (max-width:600px){.meta{margin-left:0;text-align:left}.row{flex-wrap:wrap}.act{width:100%;padding-left:40px}.tools{margin-left:0;width:100%;min-width:0}.hero2{gap:16px}.summarycard{padding:16px}.tab{font-size:13px}}
`;

if (!customElements.get("security-checker-panel")) customElements.define("security-checker-panel", SecurityCheckerPanel);
