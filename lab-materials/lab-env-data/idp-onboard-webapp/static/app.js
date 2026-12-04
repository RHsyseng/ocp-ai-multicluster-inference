"use strict";

// Unambiguous characters for generated passwords.
const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
const ICONS = { ok: "✓", skip: "•", error: "✗" };
const state = { config: null, running: false, loadingGroups: false };

const $ = (selector, root = document) => root.querySelector(selector);

function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attributes)) {
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (value !== false && value != null) node.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children) if (child != null) node.append(child);
  return node;
}

async function getJSON(path) {
  const response = await fetch(path, { headers: { Accept: "application/json" } });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error || `HTTP ${response.status}`);
  return body;
}

// Connection and warnings.

async function loadConfig() {
  try {
    const config = await getJSON("/api/config");
    state.config = config;
    const signIn = config.keycloakError ? ["failed", "bad"] : ["ok", "good"];
    $("#connection").replaceChildren(
      definition("Hub", config.hub),
      definition("Keycloak", config.keycloak || "unknown"),
      definition("TLS", config.tls || "unknown"),
      definition("Admin sign-in", signIn[0], signIn[1]),
    );
    renderWarnings([config.keycloakError, ...config.warnings].filter(Boolean));
  } catch (error) {
    renderWarnings([`Cannot read the configuration: ${error.message}`]);
  }
  updatePreview();
}

function definition(term, value, tone) {
  return el("div", {}, el("dt", { text: term }), el("dd", { class: tone || "", text: value }));
}

function renderWarnings(warnings) {
  const list = $("#warnings");
  list.replaceChildren(...warnings.map((text) => el("li", { text })));
  list.hidden = warnings.length === 0;
}

// The form.

function formOrganization() {
  const name = $("#organization").value.trim().toLowerCase();
  return name.endsWith("-idp") ? name.slice(0, -4) : name;
}

function formDomain(organization) {
  return $("#domain").value.trim().toLowerCase() || (organization ? `${organization}.com` : "");
}

function userRows() {
  return [...document.querySelectorAll("#users tbody tr")];
}

function customGroupNames() {
  return $("#custom-groups").value
    .split(/[,\n]/)
    .map((name) => name.trim())
    .filter(Boolean);
}

function refreshGroupSelectors() {
  for (const row of userRows()) {
    const selected = new Set(
      [...row.querySelectorAll(".custom-group:checked")].map((input) => input.value),
    );
    const list = $(".group-selectors", row);
    const groups = [...new Set(customGroupNames())];
    if (!groups.length) {
      list.replaceChildren(el("span", { class: "hint", text: "No custom groups" }));
      continue;
    }
    list.replaceChildren(...groups.map((name) => {
      const checkbox = el("input", { type: "checkbox", class: "custom-group", value: name });
      checkbox.checked = selected.has(name);
      return el("label", { class: "group-choice" }, checkbox, document.createTextNode(name));
    }));
  }
}

function updatePreview() {
  const organization = formOrganization();
  const domain = formDomain(organization);
  const keycloak = state.config?.keycloak;
  $("#domain").placeholder = organization ? `${organization}.com` : "acme.com";
  const emails = userRows()
    .map((row) => $(".username", row).value.trim().toLowerCase())
    .filter(Boolean)
    .map((username) => `${username}@${domain || "<domain>"}`);
  const rows = [
    ["Realm", organization ? `${organization}-idp` : "—"],
    ["Broker alias", organization || "—"],
    ["Redirect URI", organization && keycloak ? `${keycloak}/realms/saas/broker/${organization}/endpoint` : "—"],
    ["Hub Secret", organization ? `ai-grid-idp-secrets/${organization}-idp` : "—"],
    ["Custom groups", [...new Set(customGroupNames())].join(", ") || "—"],
    ["Sign-in emails", emails.join(", ") || "—"],
  ];
  $("#preview").replaceChildren(...rows.map(([term, value]) => definition(term, value)));
}

function addUser(role) {
  const row = $("#user-row").content.firstElementChild.cloneNode(true);
  const password = $(".password", row);
  const reveal = $(".reveal", row);
  $(".role", row).value = role;
  $(".username", row).addEventListener("input", updatePreview);
  reveal.addEventListener("click", () => {
    password.type = password.type === "password" ? "text" : "password";
    reveal.textContent = password.type === "password" ? "Show" : "Hide";
  });
  $(".generate", row).addEventListener("click", () => {
    password.value = generatePassword();
    password.type = "text";
    reveal.textContent = "Hide";
  });
  $(".remove", row).addEventListener("click", () => {
    row.remove();
    updatePreview();
  });
  $("#users tbody").append(row);
  refreshGroupSelectors();
  return row;
}

async function loadExistingGroups() {
  if (state.loadingGroups) return;
  const organization = formOrganization();
  if (!organization) {
    $("#groups-status").textContent = "Enter an organization name first.";
    return;
  }
  state.loadingGroups = true;
  const button = $("#load-existing-groups");
  button.disabled = true;
  $("#groups-status").textContent = `Loading groups from ${organization}-idp…`;
  try {
    const { customGroups } = await getJSON(`/api/realms/${encodeURIComponent(organization)}/groups`);
    $("#custom-groups").value = customGroups.join("\n");
    refreshGroupSelectors();
    updatePreview();
    $("#groups-status").textContent = customGroups.length
      ? `Loaded ${customGroups.length} custom group${customGroups.length === 1 ? "" : "s"}. Select groups for each user.`
      : "No custom groups in this realm yet.";
  } catch (error) {
    $("#groups-status").textContent = `Cannot load groups: ${error.message}`;
  } finally {
    state.loadingGroups = false;
    button.disabled = false;
  }
}

function generatePassword(length = 16) {
  const limit = 256 - (256 % ALPHABET.length);
  const byte = new Uint8Array(1);
  let password = "";
  while (password.length < length) {
    crypto.getRandomValues(byte);
    if (byte[0] < limit) password += ALPHABET[byte[0] % ALPHABET.length];
  }
  return password;
}

function showErrors(errors) {
  const list = $("#form-errors");
  list.replaceChildren(...errors.map((text) => el("li", { text })));
  list.hidden = errors.length === 0;
  if (errors.length) list.scrollIntoView({ block: "nearest" });
}

function setRunning(running) {
  state.running = running;
  const button = $("#submit");
  button.disabled = running;
  button.textContent = running ? "Onboarding…" : "Onboard";
}

// An onboarding run.

async function onboard(event) {
  event.preventDefault();
  if (state.running) return;
  const payload = {
    organization: $("#organization").value,
    domain: $("#domain").value,
    customGroups: customGroupNames(),
    users: userRows().map((row) => ({
      role: $(".role", row).value,
      username: $(".username", row).value,
      firstName: $(".first-name", row).value,
      lastName: $(".last-name", row).value,
      password: $(".password", row).value,
      customGroups: [...row.querySelectorAll(".custom-group:checked")].map((input) => input.value),
    })),
  };
  showErrors([]);
  setRunning(true);
  $("#result-card").hidden = true;
  $("#progress").replaceChildren();
  try {
    const response = await fetch("/api/onboard", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/x-ndjson" },
      body: JSON.stringify(payload),
    });
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      showErrors(body.errors || [`HTTP ${response.status}`]);
      return;
    }
    $("#progress-card").hidden = false;
    await readEvents(response, renderEvent);
  } catch (error) {
    $("#progress-card").hidden = false;
    renderEvent({ event: "error", text: error.message });
  } finally {
    setRunning(false);
    loadRealms();
  }
}

// The response is one JSON event per line, sent as each step finishes.
async function readEvents(response, handle) {
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    buffer += decoder.decode(value || new Uint8Array(), { stream: !done });
    let newline;
    while ((newline = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, newline).trim();
      buffer = buffer.slice(newline + 1);
      if (line) handle(JSON.parse(line));
    }
    if (done) return;
  }
}

function renderEvent(event) {
  const progress = $("#progress");
  if (event.event === "step") {
    progress.append(el("li", { class: "step", text: event.text }));
  } else if (event.event === "done") {
    progress.append(progressLine("ok", `Realm ${event.summary.realm} onboarded.`));
    renderSummary(event.summary);
  } else {
    progress.append(progressLine(event.event, event.text));
  }
  progress.lastElementChild?.scrollIntoView({ block: "nearest" });
}

function progressLine(kind, text) {
  return el("li", { class: kind }, el("span", { class: "icon", "aria-hidden": "true", text: ICONS[kind] || "" }), text);
}

function renderSummary(summary) {
  const consoleUrl = state.config?.console;
  $("#console-link").replaceChildren(consoleUrl
    ? el("a", { href: consoleUrl, target: "_blank", rel: "noopener noreferrer", text: "the provider console" })
    : document.createTextNode("the provider console"));
  $("#console-values tbody").replaceChildren(...summary.consoleValues.map(({ label, value }) =>
    el("tr", {},
      el("th", { scope: "row", text: label }),
      el("td", {}, el("code", { text: value })),
      el("td", {}, copyButton(value)))));
  $("#copy-all").onclick = (click) =>
    copy(summary.consoleValues.map(({ label, value }) => `${label}: ${value}`).join("\n"), click.currentTarget);

  const portals = state.config?.portals || [];
  $("#portal-links").replaceChildren(...(portals.length
    ? portals.map((portal) => el("li", {},
      el("a", { href: portal.url, target: "_blank", rel: "noopener noreferrer", text: portal.url }), ` (${portal.cluster})`))
    : [el("li", { text: "https://maas.apps.<cluster-apps-domain>/maas-portal on an ingress site" })]));
  $("#user-emails").replaceChildren(...summary.users.map((user) =>
    el("li", {}, el("code", { text: user.email }), ` (${user.role})`,
      user.customGroups?.length ? `; custom groups: ${user.customGroups.join(", ")}` : "")));
  const groups = [...new Set(["ai-grid-users", ...summary.customGroups])];
  $("#subscription-hint").textContent =
    `in the provider console, Subscriptions, Create subscription, for organization ${summary.organization}. ` +
    `Available groups: ${groups.join(", ")}.`;

  const card = $("#result-card");
  card.hidden = false;
  card.scrollIntoView({ behavior: "smooth", block: "start" });
}

function copyButton(text) {
  return el("button", { type: "button", class: "secondary copy", text: "Copy", onclick: (click) => copy(text, click.currentTarget) });
}

async function copy(text, button) {
  button.dataset.label ||= button.textContent;
  button.textContent = (await writeClipboard(text)) ? "Copied" : "Copy failed";
  setTimeout(() => { button.textContent = button.dataset.label; }, 1200);
}

// The Clipboard API needs a secure context (localhost or https) and the
// browser's permission; otherwise fall back to a selected text area.
async function writeClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const area = el("textarea", { class: "offscreen", readonly: true });
    area.value = text;
    document.body.append(area);
    area.select();
    const copied = document.execCommand("copy");
    area.remove();
    return copied;
  }
}

// Onboarded realms.

async function loadRealms() {
  const status = $("#realms-status");
  status.textContent = "Loading…";
  try {
    const { realms } = await getJSON("/api/realms");
    $("#realms tbody").replaceChildren(...realms.map(realmRow));
    status.textContent = realms.length ? "" : "No <org>-idp realm on the hub Keycloak yet.";
  } catch (error) {
    $("#realms tbody").replaceChildren();
    status.textContent = `Cannot list the realms: ${error.message}`;
  }
}

function realmRow(realm) {
  let tone = "good";
  let text = "Ready";
  if (realm.secret === false) {
    [tone, text] = ["bad", "Hub Secret missing: onboard it again"];
  } else if (!realm.consoleOrganization || !realm.identityProvider) {
    [tone, text] = ["warn", "Create the organization in the provider console"];
  } else if (realm.secret === null) {
    [tone, text] = ["warn", "Hub Secrets unreadable"];
  }
  const yesNo = (value) => (value === null ? "unknown" : value ? "yes" : "no");
  return el("tr", {},
    el("td", {}, el("code", { text: realm.realm })),
    el("td", { class: "number", text: String(realm.users) }),
    el("td", { text: yesNo(realm.secret) }),
    el("td", { text: realm.consoleOrganization ? "yes" : "no" }),
    el("td", { text: realm.domains.join(", ") || "—" }),
    el("td", {}, el("span", { class: `badge ${tone}`, text })),
    el("td", {}, el("button", {
      type: "button",
      class: "link",
      text: "Add users",
      title: "Fill in the form with this organization",
      onclick: () => {
        $("#organization").value = realm.organization;
        $("#domain").value = realm.domains[0] || "";
        updatePreview();
        loadExistingGroups();
        $("#organization").scrollIntoView({ behavior: "smooth", block: "center" });
      },
    })));
}

addUser("admin");
addUser("user");
updatePreview();
$("#add-user").addEventListener("click", () => {
  $(".username", addUser("user")).focus();
  updatePreview();
});
$("#organization").addEventListener("input", updatePreview);
$("#domain").addEventListener("input", updatePreview);
$("#custom-groups").addEventListener("input", () => {
  refreshGroupSelectors();
  updatePreview();
  $("#groups-status").textContent = "";
});
$("#load-existing-groups").addEventListener("click", loadExistingGroups);
$("#onboard-form").addEventListener("submit", onboard);
$("#refresh").addEventListener("click", loadRealms);
loadConfig();
loadRealms();
