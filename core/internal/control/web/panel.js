const $ = id => document.getElementById(id);
let token = "", generation = 0, connected = false, refreshTask = null;
let tunnelInventory = [];
let availableNodes = [];
let backupServices = [];
let removalPlans = [];
let standbyDraft = null, standbyCutoverID = "", standbyCutoverRoutes = "";
let metricRevision = 0, metricSamples = [], metricChartFrame = "", rankingRevision = 0;
let activePage = "", pollTimer = null;
let installerAvailable = false, installerRunning = false, installerPoll = null;
const installerJobDetails = new WeakMap();
let updateAvailable = false, updateRunning = false, updateBusy = false, updatePoll = null, updateCandidate = "";
let operationIssues = [], installerIssues = [], updaterIssue = null, incidentPoll = null;
let connectionIssue = null;
const foregroundRequests = new Set();
let progressDelay = null;
let trafficSamples = new Map();
const archivedTrafficKey = "wildcontrol-observed-traffic-v1";
let trafficLedger = new Map(), controllerTrafficAvailable = false, trafficResetBusy = false;
const pages = {
  overview: ["Overview", "Monitor the health and activity of your network."],
  servers: ["Servers", "Enroll servers and review their resource usage and connectivity."],
  tunnels: ["Tunnels", "Configure, verify and manage your native tunnel deployments."],
  services: ["Services", "Publish public listeners and configure multiple exit locations and ports."],
  failover: ["Failover & HA", "Review route health and configure redundant entry servers."],
  monitoring: ["Monitoring", "Inspect engine traffic, test instances and compare measured paths."],
  operations: ["Operations", "Track deployment, testing and diagnostic results."],
  settings: ["Settings", "Manage panel preferences, Telegram monitoring and backups."]
};
function notice(message, kind = "info", source = "") {
  $("notice").textContent = message;
  $("feedback").dataset.kind = kind;
  $("feedback").dataset.source = source;
  $("feedback").hidden = !message;
  $("login-feedback").textContent = connected ? "" : message;
  $("login-feedback").hidden = connected || !message;
}
function updatePanelText(element, value) {
  const text = String(value);
  if (element.textContent !== text) element.textContent = text;
}
$("dismiss-notice").addEventListener("click", () => notice(""));
function closeMenu() {
  $("navigation").classList.remove("is-open");
  $("nav-toggle").setAttribute("aria-expanded", "false");
}
$("nav-toggle").addEventListener("click", () => {
  const open = $("navigation").classList.toggle("is-open");
  $("nav-toggle").setAttribute("aria-expanded", String(open));
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && $("navigation").classList.contains("is-open")) {
    closeMenu(); $("nav-toggle").focus();
  }
});
function showPage(page, focus = false) {
  if (!Object.hasOwn(pages, page)) page = "overview";
  const changed = activePage !== page;
  if (changed && activePage) notice("");
  activePage = page;
  for (const view of document.querySelectorAll("[data-page]")) view.hidden = view.dataset.page !== page;
  for (const link of document.querySelectorAll("[data-nav]")) {
    if (link.dataset.nav === page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  $("page-title").textContent = pages[page][0];
  $("breadcrumb-page").textContent = pages[page][0];
  $("page-description").textContent = pages[page][1];
  document.title = `${pages[page][0]} · WildPaqet Control`;
  closeMenu();
  if (changed && focus) { window.scrollTo(0, 0); $("page-title").focus({preventScroll: true}); }
  if (page === "monitoring") {
    requestAnimationFrame(() => drawMetrics(metricSamples));
    if (changed && connected) refreshMetrics();
  }
  if (page === "servers" && connected) refreshInstaller();
  if (page === "settings" && connected) {
    refreshUpdates();
    refreshTelegram();
  }
  if (changed && page === "operations" && connected) refreshOperationDetails();
}
function navigate(page, focus = true) {
  if (!Object.hasOwn(pages, page)) page = "overview";
  if (location.hash !== `#${page}`) history.pushState(null, "", `#${page}`);
  showPage(page, focus);
}
document.addEventListener("click", event => {
  const link = event.target.closest('a[href^="#"]');
  if (!link || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  const page = link.getAttribute("href").slice(1);
  if (!Object.hasOwn(pages, page)) return;
  event.preventDefault(); navigate(page);
  if (link.dataset.openForm) {
    if (link.dataset.openForm === "quick-tunnel-form") resetQuickForm();
    const form = $(link.dataset.openForm);
    form.closest("details").open = true;
    form.scrollIntoView({block: "nearest"});
    if (connected) form.querySelector("input:not([type=hidden])")?.focus();
    else $("token").focus();
  }
});
function syncLocation() {
  const page = location.hash.slice(1);
  if (page !== "main") showPage(page, true);
}
window.addEventListener("popstate", syncLocation);
window.addEventListener("hashchange", syncLocation);
function setConnection(state, label, detail) {
  const indicator = $("connection-indicator");
  if (indicator.dataset.state !== state) indicator.dataset.state = state;
  updatePanelText($("connection-state"), label);
  if (detail !== undefined) updatePanelText($("last-sync"), detail);
  const refreshButton = $("refresh"), refreshDisabled = !connected || !!refreshTask?.foreground;
  if (refreshButton.disabled !== refreshDisabled) refreshButton.disabled = refreshDisabled;
  if ($("logout").disabled === !!token) $("logout").disabled = !token;
  const sessionChanged = $("app-shell").hidden === connected;
  const title = connected ? `${pages[activePage || "overview"][0]} · WildPaqet Control` : "Admin sign in · WildPaqet Control";
  if (document.title !== title) document.title = title;
  if (sessionChanged) {
    $("login-screen").hidden = connected;
    $("app-shell").hidden = !connected;
    if (connected) $("login-feedback").hidden = true;
    for (const form of document.querySelectorAll(".workspace-page form")) {
      form.inert = !connected;
      form.toggleAttribute("data-locked", !connected);
    }
  }
  const loginButton = $("login").querySelector("button");
  updatePanelText(loginButton, state === "connecting" ? "Connecting…" : "Connect");
  loginButton.disabled = state === "connecting";
  if (state === "stale") {
    trafficSamples.clear();
    updatePanelText($("flow-state"), "Last received data");
    $("network-flow").dataset.flow = "idle";
    updatePanelText($("throughput"), "—");
    updatePanelText($("throughput-detail"), "Connection interrupted");
    for (const rate of $("path-map").querySelectorAll(".path-rate")) updatePanelText(rate, "—");
  }
}
function readPreference(key, fallback) {
  try { return localStorage.getItem(key) || fallback; } catch { return fallback; }
}
function savePreference(key, value) { try { localStorage.setItem(key, value); } catch { /* optional preference */ } }
const mediaTheme = window.matchMedia("(prefers-color-scheme: light)");
function applyTheme() {
  const requested = $("theme").value;
  document.documentElement.dataset.theme = requested === "system" ? (mediaTheme.matches ? "light" : "dark") : requested;
  $("theme-toggle").setAttribute("aria-pressed", String(document.documentElement.dataset.theme === "dark"));
  document.querySelector('meta[name="theme-color"]').content = getComputedStyle(document.documentElement).getPropertyValue("--bg").trim();
  if (activePage === "monitoring") drawMetrics(metricSamples);
}
function renderSearch() {
  const query=$("page-query").value.trim().toLowerCase(), result=$("page-results");result.replaceChildren();
  for(const [id,[title,description]] of Object.entries(pages)){
    if(query&&!`${title} ${description}`.toLowerCase().includes(query))continue;
    const button=document.createElement("button"),name=document.createElement("strong"),text=document.createElement("small");button.type="button"; name.textContent=title;text.textContent=description;button.append(name,text);button.addEventListener("click",()=>{$("search-dialog").close();navigate(id);});result.append(button);
  }
  if(!result.children.length){const empty=document.createElement("p");empty.className="muted";empty.textContent="No matching pages.";result.append(empty);}
}
$("view-search").addEventListener("click",()=>{$("page-query").value="";renderSearch();$("search-dialog").showModal();$("page-query").focus();});
document.addEventListener("keydown", event => {
  if (!connected || event.repeat || !(event.ctrlKey || event.metaKey) || event.altKey ||
      event.shiftKey || event.key.toLowerCase() !== "k" || document.querySelector("dialog[open]")) return;
  event.preventDefault();
  $("view-search").click();
});
$("page-query").addEventListener("input",renderSearch);
$("close-search").addEventListener("click",()=>$("search-dialog").close());
function confirmAction(message) {
  const dialog=$("confirm-dialog");
  if(dialog.open)return Promise.resolve(false);
  $("confirm-message").textContent=message;dialog.returnValue="";
  return new Promise(resolve=>{dialog.addEventListener("close",()=>resolve(dialog.returnValue==="confirm"),{once:true});dialog.showModal();});
}
const slowerPollingPages = new Set(["tunnels", "services", "failover", "settings"]);
function canPollPanel() {
  const focused = document.activeElement;
  const editing = focused?.closest("main") &&
    focused.matches("input:not([type=checkbox]):not([type=button]), textarea, select") &&
    !["theme", "polling"].includes(focused.id);
  return connected && !document.hidden && !editing && !document.querySelector("dialog[open]");
}
function setPolling() {
  clearTimeout(pollTimer);
  const delay = Number($("polling").value);
  if (delay > 0) {
    const schedule = () => {
      const interval = slowerPollingPages.has(activePage) ? Math.max(3 * delay, 15000) : delay;
      pollTimer = setTimeout(() => {
        if (canPollPanel()) refresh();
        schedule();
      }, interval);
    };
    schedule();
  }
  if (connected) {
    const last = $("last-sync").textContent.replace(/ · paused$/, "");
    updatePanelText($("last-sync"), last + (delay === 0 ? " · paused" : ""));
  }
}
$("theme").addEventListener("change", () => { savePreference("wildcontrol-theme", $("theme").value); applyTheme(); });
$("polling").addEventListener("change", () => { savePreference("wildcontrol-polling", $("polling").value); setPolling(); });
mediaTheme.addEventListener("change", applyTheme);
document.addEventListener("visibilitychange", () => { if (Number($("polling").value) && canPollPanel()) refresh(); });

const tableSearch = new Map();
const tablePresentations = new Map();
const serverTables = new Map();
const renderedCellContent = new WeakMap();

function tableRow(body, ...key) {
  const row = body.insertRow();
  row.dataset.key = JSON.stringify(key);
  return row;
}
function tableRows() {
  return document.createElement("tbody");
}
function serverTableRow(body, server, ...key) {
  const row = tableRow(body, ...key);
  row.dataset.server = server;
  return row;
}
function applyTableRows(id, stage) {
  const groups = serverTables.get(id);
  if (groups) applyServerTableRows(groups, stage);
  else reconcileTableRows($(id), stage);
}
function reconcileTableRows(body, stage) {
  const remaining = new Map([...stage.rows].map(row => [row.dataset.key, row]));
  for (const current of [...body.rows]) {
    const next = remaining.get(current.dataset.key);
    if (!next) {
      current.remove();
      continue;
    }
    remaining.delete(current.dataset.key);
    if (current.cells.length !== next.cells.length) {
      current.replaceWith(next);
      continue;
    }
    for (const [index, fresh] of [...next.cells].entries()) {
      const cell = current.cells[index];
      const markup = fresh.outerHTML;
      if (renderedCellContent.get(cell) === markup) {
        const buttons = fresh.querySelectorAll("button");
        cell.querySelectorAll("button").forEach((button, index) => { button.onclick = buttons[index]?.onclick; });
        continue;
      }
      renderedCellContent.set(fresh, markup);
      cell.replaceWith(fresh);
    }
  }
  for (const row of remaining.values()) {
    for (const cell of row.cells) renderedCellContent.set(cell, cell.outerHTML);
    body.append(row);
  }
}
function makeServerTableGroup(groups, server) {
  const section = panelElement("section", "", "server-table");
  section.dataset.table = groups.body.id;
  const heading = panelElement("h3", "");
  const identifier = panelElement("span", "", "server-table-id");
  const status = panelElement("span", "", "badge");
  const header = panelElement("header", "", "server-table-heading");
  const identity = panelElement("div", "", "server-table-identity");
  identity.append(heading, identifier);
  header.append(identity, status);
  const table = document.createElement("table");
  table.setAttribute("role", "table");
  table.append(groups.body.closest("table").tHead.cloneNode(true));
  const body = table.createTBody();
  body.setAttribute("role", "rowgroup");
  const wrapper = panelElement("div", "", "table-wrap");
  wrapper.setAttribute("role", "region");
  wrapper.tabIndex = 0;
  wrapper.append(table);
  section.append(header, wrapper);
  groups.entries.set(server, {section, heading, identifier, status, wrapper, body});
  return groups.entries.get(server);
}
function applyServerTableRows(groups, stage) {
  const buckets = new Map(), fallback = tableRows();
  for (const row of [...stage.rows]) {
    const server = row.dataset.server;
    if (!server) {
      fallback.append(row);
      continue;
    }
    if (!buckets.has(server)) buckets.set(server, tableRows());
    buckets.get(server).append(row);
  }
  reconcileTableRows(groups.body, fallback);
  for (const [server, entry] of groups.entries) {
    if (buckets.has(server)) continue;
    entry.section.remove();
    groups.entries.delete(server);
  }
  const nodes = new Map(availableNodes.map(node => [node.id, node]));
  const name = id => nodes.get(id)?.display_name || id;
  const servers = [...buckets.keys()].sort((a, b) => name(a).localeCompare(name(b)) || a.localeCompare(b));
  let preceding = null;
  for (const server of servers) {
    const entry = groups.entries.get(server) || makeServerTableGroup(groups, server);
    const node = nodes.get(server), label = name(server);
    updatePanelText(entry.heading, label);
    updatePanelText(entry.identifier, server);
    entry.identifier.hidden = label === server;
    updatePanelText(entry.status, node ? (node.online ? "Online" : "Offline") : "Unreported");
    entry.status.classList.toggle("ok", Boolean(node?.online));
    entry.status.classList.toggle("warn", Boolean(node && !node.online));
    entry.wrapper.setAttribute("aria-label", `${label} · ${groups.title}`);
    const next = preceding ? preceding.nextElementSibling : groups.container.firstElementChild;
    if (next !== entry.section) groups.container.insertBefore(entry.section, next);
    preceding = entry.section;
    reconcileTableRows(entry.body, buckets.get(server));
  }
}
function observeTablePresentation(body, draw) {
  if (!tablePresentations.has(body.id)) tablePresentations.set(body.id, []);
  tablePresentations.get(body.id).push(draw);
}
function initTables() {
  for (const table of document.querySelectorAll("table")) {
    const body = table.tBodies[0];
    table.setAttribute("role", "table");
    table.tHead.setAttribute("role", "rowgroup"); body.setAttribute("role", "rowgroup");
    for (const row of table.tHead.rows) {
      row.setAttribute("role", "row");
      for (const header of row.cells) { header.scope = "col"; header.setAttribute("role", "columnheader"); }
    }
    const title = table.closest(".panel").querySelector("h2").textContent;
    const wrapper = document.createElement("div");
    wrapper.className = "table-wrap";
    wrapper.setAttribute("aria-label", `${title} table`);
    wrapper.setAttribute("role", "region");
    wrapper.tabIndex = 0;
    table.before(wrapper); wrapper.append(table);
    const tools = document.createElement("div"); tools.className = "table-tools";
    const search = document.createElement("input"); search.type = "search"; search.placeholder = "Filter records…";
    search.setAttribute("aria-label", `Filter ${body.id.replaceAll("-", " ")}`);
    const count = document.createElement("span"); count.className = "table-count";
    tools.append(search, count); wrapper.before(tools);
    tableSearch.set(body.id, {search, count});
    if (table.hasAttribute("data-by-server")) {
      const container = panelElement("div", "", "server-tables");
      const noMatches = panelElement("p", "No matching records.", "muted server-table-empty");
      noMatches.hidden = true;
      wrapper.after(container, noMatches);
      serverTables.set(body.id, {title, body, wrapper, container, noMatches, entries: new Map()});
    }
    search.addEventListener("input", () => decorateTableSet(body));
  }
}
function decorateTable(body, query = tableSearch.get(body.id)?.search.value.trim().toLocaleLowerCase() || "", serverMatches = false) {
  for (const draw of tablePresentations.get(body.id) || []) draw();
  const headers = [...body.closest("table").tHead.rows[0].cells].map(cell => cell.textContent);
  let visible = 0, total = 0;
  for (const row of body.rows) {
    row.setAttribute("role", "row");
    let column = 0;
    for (const cell of row.cells) {
      cell.setAttribute("role", "cell");
      cell.dataset.label = headers[column] || "";
      column += cell.colSpan;
      if (cell.children.length > 1 && !cell.classList.contains("actions")) {
        const stack = document.createElement("div"); stack.className = "cell-stack";
        stack.append(...cell.childNodes); cell.append(stack);
      }
    }
    const empty = row.cells.length === 1 && row.cells[0].colSpan > 1;
    const match = serverMatches || !query || (!empty && row.textContent.toLocaleLowerCase().includes(query)) ||
      (empty && !body.closest(".server-table"));
    row.hidden = !match;
    if (!empty) { total++; if (match) visible++; }
  }
  return {visible, total};
}
function decorateTableSet(body) {
  const filter = tableSearch.get(body.id);
  const query = filter?.search.value.trim().toLocaleLowerCase() || "";
  let {visible, total} = decorateTable(body, query);
  const groups = serverTables.get(body.id);
  if (groups) {
    let shown = 0;
    for (const [server, entry] of groups.entries) {
      const match = server.toLocaleLowerCase().includes(query) ||
        entry.heading.textContent.toLocaleLowerCase().includes(query);
      const result = decorateTable(entry.body, query, match);
      entry.section.hidden = Boolean(query && !match && !result.visible);
      if (!entry.section.hidden) shown++;
      visible += result.visible;
      total += result.total;
    }
    groups.wrapper.hidden = groups.entries.size > 0;
    groups.noMatches.hidden = !groups.entries.size || shown > 0;
  }
  if (filter) filter.count.textContent = query ? `${visible} of ${total}` : `${total} ${total === 1 ? "record" : "records"}`;
}
function decorateTables() { for (const body of document.querySelectorAll("tbody[id]")) decorateTableSet(body); }
function currentRowFocus() {
  const button = document.activeElement?.closest("tbody button");
  if (!button) return null;
  return {body: button.closest("tbody"), row: button.closest("tr").dataset.key, label: button.textContent};
}
function restoreRowFocus(focus) {
  if (!focus?.body.isConnected) return;
  const row = [...focus.body.rows].find(row => row.dataset.key === focus.row && !row.hidden);
  [...(row?.querySelectorAll("button") || [])].find(button => button.textContent === focus.label && !button.disabled)?.focus({preventScroll: true});
}

const choiceLists = new Map();
function initChoices() {
  for (const select of document.querySelectorAll("select[multiple]")) {
    const list = document.createElement("div"), count = document.createElement("span");
    list.className = "choice-list"; count.className = "choice-count";
    select.after(list, count);
    select.hidden = true;
    const required = select.required;
    select.required = false;
    choiceLists.set(select.id, {list, count, rows: new Map()});
    if (required) select.form.addEventListener("submit", event => {
      if (select.selectedOptions.length) return;
      event.preventDefault(); event.stopImmediatePropagation();
      formFeedback(select.form, "Select at least one available option before submitting.", "error");
      list.querySelector("input")?.focus();
    }, true);
    select.form.addEventListener("reset", () => queueMicrotask(() => syncChoiceList(select)));
    syncChoiceList(select);
  }
}
function syncChoiceList(select) {
  const state = choiceLists.get(select.id);
  if (!state) return;
  const options = [...select.options];
  const available = new Set(options.map(option => option.value));
  for (const [value, row] of state.rows) {
    if (!available.has(value)) {
      row.label.remove();
      state.rows.delete(value);
    }
  }
  if (options.length) state.list.querySelector(".choice-empty")?.remove();
  for (const option of options) {
    let row = state.rows.get(option.value);
    if (!row) {
      const label = document.createElement("label");
      const checkbox = document.createElement("input");
      const text = document.createElement("span");
      checkbox.type = "checkbox"; checkbox.value = option.value;
      checkbox.addEventListener("change", () => {
        const selected = [...select.options].find(item => item.value === checkbox.value);
        const limit = {"service-exits": 8, "route-candidates": 16}[select.id];
        if (checkbox.checked && select.selectedOptions.length >= limit) {
          checkbox.checked = false; formFeedback(select.form, `Select no more than ${limit} candidates.`, "error"); return;
        }
        if (selected) selected.selected = checkbox.checked;
        formFeedback(select.form, "");
        syncChoiceList(select);
        select.dispatchEvent(new Event("change", {bubbles: true}));
      });
      label.append(checkbox, text); state.list.append(label);
      row = {label, checkbox, text};
      state.rows.set(option.value, row);
    }
    if (row.text.textContent !== option.textContent) row.text.textContent = option.textContent;
    row.checkbox.checked = option.selected;
  }
  if (!options.length && !state.list.children.length) {
    state.list.append(panelElement("p", "No available candidates", "muted choice-empty"));
  }
  updatePanelText(state.count, `${select.selectedOptions.length} selected`);
}
function replaceOptions(select, choices) {
  const wanted = new Map(choices);
  const selected = select.value;
  for (const option of [...select.options]) {
    if (!wanted.has(option.value)) {
      option.remove();
      continue;
    }
    const label = wanted.get(option.value);
    if (option.textContent !== label) option.textContent = label;
    wanted.delete(option.value);
  }
  for (const [value, label] of wanted) select.add(new Option(label, value));
  if (!select.multiple) {
    if (choices.some(([value]) => value === selected)) select.value = selected;
    else select.selectedIndex = 0;
  }
  syncChoiceList(select);
}
function finishProgress() {
  if (foregroundRequests.size) return;
  clearTimeout(progressDelay);
  progressDelay = null;
  $("top-progress").removeAttribute("data-busy");
}
async function api(path, credential, payload, foreground = Boolean(payload), download = false) {
  const current = generation;
  const request = {};
  if (foreground) {
    foregroundRequests.add(request);
    if (foregroundRequests.size === 1) {
      progressDelay = setTimeout(() => {
        $("top-progress").setAttribute("data-busy", "");
      }, 180);
    }
  }
  try {
    const multipart = payload instanceof FormData;
    const response = await fetch(path, {
      method: payload ? "POST" : "GET",
      headers: multipart ? { "Authorization": "Bearer " + credential } :
        { "Authorization": "Bearer " + credential, "Content-Type": "application/json" },
      body: multipart ? payload : payload ? JSON.stringify(payload) : undefined,
      cache: "no-store", redirect: "error",
      signal: payload ? undefined : AbortSignal.timeout(20000)
    });
    if (!response.ok) {
      const error = new Error((await response.text()).trim() || "HTTP " + response.status);
      error.status = response.status;
      throw error;
    }
    if (path === "/v1/nodes" && generation === current && credential === token) {
      const version = response.headers.get("X-WildControl-Version") || "Unavailable";
      updatePanelText($("panel-version"), "WildControl " + version);
      updatePanelText($("settings-version"), version);
    }
    if (download) {
      const filename = response.headers.get("Content-Disposition")?.match(/filename=(wildpaqet-\d{8}T\d{6}Z\.wpaqbackup)$/)?.[1];
      return {file: await response.blob(), filename: filename || "wildpaqet.wpaqbackup"};
    }
    return await response.json();
  } catch (error) {
    if (error.name === "TimeoutError") throw new Error("Controller request timed out.");
    throw error;
  } finally {
    if (foregroundRequests.delete(request)) finishProgress();
  }
}
function cell(row, value, style = "") {
  const td = row.insertCell(); td.textContent = value ?? "—"; td.className = style; return td;
}
function emptyRow(table, columns, message) {
  const td = cell(tableRow(table), message, "muted"); td.colSpan = columns;
}
function actionButton(container, label, action, danger = false) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = label;
  if (danger) button.className = "danger";
  button.onclick = action;
  container.append(button);
  return button;
}
async function perform(path, payload, message) {
  if (!token || !connected) return;
  const button = document.activeElement?.closest("button");
  const current = generation;
  if (!await confirmAction(message)) return;
  if (generation !== current || !token || !connected) return;
  if (button) button.disabled = true;
  notice("Submitting operation…");
  try {
    await api(path, token, payload);
    if (generation !== current) return;
    notice("Operation accepted. Track progress in Operations.");
    await refresh(true);
  } catch (err) { if (generation === current) notice(err.message, "error"); }
  finally { if (button?.isConnected) button.disabled = false; }
}
function formFeedback(form, message, kind = "info") {
  let feedback = form.querySelector(".form-feedback");
  if (!feedback) { feedback = document.createElement("p"); feedback.className = "form-feedback wide"; feedback.setAttribute("role", "status"); form.append(feedback); }
  feedback.textContent = message; feedback.dataset.kind = kind; feedback.hidden = !message;
}
async function submitMutation(form, path, payload, message, onSuccess = () => {}) {
  if (!token || !connected || form.dataset.submitting) return;
  const current = generation, button = form.querySelector('button[type="submit"], button:not([type])');
  form.dataset.submitting = "true";
  if (button) button.disabled = true;
  formFeedback(form, "Submitting…");
  try {
    const result = await api(path, token, payload);
    if (generation !== current) return;
    onSuccess(result);
    formFeedback(form, message);
    notice(message);
    await refresh(true);
  } catch (error) {
    if (generation === current) { formFeedback(form, error.message, "error"); notice(error.message, "error"); }
  } finally {
    delete form.dataset.submitting;
    if (button) button.disabled = false;
  }
}
const panelBackupExport = $("panel-backup-export");
const panelBackupImport = $("panel-backup-import");
const panelBackupRestore = $("panel-backup-restore");
let reviewedPanelBackup = null;
let panelBackupRevision = 0;
function showPanelBackupReview(review) {
  reviewedPanelBackup = review;
  const summary = $("panel-backup-preview");
  summary.replaceChildren();
  summary.hidden = !review;
  panelBackupRestore.disabled = !review || Boolean(review.restore_block);
  if (!review) return;
  summary.append(
    panelElement("p", `Created ${new Date(review.created_at).toLocaleString()} · Controller ${review.controller_version}`),
    panelElement("p", `${review.nodes} servers · ${review.tunnels} tunnels · ${review.services} services · ${review.entry_groups} entry groups · ${review.jobs} operations`)
  );
  if (review.restore_block) summary.append(panelElement("p", review.restore_block, "notice"));
}
panelBackupExport.addEventListener("submit", async event => {
  event.preventDefault();
  if (!token || !connected || panelBackupExport.dataset.submitting) return;
  const {passphrase, confirmation} = Object.fromEntries(new FormData(panelBackupExport));
  if (passphrase !== confirmation) {
    formFeedback(panelBackupExport, "The passphrases do not match.", "error");
    return;
  }
  const current = generation;
  const button = panelBackupExport.querySelector('button[type="submit"]');
  panelBackupExport.dataset.submitting = "true";
  button.disabled = true;
  formFeedback(panelBackupExport, "Creating encrypted backup…");
  try {
    const {file, filename} = await api("/v1/backup/export", token, {passphrase}, true, true);
    if (generation !== current) return;
    const url = URL.createObjectURL(file);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    panelBackupExport.reset();
    formFeedback(panelBackupExport, "Encrypted backup download started.");
  } catch (error) {
    if (generation === current) formFeedback(panelBackupExport, error.message, "error");
  } finally {
    delete panelBackupExport.dataset.submitting;
    button.disabled = false;
  }
});
panelBackupImport.addEventListener("input", () => {
  panelBackupRevision++;
  showPanelBackupReview(null);
  formFeedback(panelBackupImport, "");
});
async function submitPanelBackup(restore) {
  if (!token || !connected || panelBackupImport.dataset.submitting || !panelBackupImport.reportValidity()) return;
  const revision = panelBackupRevision, current = generation;
  const review = reviewedPanelBackup;
  if (restore) {
    if (!review || review.restore_block ||
        !await confirmAction("Restore this backup into the empty Controller? Its saved enrollments will become active. Keep the original Controller isolated.") ||
        current !== generation || revision !== panelBackupRevision || panelBackupImport.dataset.submitting) return;
  }
  const payload = new FormData(panelBackupImport);
  if (payload.get("backup").size > 32 * 1024 * 1024) {
    formFeedback(panelBackupImport, "Select a backup file up to 32 MiB.", "error");
    return;
  }
  if (restore) payload.set("confirmation", review.digest);
  const previewButton = panelBackupImport.querySelector('button[type="submit"]');
  panelBackupImport.dataset.submitting = "true";
  previewButton.disabled = panelBackupRestore.disabled = true;
  formFeedback(panelBackupImport, restore ? "Restoring panel state…" : "Validating the backup…");
  try {
    const result = await api(restore ? "/v1/backup/restore" : "/v1/backup/preview", token, payload);
    if (current !== generation) return;
    if (restore) {
      panelBackupImport.reset();
      showPanelBackupReview(null);
      formFeedback(panelBackupImport, "Panel state restored. Reconnect the Agents to refresh live status.");
      await refresh(true);
    } else if (revision === panelBackupRevision) {
      showPanelBackupReview(result);
      formFeedback(panelBackupImport, "Backup validated.");
    }
  } catch (error) {
    if (current === generation && (restore || revision === panelBackupRevision)) {
      showPanelBackupReview(null);
      formFeedback(panelBackupImport, error.message, "error");
    }
  } finally {
    delete panelBackupImport.dataset.submitting;
    previewButton.disabled = false;
  }
}
panelBackupImport.addEventListener("submit", event => { event.preventDefault(); submitPanelBackup(false); });
panelBackupRestore.addEventListener("click", () => submitPanelBackup(true));
const engineNames = {wildpaqet: "WildPaqet", wildguard: "WildGuard", wildspeed: "WildSpeed", wildback: "WildBack"};
const formatProbeSpeed = value => Number.isFinite(value) ? (value / 8).toFixed(2) + " MB/s" : "—";
const poolLabel = engine => engine === "wildback" ? "native pool connections" : "healthy lanes";
const hasPoolTelemetry = (engine, value) => !!value && (engine !== "wildguard" || value.total_pool > 0);
const sampleKey = (node, instance, engine) => JSON.stringify([node, instance, engine]);
function formatBytes(bytes) {
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let unit = 0;
  while (bytes >= 1000 && unit < units.length - 1) {
    bytes /= 1000;
    unit++;
  }
  return bytes.toFixed(unit > 0 && bytes < 10 ? 1 : 0) + " " + units[unit];
}
const validByteCount = count => Number.isSafeInteger(count) && count >= 0;
function trafficReports(nodes) {
  const reports = [];
  for (const node of nodes) {
    const at = Date.parse(node.last_seen);
    if (!node.online || !Number.isFinite(at)) continue;
    const counters = {};
    for (const instance of node.instances || []) {
      const tx = instance.telemetry?.tx_bytes, rx = instance.telemetry?.rx_bytes;
      const key = sampleKey(node.id, instance.id, instance.engine);
      counters[key] = validByteCount(tx) && validByteCount(rx) ? {tx, rx} : null;
    }
    reports.push({id: node.id, at, counters});
  }
  return reports;
}
function updateLiveTraffic(reports) {
  const samples = new Map();
  for (const {at, counters} of reports) {
    for (const [key, counter] of Object.entries(counters)) {
      if (!counter) continue;
      const {tx, rx} = counter;
      const previous = trafficSamples.get(key);
      const sample = {at, tx, rx, rate: null};
      if (previous && at <= previous.at) {
        samples.set(key, previous);
        continue;
      }
      if (previous && at - previous.at <= 120000 && tx >= previous.tx && rx >= previous.rx) {
        sample.rate = (tx - previous.tx + rx - previous.rx) * 1000 / (at - previous.at);
      }
      samples.set(key, sample);
    }
  }
  trafficSamples = samples;
}
function renderArchivedTraffic(nodes) {
  let saved = [];
  try {
    const recent = JSON.parse(localStorage.getItem(archivedTrafficKey));
    if (Array.isArray(recent)) saved = recent.filter(entry => Array.isArray(entry));
    else {
      const legacy = JSON.parse(localStorage.getItem("wildcontrol-traffic:" + location.origin));
      if (legacy?.v === 1 && legacy.totals && typeof legacy.totals === "object") saved = Object.entries(legacy.totals);
    }
  } catch { /* storage is optional for archived totals */ }
  const archive = new Map(saved);
  const items = [];
  for (const node of nodes) {
    const entry = archive.get(node.id);
    if (!validByteCount(entry?.tx) || !validByteCount(entry?.rx)) continue;
    items.push(panelElement("li", `${node.display_name || node.id} · TX ${formatBytes(entry.tx)} · RX ${formatBytes(entry.rx)}`));
  }
  $("archived-traffic-list").replaceChildren(...items);
  $("archived-traffic").hidden = !items.length;
}
function updateControllerTraffic(nodes) {
  controllerTrafficAvailable = nodes.every(node => Object.hasOwn(node, "traffic"));
  if (controllerTrafficAvailable) {
    trafficLedger = new Map(nodes.filter(node => node.traffic).map(node => [node.id, {
      tx: node.traffic.tx, rx: node.traffic.rx, instances: new Map(Object.entries(node.traffic.instances))
    }]));
  }
  $("traffic-storage-unavailable").hidden = controllerTrafficAvailable;
}
function renderTrafficTotals(nodes) {
  const table = tableRows();
  let tx = 0, rx = 0;
  for (const node of nodes) {
    const totals = trafficLedger.get(node.id);
    if (!totals) continue;
    tx += totals.tx;
    rx += totals.rx;
  }
  const combined = tx + rx;
  for (const node of nodes) {
    const totals = trafficLedger.get(node.id);
    if (!totals) continue;
    const row = tableRow(table, node.id);
    cell(row, node.display_name || node.id);
    cell(row, formatBytes(totals.tx));
    cell(row, formatBytes(totals.rx));
    const total = totals.tx + totals.rx;
    cell(row, formatBytes(total));
    const share = combined > 0 ? 100 * total / combined : 0;
    const shareCell = cell(row, "");
    const meter = panelElement("span", "", "meter");
    meter.setAttribute("aria-hidden", "true");
    meter.style.setProperty("--v", `${share}%`);
    meter.append(document.createElement("i"));
    const display = panelElement("div", "", "meter-cell");
    display.append(meter, panelElement("span", share.toFixed(1) + "%", "meter-value"));
    shareCell.append(display);
  }
  const hasTotals = table.rows.length > 0;
  updatePanelText($("fleet-traffic-tx"), hasTotals ? formatBytes(tx) : "—");
  updatePanelText($("fleet-traffic-rx"), hasTotals ? formatBytes(rx) : "—");
  updatePanelText($("fleet-traffic-sum"), hasTotals ? formatBytes(combined) : "—");
  $("reset-traffic").disabled = !hasTotals || !controllerTrafficAvailable || trafficResetBusy;
  if (!hasTotals) emptyRow(table, 5, "Waiting for server reports with traffic counters.");
  applyTableRows("observed-traffic", table);
  decorateTableSet($("observed-traffic"));
  overviewWidgets.updateTraffic();
}
$("reset-traffic").addEventListener("click", async () => {
  const current = generation, button = $("reset-traffic");
  if (!connected || button.disabled || !await confirmAction("Reset the Controller traffic totals for all browsers?")) return;
  if (generation !== current || !connected) return;
  trafficResetBusy = true;
  button.disabled = true;
  try {
    await api("/v1/traffic/reset", token, {});
    if (generation === current) await refresh(true);
  } catch (err) {
    if (generation === current) notice(err.message, "error");
  } finally {
    if (generation === current) {
      trafficResetBusy = false;
      button.disabled = !controllerTrafficAvailable || !trafficLedger.size;
    }
  }
});
function panelElement(tag, text, className = "") {
  const element = document.createElement(tag);
  element.textContent = text;
  if (className) element.className = className;
  return element;
}
function renderLivePaths(nodes, tunnels) {
  const rates = new Map();
  const active = tunnels.filter(tunnel => tunnel.state === "active" && !tunnel.deleting);
  for (const tunnel of active) {
    const entry = trafficSamples.get(sampleKey(tunnel.entry, tunnel.id, tunnel.engine));
    const exit = trafficSamples.get(sampleKey(tunnel.exit, tunnel.id, tunnel.engine));
    const rate = entry?.rate ?? exit?.rate;
    if (rate != null) rates.set(tunnel.id, rate);
  }
  const total = [...rates.values()].reduce((sum, rate) => sum + rate, 0);
  updatePanelText($("throughput"), rates.size ? formatBytes(total) + "/s" : "—");
  updatePanelText($("throughput-detail"), rates.size
    ? rates.size + " of " + active.length + " active tunnels measured"
    : active.length ? "Waiting for consecutive server reports" : "No active tunnels");
  drawLivePaths(nodes, tunnels, rates);
  const flow = total > 0 ? "active" : "idle";
  if ($("network-flow").dataset.flow !== flow) $("network-flow").dataset.flow = flow;
  return rates.size ? total / 1e6 : null;
}
const engineRows = new Map();
function renderOverview(nodes = [], jobs = [], tunnels = [], groups = [], hasData = false) {
  const engines = $("engine-health");
  for (const [engine, name] of Object.entries(engineNames)) {
    const instances = nodes.flatMap(node => (node.instances || []).filter(item => item.engine === engine).map(item => ({item, online: node.online})));
    const reporting = instances.filter(({item, online}) => online && hasPoolTelemetry(item.engine, item.telemetry));
    const active = instances.filter(({item, online}) => online && item.state === "active").length;
    const lanes = reporting.reduce((total, {item}) => total + item.telemetry.total_pool, 0);
    const healthy = reporting.reduce((total, {item}) => total + item.telemetry.healthy_pool, 0);
    if (!engineRows.has(engine)) {
      const row = panelElement("div", "", "engine-row");
      const state = panelElement("span", "", "engine-state");
      const detail = document.createElement("small");
      const meter = panelElement("div", "", "meter");
      meter.setAttribute("aria-hidden", "true");
      meter.append(document.createElement("i"));
      row.append(panelElement("span", name, "engine-name"), state, detail, meter);
      engines.append(row);
      engineRows.set(engine, {state, detail, meter});
    }
    const {state, detail, meter} = engineRows.get(engine);
    updatePanelText(state, !hasData ? "Awaiting connection" : !instances.length ? "No instances" : `${active}/${instances.length} active`);
    state.classList.toggle("online", active > 0);
    state.classList.toggle("muted", active === 0);
    updatePanelText(detail, reporting.length ? `${healthy}/${lanes} ${poolLabel(engine)} · ${reporting.length} reporting` : "No native pool telemetry reported");
    const count = lanes || instances.length, available = lanes ? healthy : active;
    const level = !count ? "idle" : available === count ? "ok" : available ? "warn" : "crit";
    const width = (count ? Math.min(100, 100 * available / count) : 0) + "%";
    if (meter.dataset.level !== level) meter.dataset.level = level;
    if (meter.style.getPropertyValue("--v") !== width) meter.style.setProperty("--v", width);
  }
  const routes = nodes.flatMap(node => node.routes || []);
  updatePanelText($("active-tunnels"), hasData ? `${tunnels.filter(t => t.state === "active").length}/${tunnels.length}` : "—");
  updatePanelText($("ready-routes"), hasData ? `${routes.filter(r => r.ready).length}/${routes.length}` : "—");
  updatePanelText($("ready-groups"), hasData ? `${groups.filter(g => g.ready >= 2 && !g.vip_conflict).length}/${groups.length}` : "—");
  updatePanelText($("failed-jobs"), hasData ? jobs.filter(j => j.state === "failed").length : "—");
  const pending = jobs.filter(j => j.state === "pending").length;
  updatePanelText($("nav-pending"), pending);
  $("nav-pending").hidden = !pending;
  const online=nodes.filter(n=>n.online).length, lanes=nodes.flatMap(n=>n.online?(n.instances||[]):[]).filter(i=>i.engine!=="wildback").reduce((sum,i)=>sum+(i.telemetry?.healthy_pool||0),0);
  updatePanelText($("flow-nodes"), hasData ? `${online}/${nodes.length}` : "—");
  updatePanelText($("flow-lanes"), hasData ? lanes : "—");
  updatePanelText($("flow-state"), hasData ? "Reporting" : "Awaiting data");
}

function operationTime(value) {
  const time = new Date(value);
  return Number.isFinite(time.getTime()) && time.getFullYear() > 2000 ? time.toLocaleString() : "—";
}

function renderOperationIssues() {
  const rows = tableRows();
  const sources = [...operationIssues, ...installerIssues];
  if (connectionIssue) sources.push(connectionIssue);
  if (updaterIssue) sources.push(updaterIssue);
  for (const {key, source, node, resource, reason} of sources) {
    const row = tableRow(rows, ...key);
    cell(row, source);
    cell(row, node);
    cell(row, resource);
    cell(row, reason, "failed");
  }
  if (!rows.rows.length) emptyRow(rows, 4, "No current issues reported.");
  applyTableRows("operation-issues", rows);
  decorateTableSet($("operation-issues"));
}

function collectOperationIssues(nodes, jobs, tunnels, groups, services, removals) {
  const issues = [];
  const add = (source, key, node, resource, reason) => issues.push({source, key: [source, ...key], node, resource, reason});
  const reportedRoutes = new Set();
  const byNode = new Map(nodes.map(node => [node.id, node]));
  const byJob = new Map(jobs.map(job => [job.id, job]));
  for (const node of nodes) {
    if (!node.online) {
      const last = operationTime(node.last_seen);
      add("Agent", [node.id], node.id, "Heartbeat", last === "—" ?
        "No heartbeat has been received from this Agent." : `No recent heartbeat. Last report: ${last}.`);
    } else {
      for (const instance of node.instances || []) {
        if (instance.error || instance.state === "failed") {
          add("Engine", [node.id, instance.id], node.id, instance.id,
            instance.error || `${engineNames[instance.engine] || instance.engine} service reports failed. See its operation or inspect its logs.`);
        }
      }
    }
    for (const route of node.routes || []) {
      reportedRoutes.add(JSON.stringify([node.id, route.id]));
      if (node.online && route.ready && !route.reason?.startsWith("TCP forwarding failed: ")) continue;
      const listener = route.spec?.listen ? ` · ${route.spec.listen} · ${route.spec.protocol || "tcp"}` : "";
      const reason = node.online ? route.reason || "Agent reports the port is not ready without a detailed cause." :
        `Entry Agent has stopped reporting; port readiness is unknown. Last report: ${operationTime(node.last_seen)}.`;
      add("Public port", [node.id, route.id], node.id, route.id + listener, reason);
    }
  }
  for (const tunnel of tunnels) {
    if (tunnel.error || tunnel.state === "failed" || tunnel.state?.endsWith("_failed")) {
      add("Tunnel", [tunnel.id], `${tunnel.entry} → ${tunnel.exit}`, tunnel.id,
        tunnel.error || `Tunnel status: ${tunnel.state.replaceAll("_", " ")}.`);
    } else if (tunnel.state === "active") {
      for (const id of [tunnel.entry, tunnel.exit]) {
        const node = byNode.get(id);
        if (!node?.online) continue;
        const instance = node.instances?.find(item => item.id === tunnel.id);
        if (!instance || ["inactive", "failed"].includes(instance.state)) {
          add("Tunnel", [tunnel.id, id], id, tunnel.id, instance?.error ||
            (instance ? `An active tunnel's engine reports ${instance.state}.` : "The Agent no longer reports this active tunnel instance."));
        }
      }
    }
  }
  for (const service of services) for (const port of service.ports || []) {
    const missing = !reportedRoutes.has(JSON.stringify([service.entry, port.route.id]));
    const publication = byJob.get(port.route_job);
    const failed = port.state === "failed" || publication?.state === "failed";
    if (!port.error && !failed && !(port.state === "published" && missing)) continue;
    add("Service", [service.id, port.route.id], service.entry, `${service.id} · ${port.route.listen}`,
      publication?.error || port.error || (failed ? "Publication failed. The Agent did not provide further detail." :
        "The Controller marked the port published, but the entry Agent has not reported its listener."));
  }
  for (const group of groups) {
    if (group.vip_conflict) add("Failover", [group.id], group.id, group.listen, "Multiple entries report ownership of the virtual IP.");
    for (const member of group.status || []) {
      if (member.error) add("Failover", [group.id, member.node], member.node, group.id, member.error);
    }
  }
  for (const plan of removals) {
    if (plan.error) add("Cleanup", [plan.id], "—", plan.target, plan.error);
  }
  operationIssues = issues;
  renderOperationIssues();
}

function renderRouteIncidents(events) {
  const rows = tableRows();
  for (const event of events) {
    const row = tableRow(rows, event.node, event.route, event.started_at);
    cell(row, event.node);
    cell(row, event.route);
    cell(row, event.listener);
    cell(row, operationTime(event.started_at));
    cell(row, event.ended_at ? operationTime(event.ended_at) : "Ongoing", event.ended_at ? "muted" : "failed");
    cell(row, event.reason);
  }
  if (!rows.rows.length) emptyRow(rows, 6, "No public port incidents recorded.");
  applyTableRows("route-incidents", rows);
  decorateTableSet($("route-incidents"));
}

async function refreshOperationDetails() {
  if (!connected || activePage !== "operations" || incidentPoll) return;
  const current = generation, request = {};
  incidentPoll = request;
  refreshInstaller();
  refreshUpdates();
  try {
    const events = await api("/v1/operations/route-incidents", token);
    if (generation === current && incidentPoll === request) {
      renderRouteIncidents(events);
      $("incident-status").textContent = "";
    }
  } catch (error) {
    if (generation === current && incidentPoll === request) {
      $("incident-status").textContent = `Could not refresh public port history: ${error.message}`;
    }
  } finally {
    if (incidentPoll === request) incidentPoll = null;
  }
}

$("clear-operation-history").addEventListener("click", async event => {
  const button = event.currentTarget, current = generation;
  if (!connected || !token || button.disabled ||
      !await confirmAction("Permanently delete completed operation logs and ended port incidents? Active issues and deployment or cleanup records are kept.") ||
      generation !== current) return;
  button.disabled = true;
  // Ignore any in-flight history read from before the clear.
  incidentPoll = null;
  try {
    const result = await api("/v1/operations/clear-history", token, {});
    if (generation !== current) return;
    notice(`Deleted ${result.deleted_jobs} operation records and ${result.deleted_incidents} ended port incidents. Cleared ${result.cleared_inspections} saved inspections.`);
    incidentPoll = null;
    await refresh(true);
  } catch (error) {
    if (generation === current) notice(error.message, "error");
  } finally {
    button.disabled = false;
  }
});

const pendingAutoFailover = new Set();
function autoFailoverCheckbox(controls, label, path, enabled, applied, blocked, error) {
  const input = document.createElement("input");
  input.type = "checkbox";
  input.checked = enabled;
  input.disabled = blocked || pendingAutoFailover.has(path);
  const field = panelElement("label", "", "check");
  field.append(input, document.createTextNode(label + (enabled !== applied ? error ? " (not applied)" : " (awaiting Agent)" : "")));
  if (enabled !== applied && error) field.title = error;
  controls.append(field);
  const submit = async desired => {
    if (!connected || pendingAutoFailover.has(path)) return;
    const current = generation;
    pendingAutoFailover.add(path);
    input.disabled = true;
    try {
      await api(path, token, {enabled: desired});
      if (current === generation) notice("Automatic failover update queued for the Entry Agent.");
    } catch (error) {
      if (current === generation) {
        input.checked = enabled;
        notice(error.message, "error");
      }
    } finally {
      pendingAutoFailover.delete(path);
      input.disabled = blocked;
      if (current === generation) await refresh(true);
    }
  };
  input.addEventListener("change", () => submit(input.checked));
  if (enabled !== applied && error && !blocked) actionButton(controls, "Retry failover setting", () => submit(enabled));
}
function serverAutoFailoverCheckbox(controls, plan, node, jobs, label) {
  const enabled = plan.ports.every(mapping => !mapping.route.entry_standby_disabled);
  const applied = plan.ports.every(mapping => {
    const spec = node?.routes?.find(route => route.id === mapping.route.id)?.spec;
    return spec && !spec.entry_standby_disabled;
  });
  const blocked = !node?.online || !node.route_automation || plan.ports.some(mapping =>
    !node.routes?.some(route => route.id === mapping.route.id && route.spec) ||
    mapping.state === "provisioning" || pendingRouteOperation(jobs, plan.entry, mapping.route.id));
  const failed = jobs.find(job => job.state === "failed" && plan.ports.some(mapping => mapping.route_job === job.id));
  autoFailoverCheckbox(controls, label, `/v1/standby/${encodeURIComponent(plan.id)}/auto-failover`, enabled, applied, blocked, failed?.error);
}
function render(nodes, jobs, tunnels, groups, services, removals) {
  const focus = currentRowFocus();
  availableNodes = nodes;
  removalPlans = removals;
  const inventory = tableRows(), operations = tableRows();
  const openInspections = new Map([...$("jobs").querySelectorAll("details[open]")].map(details => {
    const log = details.querySelector("pre");
    return [details.dataset.job, {top: log.scrollTop, left: log.scrollLeft}];
  }));
  let instances = 0, healthy = 0, total = 0, telemetry = 0;
  const pendingNodes = new Set(jobs.filter(j => j.state === "pending").map(j => j.node));
  const resources = tableRows();
  for (const node of nodes) {
    const resourceRow = serverTableRow(resources, node.id, node.id);
    const resource = node.online ? node.resources : null;
    cell(resourceRow, node.tunnel_host || "—");
    cell(resourceRow, node.core_version || "—");
    cell(resourceRow, resource?.cpu_percent != null ? `${resource.cpu_percent.toFixed(1)}%` : "—");
    cell(resourceRow, resource?.memory_total ? `${(100 * (1 - resource.memory_available / resource.memory_total)).toFixed(1)}%` : "—");
    cell(resourceRow, resource ? resource.load_1.toFixed(2) : "—");
    cell(resourceRow, node.last_seen && new Date(node.last_seen).getFullYear() > 2000 ? new Date(node.last_seen).toLocaleTimeString() : "—");
    const controls = resourceRow.insertCell();
    controls.className = "actions";
    if (node.tunnel_host && node.online) actionButton(controls, "Edit", () => editServer(node));
    actionButton(controls, "Delete server", () => removeManagedServer(node.id), true);
    if (node.panel_enrolled) actionButton(controls, "Emergency revoke", () =>
      perform(`/v1/nodes/${encodeURIComponent(node.id)}/revoke`, {}, `Revoke ${node.id} management credentials? Existing engines may continue running.`), true);
    actionButton(controls, "Retry connection", () => reconnectServer(node.id));
    for (const plan of services) {
      if (plan.primary && plan.entry === node.id) serverAutoFailoverCheckbox(controls, plan, node, jobs, `Auto failover · ${plan.id}`);
    }
    if (!node.instances?.length) {
      const row = serverTableRow(inventory, node.id, null);
      cell(row, node.online ? "No native instances reported." : "This server is offline.").colSpan = 8;
    }
    for (const instance of node.instances || []) {
      instances++; const live = node.online ? instance.telemetry : null;
      const poolReported = hasPoolTelemetry(instance.engine, live);
      if (poolReported && instance.engine !== "wildback") { telemetry++; healthy += live.healthy_pool; total += live.total_pool; }
      const row = serverTableRow(inventory, node.id, instance.id); cell(row, instance.id); cell(row, instance.engine);
      cell(row, node.online ? (instance.error || instance.state) : "offline", instance.error ? "failed" : "");
      cell(row, instance.pool || "engine default"); const poolCell=cell(row, poolReported ? `${live.healthy_pool}/${live.total_pool} ${instance.engine === "wildback" ? "native" : "healthy"}` : "—");if(live&&!poolReported)poolCell.title="Native engine does not report a pool for this role";cell(row, live?.carrier || "—");
      const usage = trafficLedger.get(node.id)?.instances.get(instance.id);
      cell(row, live || usage ? `${live?.active_streams ?? "—"} / ${usage ? formatBytes(usage.tx) : "—"} / ${usage ? formatBytes(usage.rx) : "—"}` : "—");
      const actions = row.insertCell(); actions.className = "actions";
      for (const action of ["start", "stop", "probe","inspect"]) {
        const button = document.createElement("button"); button.type = "button"; button.textContent = action === "inspect" ? "Inspect" : action === "probe" ? "Test" : action === "start" ? "Start" : "Stop";
        button.disabled = !node.online || !instance.installed || pendingNodes.has(node.id) || (action === "probe" ? !instance.probe_available : action!=="inspect"&&!instance.managed);
        button.className = action === "stop" ? "danger" : "";
        button.onclick = async event => {
          const clicked = event.currentTarget;
          const current = generation;
          if (!token || !connected || !await confirmAction(`${action} ${instance.id} on ${node.id}?`)) return;
          if (generation !== current || !token || !connected) return;
          clicked.disabled = true;
          try { await api("/v1/jobs", token, { node: node.id, instance: instance.id, action }); if (generation === current) { await refresh(); notice("Operation queued. View its result in Operations."); } }
          catch (err) { if (generation === current) notice(err.message, "error"); clicked.disabled = false; }
        };
        actions.append(button);
      }
    }
  }
  if (!nodes.length) emptyRow(inventory, 8, "No servers enrolled.");
  if (!nodes.length) emptyRow(resources, 7, "No servers enrolled.");
  tunnelInventory=tunnels;
  const standbyPaths = new Map(services.flatMap(service => service.ports.flatMap(mapping =>
    mapping.route.candidates.filter(candidate => candidate.standby).map(candidate => [candidate.instance, {mapping, candidate}]))));
  const failover = serviceFailoverStatus(nodes, services);
  const rows = tableRows();
  for (const t of tunnels) {
    const row = serverTableRow(rows, t.entry, t.id);
    cell(row, t.id);
    cell(row, t.exit);
    const direction = t.settings?.direction || (t.engine === "wildback" ? "reverse" : "direct");
    const transport = row.insertCell();
    transport.append(panelElement("div", `${t.engine} · ${t.carrier}`), panelElement("div", direction, "muted"));
    const ports = row.insertCell();
    ports.append(panelElement("div", `Native ${t.settings?.tunnel_port || "—"}`), panelElement("div", t.forward || "—", "muted"));
    const state = cell(row, t.deleting ? "Deleting" : t.state, t.state === "failed" ? "failed" : "");
    const activeStandby = failover.tunnels.get(t.id);
    if (activeStandby && !t.deleting) showTrafficRole(state, activeStandby);
    else if (standbyPaths.has(t.id) && !t.deleting) {
      state.append(panelElement("div", "Standby path", "muted"));
    }
    if (t.error) state.append(panelElement("div", t.error, "failed"));
    const total = trafficLedger.get(t.entry)?.instances.get(t.id);
    cell(row, total ? `TX ${formatBytes(total.tx)} · RX ${formatBytes(total.rx)}` : "—");
    const actions=row.insertCell();actions.className="actions";
    if(t.deleting){actionButton(actions,"View deletion",()=>navigate("operations"));continue;}
    const standby = standbyPaths.get(t.id);
    if (standby) {
      const entry = nodes.find(node => node.id === t.entry);
      const spec = entry?.routes?.find(route => route.id === standby.mapping.route.id)?.spec;
      const current = spec?.candidates?.find(candidate => candidate.instance === t.id);
      const blocked = !entry?.online || !entry.route_automation || !spec || standby.mapping.state === "provisioning" ||
        Boolean(pendingRouteOperation(jobs, t.entry, standby.mapping.route.id));
      const failed = jobs.find(job => job.id === standby.mapping.route_job && job.state === "failed");
      autoFailoverCheckbox(actions, "Automatic failover", `/v1/tunnels/${encodeURIComponent(t.id)}/auto-failover`,
        !standby.candidate.standby_disabled, Boolean(current && !current.standby_disabled), blocked, failed?.error);
    }
    if (canRetryTunnel(t)) actionButton(actions, "Retry tunnel", () =>
      perform(`/v1/tunnels/${encodeURIComponent(t.id)}/retry`, {}, `Retry the failed operation on ${t.id}?`));
    else if (t.state === "active" && !t.current_job) {
      const entry = nodes.find(node => node.id === t.entry);
      const check = actionButton(actions, "Retry tunnel check", () =>
        perform("/v1/jobs", {node: t.entry, instance: t.id, action: "probe"}, `Run a new probe for ${t.id}?`));
      check.disabled = !entry?.online || !entry.instances?.some(instance => instance.id === t.id && instance.probe_available);
      if (check.disabled) check.title = "The entry Agent must be online and report an available probe.";
    }
    if(t.settings&&t.state==="active"&&t.settings.auto_setup&&!t.advanced)actionButton(actions,"Edit",()=>editQuickTunnel(t,"",true));
    if(t.settings&&!t.current_job)actionButton(actions,"Clone",()=>t.settings.auto_setup?editQuickTunnel(t):editTunnel(t));
    if(["edit_rollback_failed","edit_cleanup_failed"].includes(t.state))actionButton(actions,"Retry edit recovery",()=>perform(`/v1/tunnels/${encodeURIComponent(t.id)}/action`,{action:"retry-edit"}, "Retry configuration recovery?"));
    if(!t.current_job&&t.state==="active")actionButton(actions,"Publish service",()=>publishTunnel(t));
    if(!t.current_job&&t.state==="active")actionButton(actions,"Stop",()=>perform(`/v1/tunnels/${encodeURIComponent(t.id)}/action`,{action:"stop"},`Stop both ends of ${t.id}?`));
    if(!t.current_job&&t.state==="stopped")actionButton(actions,"Start",()=>perform(`/v1/tunnels/${encodeURIComponent(t.id)}/action`,{action:"start"},`Start and verify ${t.id}?`));
    if(t.state!=="unmanaged")actionButton(actions,"Delete",()=>perform(`/v1/tunnels/${encodeURIComponent(t.id)}/action`,{action:"remove"},`Delete ${t.id} on both servers? Associated routes will be updated. Listeners with no remaining candidates and their settings will be deleted. An active operation may need to finish first.`),true);
    else {
      if (nodes.some(node => node.online && [t.entry,t.exit].includes(node.id) && node.instances?.some(instance => instance.id === t.id && instance.managed))) actionButton(actions,"Remove surviving instance",()=>perform(`/v1/tunnels/${encodeURIComponent(t.id)}/action`,{action:"cleanup-peer"},`Remove the remaining managed instance of ${t.id} on its surviving peer? Then retry server cleanup.`),true);
      actionButton(actions,"Server cleanup",()=>{navigate("servers");notice(`Retry cleanup for the revoked server associated with ${t.id}. The surviving peer must report that the tunnel and its listeners are gone.`);});
    }
  }
  if (!tunnels.length) emptyRow(rows, 7, "No managed deployments.");
  renderPublishedRoutes(nodes, jobs, tunnels, groups, services, removals, failover);
  for (const id of ["entry", "exit", "route-node"]) {
    replaceOptions($(id), [["", "Select node"], ...nodes.filter(n => n.online && n.engines?.length).map(n => [n.id, n.id])]);
  }
  for (const id of ["quick-entry", "quick-exit"]) {
    const choices = nodes.filter(n => n.online && n.engines?.length && n.tunnel_host && (id !== "quick-exit" || n.probe_configured)).map(n => [n.id, `${n.id} · ${n.tunnel_host}`]);
    replaceOptions($(id), [["", "Select installed server"], ...choices]);
  }
  updateQuickTLS();
  const serviceEntries = nodes.filter(n => n.online && n.engines?.length && n.tunnel_host).map(n => [n.id, `${n.id} · ${n.tunnel_host}`]);
  replaceOptions($("service-entry"), [["", "Select entry server"], ...serviceEntries]);
  updateServiceExits();
  updateRouteCandidates();
  renderEntryGroups(nodes, groups);
  renderServices(services, nodes, jobs, tunnels, failover);
  setBackupServices(services);
  renderStandbyPlans(services, nodes, tunnels, jobs, failover);
  renderRemovals(removals);
  for (const job of jobs) {
    const row = tableRow(operations, job.id); cell(row, job.node);
    cell(row, job.route?.listen ? `${job.instance} · ${job.route.listen} · ${job.route.protocol || "tcp"}` : job.instance);
    cell(row, job.action === "route" && !job.route ? "route check" : job.action);
    cell(row, job.state, job.state === "failed" ? "failed" : "");
    const m = job.measurement;
    const measurement = m ? `${m.received}/${m.sent} · RTT p95 ${m.p95_rtt_ms.toFixed(1)} ms · ↑ ${formatProbeSpeed(m.upload_mbps)} ↓ ${formatProbeSpeed(m.download_mbps)}` : "";
    const fallback = job.state === "failed" ? "The Agent did not provide a failure reason." :
      job.state === "succeeded" && job.action === "route" && !job.route ? "Checks requested. Review Current issues or Public port history." : "—";
    const resultCell = cell(row, job.error || measurement || fallback);
    if(job.inspection){resultCell.replaceChildren();if(job.error){const message=document.createElement("p");message.textContent=job.error;resultCell.append(message);}const details=document.createElement("details"),summary=document.createElement("summary"),pre=document.createElement("pre");details.dataset.job=job.id;details.open=openInspections.has(job.id);summary.textContent="Redacted settings & logs";pre.textContent=job.inspection.config+(job.inspection.logs?"\n\n"+job.inspection.logs:"");details.append(summary,pre);resultCell.append(details);const position=openInspections.get(job.id);if(position){pre.scrollTop=position.top;pre.scrollLeft=position.left;}}
    cell(row, operationTime(job.completed_at || job.created_at));
    const actions=row.insertCell();actions.className="actions";if(job.state!=="pending"&&!job.protected)actionButton(actions,"Delete record",()=>perform(`/v1/jobs/${encodeURIComponent(job.id)}/remove`,{},`Permanently delete this ${job.action} operation record?`),true);
  }
  if (!jobs.length) emptyRow(operations, 7, "No operations yet.");
  applyTableRows("resources", resources);
  applyTableRows("inventory", inventory);
  applyTableRows("tunnels", rows);
  applyTableRows("jobs", operations);
  for (const details of $("jobs").querySelectorAll("details[open]")) {
    const position = openInspections.get(details.dataset.job);
    if (position) details.querySelector("pre").scrollTo(position);
  }
  const paths = new Set(jobs.filter(j => j.measurement).map(j => JSON.stringify([j.measurement.source, j.measurement.destination])));
  const previousPath = $("path").value;
  replaceOptions($("path"), [["", "Select a measured path"], ...[...paths].map(path => { const [source,destination] = JSON.parse(path); return [path, `${source} → ${destination}`]; })]);
  if (previousPath !== $("path").value || $("ranking").textContent === "Connect to view records.") resetRanking();
  updatePanelText($("nodes"), `${nodes.filter(n => n.online).length}/${nodes.length}`);
  updatePanelText($("instances"), instances);
  updatePanelText($("pools"), telemetry ? `${healthy}/${total}` : "—");
  updatePanelText($("pending"), jobs.filter(j => j.state === "pending").length);
  updateMetricTargets(nodes);
  const throughput = renderLivePaths(nodes, tunnels);
  updateAttention(nodes, jobs, tunnels, groups, services, removals);
  collectOperationIssues(nodes, jobs, tunnels, groups, services, removals);
  overviewWidgets.update(nodes, jobs, tunnels, throughput);
  renderOverview(nodes, jobs, tunnels, groups, true);
  decorateTables();
  restoreRowFocus(focus);
}
async function refresh(force = false, foreground = false) {
  if (!token) return;
  const current = generation, credential = token;
  if (refreshTask?.generation === current) {
    if (force !== true) return refreshTask.promise;
    await refreshTask.promise;
    if (generation !== current) return;
    return refresh(false, foreground);
  }
  const task = {generation: current, foreground};
  task.promise = (async () => {
    if (foreground) $("refresh").disabled = true;
    try {
      const paths = ["nodes", "jobs", "tunnels", "entry-groups", "services", "removals"];
      const [nodes, jobs, tunnels, groups, services, removals] = await Promise.all(
        paths.map(path => api("/v1/" + path, credential, undefined, foreground))
      );
      if (generation !== current) return;
      if ($("feedback").dataset.source === "refresh") notice("");
      connectionIssue = null;
      const wasConnected=connected;connected = true;
      setConnection("connected", "Connected", `Updated ${new Date().toLocaleTimeString()}${$("polling").value === "0" ? " · paused" : ""}`);
      const reports = trafficReports(nodes);
      updateLiveTraffic(reports);
      updateControllerTraffic(nodes);
      render(nodes, jobs,tunnels,groups,services,removals);
      renderTrafficTotals(nodes);
      if (!wasConnected) renderArchivedTraffic(nodes);
      if (generation !== current) return;
      if (activePage === "servers") refreshInstaller();
      if (activePage === "settings") {
        refreshUpdates();
        refreshTelegram();
      }
      if (activePage === "operations") refreshOperationDetails();
      if(!wasConnected)$("page-title").focus({preventScroll:true});
      if (activePage === "monitoring") await refreshMetrics();
    } catch (err) {
      if (generation !== current) return;
      if (err.status === 401 || err.status === 403) { disconnect(false); notice("Authentication failed. Check your controller admin token.", "error"); }
      else if (connected) {
        setConnection("stale", "Connection interrupted", "Showing last received data");
        connectionIssue = {key: ["connection"], source: "Controller", node: "—", resource: "Panel synchronization", reason: err.message};
        if (activePage === "operations") renderOperationIssues();
        if (foreground) notice(err.message, "error", "refresh");
      }
      else { token = ""; setConnection("error", "Connection failed", "Try connecting again"); notice(err.message, "error"); }
    } finally {
      if (refreshTask === task) refreshTask = null;
      if (generation === current && foreground) $("refresh").disabled = !connected;
    }
  })();
  refreshTask = task;
  return task.promise;
}
$("login").addEventListener("submit", async event => {
  event.preventDefault(); generation++; connected = false; token = $("token").value; $("token").value = "";
  notice(""); setConnection("connecting", "Connecting…", "Authenticating"); await refresh(false, true);
});
function disconnect(message = true) {
  generation++; rankingRevision++; token = ""; connected = false; refreshTask = null; tunnelInventory = []; availableNodes = []; removalPlans=[];
  setBackupServices([]);
  panelBackupRevision++;
  panelBackupExport.reset();
  panelBackupImport.reset();
  showPanelBackupReview(null);
  formFeedback(panelBackupExport, "");
  formFeedback(panelBackupImport, "");
  telegramRevision++;
  $("telegram-form").reset();
  renderTelegram(null);
  formFeedback($("telegram-form"), "");
  operationIssues = []; installerIssues = []; updaterIssue = null; connectionIssue = null; incidentPoll = null;
  $("incident-status").textContent = "";
  $("operation-issues").replaceChildren();
  $("route-incidents").replaceChildren();
  foregroundRequests.clear(); finishProgress();
  trafficSamples.clear(); trafficLedger.clear(); controllerTrafficAvailable = false; trafficResetBusy = false;
  renderArchivedTraffic([]);
  renderTrafficTotals([]);
  for (const dialog of document.querySelectorAll("dialog[open]")) dialog.close("cancel");
  $("server-edit").hidden = true;
  clearStandbyPreview();
  closeStandbyCutover();
  renderLivePaths([], []);
  updateAttention([], [], [], [], [], [], false);
  overviewWidgets.clear();
  setConnection("disconnected", "Disconnected", "Connect to start");
  installerAvailable = false; installerRunning = false; installerPoll = null;
  $("installer-jobs").replaceChildren();
  $("installer-availability").textContent = "Connect to check installer availability.";
  $("installer-fingerprints").textContent = "Compare the displayed fingerprint with your server provider or a previously trusted SSH host key.";
  $("installer-submit").disabled = true;
  $("installer-cleanup-credentials").disabled = true;
  updateAvailable = false; updateRunning = false; updateBusy = false; updatePoll = null; updateCandidate = "";
  $("update-availability").textContent = "Connect to check update availability.";
  for (const id of ["update-release", "update-job"]) { $(id).textContent = ""; $(id).hidden = true; }
  updateButtons();
  for (const group of serverTables.values()) {
    group.entries.clear();
    group.container.replaceChildren();
    group.body.replaceChildren();
  }
  for (const id of ["inventory","jobs","removals","ranking","resources","tunnels","services","routes","route-health","entry-groups","entry-group-candidates","enrollment","quick-entry","quick-exit","service-entry","service-exits","entry","exit","route-node","route-candidates"]) $(id).replaceChildren();
  for (const form of document.querySelectorAll(".workspace-page form")) { form.reset(); formFeedback(form, ""); }
  updateInstallerAuth();
  $("rank").querySelector("button").disabled = false;
  resetQuickForm(); resetServiceForm(); updateCarriers();
  replaceOptions($("path"), [["", "Select a measured path"]]);
  for (const id of ["nodes","instances","pools","pending"]) $(id).textContent = "—";
  for (const select of document.querySelectorAll("select[multiple]")) syncChoiceList(select);
  for (const filter of tableSearch.values()) filter.search.value = "";
  for (const body of document.querySelectorAll("tbody")) {
    if (body.id !== "observed-traffic") emptyRow(body, body.closest("table").tHead.rows[0].cells.length, "Connect to view records.");
  }
  updateMetricTargets([]); metricRevision++; drawMetrics([]); renderOverview(); decorateTables();
  if (message) notice("Disconnected.");
  $("token").focus();
}
$("logout").addEventListener("click", () => disconnect());
function resetRanking() {
  rankingRevision++;
  const table = $("ranking"); table.replaceChildren();
  emptyRow(table, 7, "Select a measured path and run a comparison."); decorateTableSet(table);
  $("rank").querySelector("button").disabled = false;
}
$("path").addEventListener("change", resetRanking);
$("policy").addEventListener("change", resetRanking);
$("rank").addEventListener("submit", async event => {
  event.preventDefault(); if (!token || !$("path").value) return;
  const [source, destination] = JSON.parse($("path").value), current = generation, revision = ++rankingRevision;
  const query = new URLSearchParams({source, destination, policy: $("policy").value});
  const button = $("rank").querySelector("button"); button.disabled = true;
  try {
    const rankings = await api(`/v1/recommendations?${query}`, token);
    if (current !== generation || revision !== rankingRevision) return;
    const table = $("ranking"); table.replaceChildren();
    for (const item of rankings) {
      const row = table.insertRow(); cell(row, item.candidate_id); cell(row, item.eligible ? "Yes" : "No", item.eligible ? "online" : "muted");
      cell(row, item.score.toFixed(1)); cell(row, `${(item.reliability * 100).toFixed(1)}%`); cell(row, `${(item.latency * 100).toFixed(1)}%`); cell(row, `${(item.throughput * 100).toFixed(1)}%`); cell(row, item.reason || "—");
    }
    if (!rankings.length) emptyRow(table, 7, "No measurements for this path.");
    decorateTableSet(table);
  } catch (error) { if (current === generation && revision === rankingRevision) notice(error.message, "error"); }
  finally { if (current === generation && revision === rankingRevision) button.disabled = false; }
});
$("refresh").addEventListener("click", () => refresh(true, true));
// Values are the native API identifiers. Labels distinguish carriers that
// use the same outer transport with different session or security behavior.
const carriers = {
  wildpaqet: {
    stealth: "Stealth TLS",
    h2: "HTTP/2 · verified TLS",
    direct: "Direct · verified TLS",
    kcp: "KCP · raw native configuration",
  },
  wildguard: {
    "tcp-tls": "TCP · PSK-bound TLS + Yamux",
    wss: "WSS · PSK-bound TLS + Yamux",
    "ws-mux": "WS · Yamux",
    "tcp-mux": "TCP · Yamux",
  },
  wildspeed: {
    tcp: "TCP · Noise",
    tls: "TLS · Noise",
    ws: "WS · Noise",
    wss: "WSS · Noise",
    quic: "QUIC · Quinn + Noise",
    quicv2: "QUIC v2 · Rama + Noise",
    kcp: "KCP · UDP + Noise",
    native: "Matched native configuration",
  },
  wildback: {
    wssmux: "WSS · verified TLS + SMUX",
    wss: "WSS · verified TLS",
    tcpmux: "TCP · SMUX",
    tcp: "TCP · TCP/UDP forwarding",
    wsmux: "WS · SMUX",
    ws: "WS · non-multiplexed",
  },
};
function carrierOptions(engine, includeNative = false) {
  return Object.entries(carriers[engine])
    .filter(([value]) => includeNative || (value !== "native" && !(engine === "wildpaqet" && value === "kcp")))
    .map(([value, label]) => new Option(label, value));
}
function carrierSecurity(engine, carrier) {
  if ((engine === "wildguard" && ["tcp-mux","ws-mux"].includes(carrier)) ||
      (engine === "wildback" && ["tcp","tcpmux","ws","wsmux"].includes(carrier)))
    return "This carrier authenticates peers. Payloads travel in plaintext on the native link.";
  if (engine === "wildguard" && ["tcp-tls", "wss"].includes(carrier)) {
    return "This carrier encrypts the link with TLS and authenticates it with a channel-bound shared key.";
  }
  if (engine === "wildspeed" && carrier !== "native") return "The generated tunnel uses full authenticated Noise encryption.";
  return "";
}
function updateQuickProtocol() {
  const protocol = $("quick-tunnel-form").elements.protocol;
  for (const option of protocol.options) option.disabled = $("quick-engine").value === "wildback" && (option.value === "udp" || (option.value === "both" && $("quick-carrier").value !== "tcp"));
  if (protocol.selectedOptions[0]?.disabled) protocol.value = "tcp";
  updateQuickTLS();
}
function updateQuickTLS() {
  const form = $("quick-tunnel-form"), engine = form.elements.engine.value, carrier = form.elements.carrier.value;
  const direction = form.elements.direction;
  $("quick-direction-label").hidden = false;
  direction.disabled = false;
  const certificates = (engine === "wildpaqet" && ["h2","direct"].includes(carrier)) || (engine === "wildback" && ["wss","wssmux"].includes(carrier));
  const sni = certificates && engine !== "wildback" || engine === "wildguard" && ["tcp-tls","wss"].includes(carrier) || engine === "wildspeed" && ["tls","wss","quic","quicv2"].includes(carrier);
  $("quick-sni-label").hidden = !sni;
  form.elements.server_name.disabled = !sni;
  $("quick-cert-mode-label").hidden = !certificates;
  form.elements.tls_mode.disabled = !certificates;
  const custom = certificates && form.elements.tls_mode.value === "custom";
  const automatic = certificates && ["auto", "acme"].includes(form.elements.tls_mode.value);
  form.elements.dial_host.required = custom || (automatic && form.elements.tls_mode.value === "acme");
  $("quick-dial-label").textContent = custom ? "Listening address or DNS for the custom TLS certificate" : "Listening server address or DNS (optional)";
  form.elements.dial_host.placeholder = custom ? "tunnel.example.com" : "Use installed server address";
  const fleetTLS = engine === "wildpaqet" && certificates && !custom && !automatic;
  const reverse = direction.value === "reverse";
  const peer = availableNodes.find(node => node.id === (reverse ? form.elements.entry.value : form.elements.exit.value));
  const certHost = peer?.certificate_host || peer?.tunnel_host || "";
  form.elements.server_name.readOnly = fleetTLS;
  if (fleetTLS) {
    form.elements.server_name.value = certHost;
    form.elements.server_name.dataset.fleetName = certHost;
    form.elements.server_name.disabled = true;
  } else if (Object.hasOwn(form.elements.server_name.dataset, "fleetName")) {
    if (form.elements.server_name.value === form.elements.server_name.dataset.fleetName) {
      form.elements.server_name.value = "";
    }
    delete form.elements.server_name.dataset.fleetName;
  }
  if (automatic) form.elements.server_name.disabled = true;
  $("quick-custom-tls").hidden = !custom;
  for (const key of ["certificate","key_file","ca_file"]) form.elements[key].disabled = !custom;
  form.elements.certificate.required = custom;
  form.elements.key_file.required = custom;
  $("quick-tls-help").textContent = (reverse ? "Exit initiates the connection to Entry. User traffic still enters at Entry and reaches the destination on Exit. " : "Entry initiates the connection to Exit. ") + (certificates ? (automatic ? "Enter public DNS pointing to the listening node to issue and renew its certificate automatically. HTTP validation uses TCP 80." : custom ? "The TLS name must match the custom listening server certificate." : `The fleet certificate verifies ${certHost || "the installed server address"}.`) : carrierSecurity(engine, carrier) || "This carrier uses its native authentication.");
}
$("quick-cert-mode").addEventListener("change", updateQuickTLS);
$("quick-direction").addEventListener("change", updateQuickTLS);
$("quick-entry").addEventListener("change", updateQuickTLS);
$("quick-exit").addEventListener("change", updateQuickTLS);
function updateQuickCarriers() {
  const engine = $("quick-engine").value;
  $("quick-direction").value = engine === "wildback" ? "reverse" : "direct";
  $("quick-carrier").replaceChildren(...carrierOptions(engine));
  $("quick-pool").max = engine === "wildguard" ? 16 : 256;
  if (Number($("quick-pool").value) > Number($("quick-pool").max)) $("quick-pool").value = 2;
  updateQuickProtocol();
}
$("quick-engine").addEventListener("change", updateQuickCarriers);
$("quick-carrier").addEventListener("change", updateQuickProtocol);
updateQuickCarriers();
function resetQuickForm() {
  const form = $("quick-tunnel-form");
  form.reset();
  form.elements.trial_route.value = "";
  form.elements.trial_baseline.value = "";
  setQuickEditMode(form, "");
  updateQuickCarriers();
  formFeedback($("quick-tunnel-form"), "");
}
$("quick-reset").addEventListener("click", resetQuickForm);
function setQuickEditMode(form, id) {
  form.dataset.editId = id;
  form.elements.id.readOnly = !!id;
  for (const field of ["entry","exit","protocol"]) form.elements[field].disabled = !!id;
  form.querySelector('button[type="submit"]').textContent = id ? "Save and verify changes" : "Create and test tunnel";
}
function editQuickTunnel(tunnel, route = "", inPlace = false) {
  navigate("tunnels");
  const form = $("quick-tunnel-form");
  form.closest("details").open = true;
  form.elements.engine.value = tunnel.engine;
  updateQuickCarriers();
  delete form.elements.server_name.dataset.fleetName;
  for (const [key, value] of Object.entries(tunnel.settings)) if (form.elements[key] && key !== "engine") form.elements[key].value = value ?? "";
  setQuickEditMode(form, inPlace ? tunnel.id : "");
  form.elements.id.value = inPlace ? tunnel.id : tunnel.id.slice(0, 60) + "-r";
  if (!inPlace) form.elements.tunnel_port.value = "";
  form.elements.trial_route.value = route;
  form.elements.trial_baseline.value = route ? tunnel.id : "";
  updateQuickProtocol();
  form.scrollIntoView({block:"start"});
  form.elements.tunnel_port.focus();
  notice(inPlace ? "Edit the carrier, pool, connection port, destination or TLS settings. Both native instances will restart and the previous configuration will be restored if verification fails." : route ? "Choose a spare tunnel port. The Controller proposes a pool trial and measures it against the active tunnel." : "Choose a spare tunnel port for the new revision.");
}
$("quick-tunnel-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (!token || !connected) return;
  const current = generation;
  const payload = Object.fromEntries(new FormData(event.target));
  const editId = event.target.dataset.editId;
  if (editId) for (const field of ["entry","exit","protocol"]) payload[field] = event.target.elements[field].value;
  payload.auto_setup = true;
  payload.pool = Number(payload.pool);
  payload.tunnel_port = Number(payload.tunnel_port);
  if (payload.entry === payload.exit) { formFeedback(event.target, "Select different entry and exit servers.", "error"); return; }
  if (editId && !await confirmAction("Apply these settings to the existing tunnel? The engines will briefly restart.")) return;
  if (generation !== current) return;
  await submitMutation(event.target, editId ? `/v1/tunnels/${encodeURIComponent(editId)}/edit` : "/v1/tunnels", payload, editId ? "Edit queued. Operations will show verification or automatic rollback." : "Tunnel deployment queued. Wait for verification before publishing the service.", resetQuickForm);
});
function publishTunnel(tunnel) {
  navigate("services");
  const form = $("route-form");
  form.closest("details").open = true;
  form.elements.id.value = tunnel.id.slice(0, 56) + "-service";
  form.elements.node.value = tunnel.entry;
  form.elements.listen.value = "";
  form.elements.protocol.value = tunnel.protocol;
  form.elements.optimize.checked = true;
  updateRouteCandidates();
  for (const option of $("route-candidates").options) option.selected = option.value === tunnel.id;
  syncChoiceList($("route-candidates"));
  form.scrollIntoView({block:"start"});
  form.elements.listen.focus();
  notice("Choose the public service listener, for example 0.0.0.0:8444.");
}
function updateServiceProtocols() {
  const back = $("service-engine").value === "wildback";
  for (const protocol of $("service-mappings").querySelectorAll("select")) {
    for (const option of protocol.options) option.disabled = back && (option.value === "udp" || (option.value === "both" && $("service-carrier").value !== "tcp"));
    if (protocol.selectedOptions[0]?.disabled) protocol.value = "tcp";
  }
  updateServiceTransport($("service-form"), "service");
}
function updateServiceTransport(form, prefix) {
  const engine = form.elements.engine.value, carrier = form.elements.carrier.value;
  const security = carrierSecurity(engine, carrier);
  $(`${prefix}-security`).textContent = security;
  $(`${prefix}-security`).hidden = !security;
  const certificates = (engine === "wildpaqet" && ["h2","direct"].includes(carrier)) || (engine === "wildback" && ["wss","wssmux"].includes(carrier));
  $(`${prefix}-direction-label`).hidden = false;
  form.elements.direction.disabled = false;
  $(`${prefix}-tls`).hidden = !certificates;
  form.elements.tls_mode.disabled = !certificates;
  const custom = certificates && form.elements.tls_mode.value === "custom";
  const automatic = certificates && form.elements.tls_mode.value === "acme";
  $(`${prefix}-custom-tls`).hidden = !custom;
  for (const field of ["certificate","key_file","ca_file"]) form.elements[field].disabled = !custom;
  form.elements.certificate.required = custom;
  form.elements.key_file.required = custom;
  $(`${prefix}-tls-addresses`).hidden = !custom && !automatic;
  syncCustomTLSAddresses(form, prefix, custom || automatic);
}
function syncCustomTLSAddresses(form, prefix, required) {
  const fields = $(`${prefix}-tls-addresses`);
  let entry, exits;
  if (prefix === "service") {
    entry = form.elements.entry.value;
    exits = [...form.elements.exits.selectedOptions].map(option => option.value);
  } else {
    const service = backupServices.find(item => item.id === form.elements.service.value);
    entry = service?.entry;
    exits = form.elements.exit.value ? [form.elements.exit.value] : service?.exits || [];
  }
  const listeners = form.elements.direction.value === "reverse" ? [entry].filter(Boolean) : exits;
  const existing = new Map([...fields.children].map(label => [label.dataset.node, label]));
  for (const label of existing.values()) if (!listeners.includes(label.dataset.node)) label.remove();
  for (const node of listeners) {
    let label = existing.get(node);
    if (!label) {
      label = document.createElement("label");
      label.dataset.node = node;
      label.textContent = `TLS address or DNS for ${node}`;
      const input = document.createElement("input");
      input.type = "text";
      input.maxLength = 253;
      input.placeholder = "tunnel.example.com";
      label.append(input);
      fields.append(label);
    }
    label.lastElementChild.disabled = !required;
    label.lastElementChild.required = required;
  }
}
function customTLSAddresses(prefix) {
  return Object.fromEntries([...$(`${prefix}-tls-addresses`).children]
    .filter(label => !label.lastElementChild.disabled)
    .map(label => [label.dataset.node, label.lastElementChild.value.trim()]));
}
function updateServiceCarriers() {
  const engine = $("service-engine").value;
  $("service-direction").value = engine === "wildback" ? "reverse" : "direct";
  $("service-carrier").replaceChildren(...carrierOptions(engine));
  $("service-pool").max = engine === "wildguard" ? 16 : 256;
  if (Number($("service-pool").value) > Number($("service-pool").max)) $("service-pool").value = 2;
  updateServiceProtocols();
}
function addServicePort() {
  if ($("service-mappings").children.length >= 16) return;
  const row = document.createElement("div"); row.className = "editor";
  const port = document.createElement("input"); port.type = "number"; port.min = 1; port.max = 65535; port.required = true; port.name = "port"; port.placeholder = "8444";
  const target = document.createElement("input"); target.name = "target"; target.required = true; target.placeholder = "127.0.0.1:443";
  const protocol = document.createElement("select"); protocol.name = "protocol"; protocol.append(...["tcp","udp","both"].map(p => new Option(p,p)));
  for (const [label, field] of [["Public port",port],["Exit target",target],["Protocol",protocol]]) {
    const wrapper = document.createElement("label"); wrapper.textContent = label; wrapper.append(field); row.append(wrapper);
  }
  const remove = document.createElement("button"); remove.type = "button"; remove.textContent = "Remove port";
  remove.addEventListener("click", () => { if ($("service-mappings").children.length > 1) row.remove(); updateMappingControls(); });
  row.append(remove); $("service-mappings").append(row); updateServiceProtocols(); updateMappingControls();
}
function updateMappingControls() {
  const length = $("service-mappings").children.length;
  $("add-service-port").disabled = length >= 16;
  for (const button of $("service-mappings").querySelectorAll("button")) button.disabled = length <= 1;
}
function resetServiceForm() {
  $("service-form").reset(); $("service-mappings").replaceChildren();
  addServicePort(); updateServiceCarriers();
  updateServiceExits();
}
function updateServiceExits() {
  const entry = $("service-entry").value;
  replaceOptions($("service-exits"), availableNodes.filter(n => n.online && n.engines?.length && n.tunnel_host && n.probe_configured && n.id !== entry).map(n => [n.id, `${n.id} · ${n.tunnel_host}`]));
  updateServiceProtocols();
}
$("service-engine").addEventListener("change", updateServiceCarriers);
$("service-carrier").addEventListener("change", updateServiceProtocols);
$("service-cert-mode").addEventListener("change", updateServiceProtocols);
$("service-entry").addEventListener("change", updateServiceExits);
for (const id of ["service-exits", "service-direction"]) $(id).addEventListener("change", updateServiceProtocols);
$("add-service-port").addEventListener("click", addServicePort);
resetServiceForm();
$("service-form").addEventListener("submit", async event => {
  event.preventDefault(); if (!token || !connected) return;
  const form = new FormData(event.target), payload = Object.fromEntries(form);
  payload.exits = form.getAll("exits");
  if (["custom", "acme"].includes(payload.tls_mode)) payload.tls_addresses = customTLSAddresses("service");
  payload.mappings = [...$("service-mappings").children].map(row => ({port:Number(row.querySelector('[name="port"]').value),target:row.querySelector('[name="target"]').value,protocol:row.querySelector('[name="protocol"]').value}));
  for (const key of ["port","target","protocol"]) delete payload[key];
  payload.pool = Number(payload.pool); payload.tunnel_port = Number(payload.tunnel_port);
  payload.interval_seconds = Number(payload.interval_seconds); payload.optimize = form.has("optimize");
  if (payload.exits.includes(payload.entry)) { formFeedback(event.target, "Choose exit locations different from the entry server.", "error"); return; }
  if (new Set(payload.mappings.map(mapping => mapping.port)).size !== payload.mappings.length) { formFeedback(event.target, "Each public listener must use a different port.", "error"); return; }
  await submitMutation(event.target, "/v1/services", payload, "Service deployment queued. Verified paths will be published for each port.", resetServiceForm);
});
const backupForm = $("backup-tunnel-form");
function setBackupServices(services) {
  backupServices = services.filter(service => !service.primary);
  replaceOptions(backupForm.elements.service, [["", "Select a service"], ...backupServices.map(service => [service.id, `${service.id} · ${service.entry}`])]);
  updateBackupService();
}
function updateBackupService() {
  const service = backupServices.find(item => item.id === backupForm.elements.service.value);
  replaceOptions(backupForm.elements.port, [["", "All public ports"], ...(service?.ports || []).map(mapping => [mapping.route.listen.split(":").at(-1), `${mapping.route.listen} · ${mapping.route.protocol}`])]);
  replaceOptions(backupForm.elements.exit, [["", "All service exits"], ...(service?.exits || []).map(exit => [exit, exit])]);
  updateServiceTransport(backupForm, "backup");
}
function updateBackupCarriers() {
  const {engine, direction, carrier, pool} = backupForm.elements;
  direction.value = engine.value === "wildback" ? "reverse" : "direct";
  carrier.replaceChildren(...carrierOptions(engine.value));
  pool.max = engine.value === "wildguard" ? 16 : 256;
  if (Number(pool.value) > Number(pool.max)) pool.value = 2;
  updateServiceTransport(backupForm, "backup");
}
backupForm.elements.service.addEventListener("change", () => {
  backupForm.elements.port.value = "";
  backupForm.elements.exit.value = "";
  updateBackupService();
});
backupForm.elements.engine.addEventListener("change", updateBackupCarriers);
for (const field of ["carrier", "tls_mode", "direction", "exit"]) backupForm.elements[field].addEventListener("change", () => updateServiceTransport(backupForm, "backup"));
updateBackupCarriers();
setBackupServices([]);
backupForm.addEventListener("submit", async event => {
  event.preventDefault();
  const {service, ...payload} = Object.fromEntries(new FormData(backupForm));
  payload.port = Number(payload.port);
  payload.pool = Number(payload.pool);
  payload.auto_failover = Boolean(payload.auto_failover);
  if (["custom", "acme"].includes(payload.tls_mode)) payload.tls_addresses = customTLSAddresses("backup");
  await submitMutation(backupForm, `/v1/services/${encodeURIComponent(service)}/standby-tunnels`, payload,
    "Standby deployment queued. Verified paths will join the existing listeners.");
});
function openServiceBackup(service, port) {
  navigate("tunnels");
  $("backup-tunnel-panel").open = true;
  backupForm.elements.service.value = service;
  backupForm.elements.exit.value = "";
  updateBackupService();
  backupForm.elements.port.value = String(port);
  backupForm.elements.engine.focus();
}
function canRetryTunnel(tunnel) {
  const error = tunnel.error || "";
  const failedStart = /^(exit start failed|entry start failed|verification after start failed)/.test(error);
  return tunnel.state === "failed" && !tunnel.current_job && !tunnel.deleting &&
    (failedStart || (tunnel.settings?.auto_setup && !tunnel.advanced && !tunnel.trial_spec &&
      !/(cleanup|removal|stop) failed/.test(error)));
}
function pendingRouteOperation(jobs, node, id) {
  return jobs.find(job => job.node === node && job.instance === id &&
    job.state === "pending" && (job.action === "route" || job.action === "route-remove"));
}
function routeTrafficReady(node, route) {
  return Boolean(node?.online && route?.ready && route.active && !route.reason?.startsWith("TCP forwarding failed: "));
}
function activeStandbyCandidate(node, route) {
  return routeTrafficReady(node, route) && route.spec?.candidates?.find(candidate =>
    candidate.standby && candidate.instance === route.active);
}
function listenerKey(node, route) { return JSON.stringify([node, route]); }
function serviceFailoverStatus(nodes, services) {
  const byNode = new Map(nodes.map(node => [node.id, node]));
  const listeners = new Map(), tunnels = new Map();
  for (const node of nodes) for (const route of node.routes || []) {
    if (activeStandbyCandidate(node, route)) {
      tunnels.set(route.active, {label: "Standby serving", detail: `Selected for ${route.id}`});
    }
  }
  for (const plan of services) {
    if (!plan.primary) continue;
    const primary = byNode.get(plan.primary), standby = byNode.get(plan.entry);
    for (const port of plan.ports) {
      const primaryRoute = primary?.routes?.find(route => route.id === port.source_route);
      const standbyRoute = standby?.routes?.find(route => route.id === port.route.id);
      const primaryOwns = Boolean(primary?.online && primaryRoute?.virtual_ip && primaryRoute.owns_virtual_ip);
      const standbyOwns = Boolean(standby?.online && standbyRoute?.virtual_ip && standbyRoute.owns_virtual_ip);
      let role = null;
      if (primaryOwns && standbyOwns && primaryRoute.virtual_ip === standbyRoute.virtual_ip) {
        role = {label: "VIP ownership conflict", detail: primaryRoute.virtual_ip, tone: "crit"};
      } else if (standbyOwns && primaryRoute?.virtual_ip && primaryRoute.virtual_ip !== standbyRoute.virtual_ip) {
        role = {label: "VIP mismatch", detail: `${primaryRoute.virtual_ip} / ${standbyRoute.virtual_ip}`, tone: "crit"};
      } else if (standbyOwns && routeTrafficReady(standby, standbyRoute)) {
        role = {label: "Standby serving", detail: `${plan.entry} replaces ${plan.primary} · VIP ${standbyRoute.virtual_ip}`};
        tunnels.set(standbyRoute.active, role);
      } else if (standbyOwns) {
        role = {label: "Standby owns VIP · route unready", detail: standbyRoute.virtual_ip, tone: "crit"};
      }
      const relation = {role, primaryOwns};
      listeners.set(listenerKey(plan.primary, port.source_route), relation);
      listeners.set(listenerKey(plan.entry, port.route.id), relation);
    }
  }
  return {listeners, tunnels};
}
function showTrafficRole(target, role) {
  const local = panelElement("div", "", target.className || "muted");
  local.append(...target.childNodes);
  target.className = "traffic-role";
  target.append(panelElement("span", role.label, `badge ${role.tone || "warn"}`),
    panelElement("div", role.detail, "traffic-role-detail"), local);
}
function publishedRouteStatus(row, node, route, pending, relation) {
  let status;
  if (!node.online) {
    status = cell(row, "Entry Agent offline", "muted");
  } else if (route.reason?.startsWith("TCP forwarding failed: ")) {
    status = cell(row, route.reason, "failed");
  } else if (route.ready) {
    status = cell(row, `Ready · ${route.active || "no path reported"}`, "online");
    status.title = route.reason || "";
  } else if (pending) {
    status = cell(row, "Checking route…", "muted");
  } else {
    status = cell(row, route.reason ? `Not ready · ${route.reason}` : "Route not ready", "failed");
  }
  const role = relation?.role || (activeStandbyCandidate(node, route)
    ? {label: "Standby serving", detail: route.previous ? `${route.active} replaces ${route.previous}` : route.active}
    : null);
  if (role) showTrafficRole(status, role);
  return status;
}
function routeCheckAction(controls, node, route, pending) {
  const button = actionButton(controls, "Retry route check", () =>
    perform(`/v1/routes/${encodeURIComponent(route.id)}/recheck`, {node: node.id},
      `Run fresh health checks for ${route.id} on ${node.id}?`));
  button.disabled = !node.online || !node.route_check || !!pending;
  button.title = !node.online ? "Entry Agent offline" : !node.route_check ? "Update the entry Agent to enable this check" :
    pending ? "A route operation is pending" : "Check this listener and its tunnel candidates";
}
function renderPublishedRoutes(nodes, jobs, tunnels, groups, services, removals, failover) {
  const routes = tableRows(), health = tableRows();
  for (const node of nodes) for (const route of node.routes || []) {
    const row = serverTableRow(routes, node.id, route.id);
    for (const value of [route.id, route.spec?.listen, route.active, route.previous]) cell(row, value);
    const pending = pendingRouteOperation(jobs, node.id, route.id);
    publishedRouteStatus(row, node, route, pending, failover.listeners.get(listenerKey(node.id, route.id)));
    const controls = row.insertCell();
    controls.className = "actions";
    const removing = removals.some(plan => plan.routes.some(item => item.node === node.id && item.id === route.id));
    const standby = services.some(service => service.primary && service.entry === node.id && service.ports.some(port => port.route.id === route.id));
    const group = groups.find(item => item.id === route.id && item.members.includes(node.id));
    if (removing) {
      actionButton(controls, "View deletion", () => navigate("operations"));
    } else {
      if (route.spec) routeCheckAction(controls, node, route, pending);
      if (standby) {
        actionButton(controls, "View failover", () => navigate("failover"));
      } else {
        if (route.spec) actionButton(controls, "Edit", () => editRoute(route.spec));
        const baseline = tunnels.find(tunnel => tunnel.id === route.active && !tunnel.deleting && !tunnel.advanced && tunnel.settings);
        if (route.spec?.optimize && baseline) actionButton(controls, "Pool trial", () => {
          if (baseline.settings.auto_setup) { editQuickTunnel(baseline, route.id); return; }
          editTunnel(baseline);
          $("tunnel-form").elements.trial_route.value = route.id;
          $("tunnel-form").elements.trial_baseline.value = baseline.id;
          notice("Choose spare ports and probe credentials. The Controller will select a pool size from recent measurements.");
        });
        if (group) actionButton(controls, "Manage HA", () => navigate("failover"));
        else actionButton(controls, "Delete port", () =>
          perform(`/v1/routes/${encodeURIComponent(route.id)}/remove`, {node: node.id},
            `Delete public listener ${route.id}? The service's dedicated tunnel pairs will also be removed if this listener belongs to a service.`), true);
      }
    }
    for (const measurement of route.measurements || []) {
      const sample = serverTableRow(health, node.id, route.id, measurement.candidate_id);
      const loss = measurement.sent ? `${(100 * (1 - measurement.received / measurement.sent)).toFixed(1)}%` : "—";
      const pathState = !route.health?.[measurement.candidate_id] ? "unhealthy" :
        measurement.verified ? "healthy" : "reachable · quality check unverified";
      for (const value of [route.id, measurement.candidate_id, measurement.destination,
        pathState, `${measurement.p95_rtt_ms.toFixed(1)} ms`,
        `${measurement.jitter_ms.toFixed(1)} ms`, loss, formatProbeSpeed(measurement.upload_mbps),
        formatProbeSpeed(measurement.download_mbps)]) cell(sample, value);
    }
  }
  if (!routes.rows.length) emptyRow(routes, 6, "No service routes.");
  if (!health.rows.length) emptyRow(health, 9, "No route measurements yet.");
  applyTableRows("routes", routes);
  applyTableRows("route-health", health);
}
function renderServices(services, nodes, jobs, tunnels, failover) {
  const table = tableRows();
  const byID = new Map(tunnels.map(tunnel => [tunnel.id, tunnel]));
  const byJob = new Map(jobs.map(job => [job.id, job]));
  for (const service of services) for (const mapping of service.ports) {
    const row = serverTableRow(table, service.entry, service.id, mapping.route.id);
    cell(row, service.id); cell(row, `${mapping.route.listen} · ${mapping.route.protocol}`); cell(row, mapping.target || "—");
    const locations = row.insertCell();
    const candidates = mapping.route.candidates.map(candidate => byID.get(candidate.instance)).filter(Boolean);
    const entry = nodes.find(n => n.id === service.entry);
    const route = entry?.routes?.find(r => r.id === mapping.route.id);
    const selected = routeTrafficReady(entry, route) ? route.active : "";
    const liveStandby = activeStandbyCandidate(entry, route)?.instance;
    const relation = failover.listeners.get(listenerKey(service.entry, mapping.route.id));
    for (const tunnel of candidates) {
      const standby = mapping.route.candidates.some(candidate => candidate.instance === tunnel.id && candidate.standby);
      const line = panelElement("div", "", "service-path");
      line.append(panelElement("div", `${tunnel.exit} · ${tunnel.engine} / ${tunnel.carrier}`));
      const label = tunnel.id === liveStandby ? "Selected standby" :
        tunnel.id === selected ? "Selected path" : standby ? "Standby path" : tunnel.state;
      line.append(panelElement("div", `${tunnel.id} · ${label}`, tunnel.state === "failed" ? "failed" : "muted"));
      locations.append(line);
    }
    const pending = pendingRouteOperation(jobs, service.entry, mapping.route.id);
    const job = byJob.get(mapping.route_job);
    if (route) {
      publishedRouteStatus(row, entry, route, pending, relation);
      if (mapping.error || job?.state === "failed") {
        row.lastElementChild.append(panelElement("div", mapping.error || job.error || "Route update failed", "failed"));
      }
    }
    else {
      const status = !entry?.online ? "Entry Agent offline" : mapping.error || job?.error ||
        (job?.state === "succeeded" ? "Waiting for route report" : job?.state || mapping.state);
      const statusCell = cell(row, status, mapping.error || job?.state === "failed" ? "failed" : "muted");
      if (relation?.role) showTrafficRole(statusCell, relation.role);
    }
    const controls = row.insertCell(); controls.className = "actions";
    const deleting=removalPlans.some(plan=>plan.mappings.some(m=>m.service===service.id&&m.route===mapping.route.id));
    if(deleting){actionButton(controls,"View deletion",()=>navigate("operations"));continue;}
    if (service.primary) actionButton(controls,"View failover",()=>navigate("failover"));
    else if (route?.spec) actionButton(controls,"Manage route",()=>editRoute(route.spec));
    else if (!service.primary && candidates.some(t => t.state === "active") && job?.state !== "pending") {
      actionButton(controls,mapping.state === "provisioning" ? "Publish available" : "Publish verified",()=>editRoute({...mapping.route,candidates:candidates.filter(t => t.state === "active").map(t => ({instance:t.id}))}));
    }
    const port=Number(mapping.route.listen.split(":").at(-1));
    if (!service.primary && route?.spec && mapping.state !== "provisioning" && !pending) {
      actionButton(controls, "Add standby tunnel", () => openServiceBackup(service.id, port));
    }
    const recovered = route?.spec && candidates.some(t => t.state === "active" &&
      !route.spec.candidates.some(candidate => candidate.instance === t.id));
    if (mapping.state !== "provisioning" && !pending && job?.state !== "pending" &&
        (mapping.state === "failed" || job?.state === "failed" || recovered || candidates.some(canRetryTunnel))) {
      actionButton(controls, "Retry failed port", () =>
        perform(`/v1/services/${encodeURIComponent(service.id)}/retry`, {port}, `Retry failed deployment or publication for port ${port}?`));
    } else if (route?.spec) routeCheckAction(controls, entry, route, pending);
    const cutoverWarning = service.primary ? " Update or withdraw the corresponding failover health checks before removing standby ports." : "";
    actionButton(controls,"Delete port",()=>perform(`/v1/services/${encodeURIComponent(service.id)}/remove`,{port},`Delete public port ${port} and all of its dedicated tunnel pairs?${cutoverWarning}`),true);
    actionButton(controls,"Delete service",()=>perform(`/v1/services/${encodeURIComponent(service.id)}/remove`,{},`Delete service ${service.id}, all its public ports and its dedicated native tunnel pairs?${cutoverWarning}`),true);
  }
  if (!table.rows.length) emptyRow(table, 6, "No multi-location services yet.");
  applyTableRows("services", table);
}
function renderRemovals(removals) {
  const body = tableRows();
  for(const plan of removals){
    const row=tableRow(body, plan.id);cell(row,`${plan.kind} · ${plan.target}${plan.port?` · port ${plan.port}`:""}`);cell(row,plan.routes.map(r=>`${r.node}: ${r.listen} (${r.replacement?"update":"delete"})`).join("\n")||"—");cell(row,plan.tunnels.map(t=>t.id).join("\n")||"—");cell(row,plan.error||"Waiting for Agent acknowledgement",plan.state==="failed"?"failed":"muted");const actions=row.insertCell();actions.className="actions";if(plan.state==="failed")actionButton(actions,"Retry deletion",()=>perform(`/v1/removals/${encodeURIComponent(plan.id)}/retry`,{},`Retry cleanup for ${plan.target}?`));
  }
  if(!removals.length)emptyRow(body,5,"No pending or failed deletions.");
  applyTableRows("removals", body);
}
function updateTunnelProtocol(){const form=$("tunnel-form"),protocol=form.elements.protocol, back=$("engine").value==="wildback";for(const option of protocol.options)option.disabled=back&&(option.value==="udp"||(option.value==="both"&&$("carrier").value!=="tcp"));if(protocol.selectedOptions[0]?.disabled)protocol.value="tcp";const privateCarrier=$("engine").value==="wildguard"&&form.elements.direction.value==="reverse";$("advanced-entry-transport").hidden=!privateCarrier;form.elements.entry_transport.disabled=!privateCarrier;}
function updateCarriers() {
  const engine = $("engine").value;
  $("carrier").replaceChildren(...carrierOptions(engine, true));
  $("advanced-direction").value = engine === "wildback" ? "reverse" : "direct";
  $("pool").max = engine === "wildguard" ? 16 : 256;
  updateTunnelProtocol();
}
$("carrier").addEventListener("change",updateTunnelProtocol);
$("advanced-direction").addEventListener("change",updateTunnelProtocol);
$("engine").addEventListener("change",updateCarriers);updateCarriers();
function compatibleProtocol(tunnel, protocol) { return tunnel.protocol === "both" || tunnel.protocol === protocol; }
function updateRouteCandidates(){const protocol = $("route-form").elements.protocol.value;replaceOptions($("route-candidates"), tunnelInventory.filter(t => t.entry === $("route-node").value && t.state === "active" && !t.deleting && compatibleProtocol(t, protocol)).map(t => [t.id, `${t.id} · ${t.exit}`]));}
function editTunnel(t){navigate("tunnels");const form=$("tunnel-form");form.closest("details").open=true;form.elements.engine.value=t.settings.engine;updateCarriers();for(const [key,value] of Object.entries(t.settings)){if(form.elements[key]&&key!=="engine")form.elements[key].value=value??"";}form.elements.id.value=t.id.slice(0,60)+"-r";for(const key of ["tunnel_port","entry_forward","probe_forward","probe_url","entry_metrics","exit_metrics","probe_token"])form.elements[key].value="";updateTunnelProtocol();form.scrollIntoView({block:"start"});form.elements.tunnel_port.focus();notice("Choose unused tunnel and forwarding ports for the new revision.");}
function editRoute(spec){navigate("services");const form=$("route-form");form.closest("details").open=true;for(const key of ["id","node","listen","policy","interval_seconds"])form.elements[key].value=spec[key];form.elements.protocol.value=spec.protocol||"tcp";form.elements.optimize.checked=spec.optimize;updateRouteCandidates();const selected=new Set(spec.candidates.map(c=>c.instance));for(const option of $("route-candidates").options)option.selected=selected.has(option.value);syncChoiceList($("route-candidates"));form.scrollIntoView({block:"start"});form.elements.id.focus();}
$("route-node").addEventListener("change",updateRouteCandidates);
$("route-form").elements.protocol.addEventListener("change",updateRouteCandidates);
$("tunnel-form").addEventListener("submit",async e=>{e.preventDefault();if(!token||!connected)return;const form=new FormData(e.target),payload=Object.fromEntries(form);payload.pool=Number(payload.pool);payload.tunnel_port=Number(payload.tunnel_port);if(payload.entry===payload.exit){formFeedback(e.target,"Select different entry and exit servers.","error");return;}await submitMutation(e.target,"/v1/tunnels",payload,"Deployment queued for verification.",()=>{e.target.elements.probe_token.value="";e.target.elements.entry_config.value="";e.target.elements.exit_config.value="";});});
$("route-form").addEventListener("submit",async e=>{e.preventDefault();if(!token||!connected)return;const form=new FormData(e.target),payload=Object.fromEntries(form);payload.candidates=form.getAll("candidates").map(instance=>({instance}));payload.interval_seconds=Number(payload.interval_seconds);payload.optimize=form.has("optimize");await submitMutation(e.target,"/v1/routes",payload,"Route submitted. Check its publication and candidate health.");});
function updateEntryGroupCandidates() {
  const selectable = new Set(availableNodes.filter(node => node.online && node.entry_health).map(node => node.id));
  const protocol = $("entry-group-form").elements.protocol.value;
  replaceOptions($("entry-group-candidates"), tunnelInventory.filter(t => t.state === "active" && !t.deleting && selectable.has(t.entry) && compatibleProtocol(t, protocol)).map(t => [t.id, `${t.entry} → ${t.exit} · ${t.id}`]));
}
function standbyPayload() {
  const fields = new FormData($("standby-form"));
  return {
    primary: fields.get("primary"), standby: fields.get("standby"),
    routes: fields.getAll("routes").sort(), auto_failover: fields.has("auto_failover")
  };
}
function clearStandbyPreview() {
  standbyDraft = null;
  $("standby-preview").hidden = true;
  $("standby-preview-ports").replaceChildren();
}
for (const button of document.querySelectorAll("[data-open-standby]")) {
  button.addEventListener("click", () => {
    navigate("failover");
    const setup = $("standby-setup");
    setup.open = true;
    setup.scrollIntoView({block: "nearest"});
    $("standby-primary").focus({preventScroll: true});
  });
}
function updateStandbyChoices() {
  const nodeOptions = availableNodes.filter(node => node.tunnel_host);
  const primary = $("standby-primary"), entry = $("standby-entry");
  const wildcard = route => route.spec?.listen?.startsWith("0.0.0.0:");
  const label = node => {
    const state = !node.online ? "offline" : !node.entry_health ? "entry health disabled" : "online";
    return [node.id, `${node.id} · ${node.tunnel_host} · ${state}`];
  };
  replaceOptions(primary, [["", "Select primary entry"], ...nodeOptions.filter(node =>
    node.routes?.some(wildcard)
  ).map(label)]);
  replaceOptions(entry, [["", "Select standby entry"], ...nodeOptions.filter(node => node.id !== primary.value).map(label)]);
  const source = nodeOptions.find(node => node.id === primary.value);
  const routes = (source?.routes || []).filter(wildcard);
  const tunnels = new Map(tunnelInventory.map(tunnel => [tunnel.id, tunnel]));
  replaceOptions($("standby-routes"), routes.map(route => {
    const paths = (route.spec.candidates || []).map(candidate => {
      const exit = tunnels.get(candidate.instance)?.exit;
      return exit ? `${candidate.instance} → ${exit}` : candidate.instance;
    });
    const state = source.online && route.ready ? "ready" : "not ready";
    return [route.id, `${route.spec.listen} · ${route.spec.protocol || "tcp"} · ${route.id} · ${state}${paths.length ? " · " + paths.join(", ") : ""}`];
  }));
  const readyEntries = nodeOptions.filter(node => node.online && node.entry_health);
  const advice = nodeOptions.length === 0 ? "No installed entries are reporting to this Controller." :
    readyEntries.length < 2 ? "Two online Agents with local entry health are required. The server selectors show the current status." :
    (source && !routes.some(route => route.ready)) ? "The selected primary does not have a ready public route yet." :
    "Select the published ports to mirror. Each port keeps all its exit locations; the Controller chooses the native ports.";
  if ($("standby-availability").textContent !== advice) $("standby-availability").textContent = advice;
  if (standbyDraft && standbyDraft.source !== JSON.stringify(standbyPayload())) clearStandbyPreview();
}
$("standby-primary").addEventListener("change", () => {
  for (const option of $("standby-routes").options) option.selected = false;
  updateStandbyChoices();
});
$("standby-form").addEventListener("change", () => {
  if (standbyDraft && standbyDraft.source !== JSON.stringify(standbyPayload())) clearStandbyPreview();
});
$("standby-form").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget, payload = standbyPayload(), source = JSON.stringify(payload), current = generation;
  if (!connected || !token || form.dataset.submitting) return;
  if (payload.routes.length === 0 || payload.routes.length > 16) {
    formFeedback(form, "Select between one and sixteen public routes.", "error");
    return;
  }
  const primary = availableNodes.find(node => node.id === payload.primary);
  const standby = availableNodes.find(node => node.id === payload.standby);
  if (![primary, standby].every(node => node?.online && node.entry_health)) {
    formFeedback(form, "The primary and standby must both be online with local entry health enabled.", "error");
    return;
  }
  const unavailable = payload.routes.filter(id => !primary.routes?.some(route => route.id === id && route.ready));
  if (unavailable.length) {
    formFeedback(form, `These routes need a ready path before failover can be prepared: ${unavailable.join(", ")}.`, "error");
    return;
  }
  clearStandbyPreview();
  const button = event.submitter || form.querySelector("button[type=submit]");
  form.dataset.submitting = "true";
  button.disabled = true;
  formFeedback(form, "Checking routes and reservable native ports…");
  try {
    const preview = await api("/v1/standby/preview", token, payload);
    if (generation !== current) return;
    if (source !== JSON.stringify(standbyPayload())) {
      formFeedback(form, "Entry or route choices changed. Preview the current selection again.");
      return;
    }
    standbyDraft = {payload, source, hash: preview.preview_hash};
    const rows = tableRows();
    for (const port of preview.ports) for (const path of port.paths) {
      const row = tableRow(rows, port.source_route, path.tunnel);
      for (const value of [`${port.port} · ${port.protocol}`, path.source_tunnel, path.exit, path.target,
        `${path.listener}:${path.native_port} · ${path.direction}`, `${path.engine} · ${path.carrier}`]) cell(row, value);
    }
    applyTableRows("standby-preview-ports", rows);
    decorateTableSet($("standby-preview-ports"));
    $("standby-preview").hidden = false;
    formFeedback(form, "Review the original locations and the automatically selected native ports.");
  } catch (error) {
    if (generation === current) formFeedback(form, error.message, "error");
  } finally {
    delete form.dataset.submitting;
    button.disabled = false;
  }
});
$("prepare-standby").addEventListener("click", async event => {
  if (!standbyDraft || !connected || !token) return;
  const draft = standbyDraft, button = event.currentTarget, current = generation, form = $("standby-form");
  if (draft.source !== JSON.stringify(standbyPayload())) {
    clearStandbyPreview();
    formFeedback(form, "Preview the current selection before preparing it.", "error");
    return;
  }
  if (!await confirmAction(`Prepare ${draft.payload.standby} using the reviewed ports and exit locations?`) ||
      generation !== current || draft !== standbyDraft) return;
  button.disabled = true;
  try {
    await api("/v1/standby", token, {...draft.payload, preview_hash: draft.hash});
    if (generation !== current) return;
    clearStandbyPreview();
    formFeedback(form, "Standby deployment queued. Wait until every public port is ready on both entries.");
    await refresh(true);
  } catch (error) {
    if (generation === current) {
      if (error.status === 409) clearStandbyPreview();
      formFeedback(form, error.message, "error");
    }
  } finally {
    button.disabled = false;
  }
});
function closeStandbyCutover() {
  standbyCutoverID = "";
  standbyCutoverRoutes = "";
  $("standby-vrrp").reset();
  for (const id of ["standby-vrrp-primary", "standby-vrrp-entry", "standby-l4-primary", "standby-l4-entry"]) $(id).value = "";
  $("standby-vrrp-output").hidden = true;
  $("standby-cutover").hidden = true;
  formFeedback($("standby-vrrp"), "");
}
function standbyRouteSignature(plan) {
  return JSON.stringify([plan.primary, plan.entry, plan.ports.map(port => [port.source_route, port.route.id])]);
}
function openStandbyCutover(plan) {
  closeStandbyCutover();
  standbyCutoverID = plan.id;
  standbyCutoverRoutes = standbyRouteSignature(plan);
  const config = $("standby-cutover");
  $("standby-cutover-title").textContent = `Configure traffic cutover · ${plan.primary} → ${plan.entry}`;
  const healthPath = routes => "/ready-set?" + new URLSearchParams(routes.map(id => ["route", id]));
  $("standby-l4-primary").value = healthPath(plan.ports.map(port => port.source_route));
  $("standby-l4-entry").value = healthPath(plan.ports.map(port => port.route.id));
  updateStandbyMethod();
  config.hidden = false;
  config.open = true;
  config.scrollIntoView({block: "nearest"});
  $("standby-method").focus({preventScroll: true});
}
function updateStandbyMethod() {
  const external = $("standby-method").value === "l4";
  $("standby-l4").hidden = !external;
  $("standby-vrrp-settings").hidden = external;
  $("standby-vrrp-settings").disabled = external;
  $("standby-vrrp-output").hidden = external || !$("standby-vrrp-primary").value;
  formFeedback($("standby-vrrp"), "");
}
$("standby-method").addEventListener("change", updateStandbyMethod);
$("standby-vrrp-settings").addEventListener("input", () => {
  $("standby-vrrp-primary").value = "";
  $("standby-vrrp-entry").value = "";
  updateStandbyMethod();
});
$("standby-vrrp").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget, plan = standbyCutoverID, current = generation;
  if (!token || !connected || !plan || form.dataset.submitting || $("standby-method").value !== "vrrp") return;
  const data = new FormData(form);
  const settings = new URLSearchParams(data).toString();
  const host = prefix => ({
    interface: data.get(prefix + "_interface"), source_ip: data.get(prefix + "_ip"),
    health_address: data.get(prefix + "_health")
  });
  $("standby-vrrp-primary").value = "";
  $("standby-vrrp-entry").value = "";
  updateStandbyMethod();
  const button = event.submitter || form.querySelector("button[type=submit]");
  button.disabled = true;
  form.dataset.submitting = "true";
  try {
    const result = await api(`/v1/standby/${encodeURIComponent(plan)}/vrrp`, token, {
      virtual_ip: data.get("virtual_ip"), router_id: Number(data.get("router_id")),
      primary: host("primary"), standby: host("standby")
    });
    if (generation !== current || plan !== standbyCutoverID ||
        settings !== new URLSearchParams(new FormData(form)).toString()) return;
    $("standby-vrrp-primary").value = result.primary;
    $("standby-vrrp-entry").value = result.standby;
    updateStandbyMethod();
    formFeedback(form, "Configurations generated. Installation and client cutover are separate steps.");
  } catch (error) {
    if (generation === current && plan === standbyCutoverID) formFeedback(form, error.message, "error");
  } finally {
    delete form.dataset.submitting;
    button.disabled = false;
  }
});
function renderStandbyPlans(services, nodes, tunnels, jobs, failover) {
  updateStandbyChoices();
  const plans = services.filter(service => service.primary);
  if (standbyCutoverID && !plans.some(plan => plan.id === standbyCutoverID &&
      standbyRouteSignature(plan) === standbyCutoverRoutes)) closeStandbyCutover();
  const table = tableRows(), byID = new Map(tunnels.map(tunnel => [tunnel.id, tunnel]));
  const byJob = new Map(jobs.map(job => [job.id, job]));
  const reportedReady = (node, id) => node?.online && node.entry_health && node.routes?.some(route => route.id === id && route.ready);
  for (const plan of plans) {
    const primary = nodes.find(node => node.id === plan.primary), standby = nodes.find(node => node.id === plan.entry);
    const ready = plan.ports.every(mapping => reportedReady(primary, mapping.source_route) && reportedReady(standby, mapping.route.id));
    for (const mapping of plan.ports) {
      const row = serverTableRow(table, plan.entry, plan.id, mapping.route.id);
      cell(row, plan.id);
      cell(row, `${mapping.route.listen} · ${mapping.route.protocol}`);
      const primaryReady = reportedReady(primary, mapping.source_route), standbyReady = reportedReady(standby, mapping.route.id);
      cell(row, `${plan.primary} · ${primaryReady ? "ready" : "unready"}`, primaryReady ? "online" : "muted");
      const job = byJob.get(mapping.route_job);
      const error = mapping.error || (job?.state === "failed" && (job.error || "Publication failed"));
      const relation = failover.listeners.get(listenerKey(plan.entry, mapping.route.id));
      const standbyState = standbyReady ? (relation?.primaryOwns ? "Ready · primary owns VIP" : "Ready · cutover unconfirmed") :
        error || (job?.state === "succeeded" || mapping.state === "published" ? "Unready" : mapping.state);
      const status = cell(row, standbyState, standbyReady ? "online" : error ? "failed" : "muted");
      if (relation?.role) showTrafficRole(status, relation.role);
      cell(row, mapping.route.candidates.map(candidate => byID.get(candidate.instance)?.exit).filter(Boolean).join(", ") || "—");
      const controls = row.insertCell(); controls.className = "actions";
      serverAutoFailoverCheckbox(controls, plan, standby, jobs, "Automatic failover");
      if (ready) actionButton(controls, "Configure cutover", () => openStandbyCutover(plan));
      if (error) actionButton(controls, "View service retry", () => navigate("services"));
    }
  }
  if (!table.rows.length) emptyRow(table, 6, "No standby entries prepared.");
  applyTableRows("standby-plans", table);
}
$("entry-group-form").elements.protocol.addEventListener("change", updateEntryGroupCandidates);
function renderEntryGroups(nodes, groups) {
  updateEntryGroupCandidates();
  const table = tableRows();
  for (const group of groups) {
    const row = tableRow(table, group.id); cell(row, group.id); cell(row, `${group.listen} · ${group.protocol}`);
    cell(row, `${group.ready}/${group.members.length}${group.vip_conflict ? " · VIP conflict" : ""}`, group.vip_conflict ? "failed" : group.ready >= 2 ? "online" : "muted");
    const members = row.insertCell();
    for (const member of group.status) {
      const line = document.createElement("div");
      line.textContent = `${member.node}: ${member.ready ? "ready" : "unready"} · ${member.operation}${member.active ? " · " + member.active : ""}${member.virtual_ip ? ` · ${member.virtual_ip} ${member.owns_virtual_ip ? "owner" : "standby"}` : ""}${member.error ? " · " + member.error : ""}`;
      members.append(line);
    }
    const actions = row.insertCell(); actions.className = "actions";
    if (!group.status.some(member => member.operation === "pending")) {
      actionButton(actions, group.removing ? "Retry deletion" : "Delete group", () => perform(`/v1/entry-groups/${encodeURIComponent(group.id)}/remove`, {}, `Delete redundant entry group ${group.id} and all its listeners? Independent tunnel pairs stay available.`), true);
    }
  }
  if (!groups.length) emptyRow(table, 5, "No redundant entry groups.");
  applyTableRows("entry-groups", table);
}
$("entry-group-form").addEventListener("submit", async event => {
  event.preventDefault(); if (!token || !connected) return;
  const form = new FormData(event.target), payload = Object.fromEntries(form), members = new Map();
  for (const id of form.getAll("candidates")) {
    const tunnel = tunnelInventory.find(t => t.id === id);
    if (!tunnel) continue;
    if (!members.has(tunnel.entry)) members.set(tunnel.entry, []);
    members.get(tunnel.entry).push({instance: id});
  }
  if (members.size < 2 || [...members.values()].some(candidates => candidates.length < 2)) { formFeedback(event.target,"Choose at least two verified tunnels on each of two or more entry nodes.","error"); return; }
  delete payload.candidates;
  payload.members = [...members].map(([node, candidates]) => ({node, candidates}));
  payload.interval_seconds = Number(payload.interval_seconds); payload.optimize = form.has("optimize");
  await submitMutation(event.target, "/v1/entry-groups", payload, "Entry group submitted. Check its member readiness.");
});
$("enroll-form").addEventListener("submit",async e=>{e.preventDefault();if(!token||!connected)return;$("enrollment").textContent="";await submitMutation(e.target,"/v1/onboarding",Object.fromEntries(new FormData(e.target)),"Enrollment code generated.",enrolled=>{$("enrollment").textContent=`Node ${enrolled.id} · expires ${new Date(enrolled.expires).toLocaleTimeString()} · Code: ${enrolled.code}`;});});
function updateInstallerAuth() {
  const form = $("installer-form"), useKey = form.elements.auth.value === "key";
  for (const [id, field, enabled, required] of [
    ["installer-password", "password", !useKey, true],
    ["installer-key", "private_key", useKey, true],
    ["installer-passphrase", "passphrase", useKey, false]
  ]) {
    $(id).hidden = !enabled;
    form.elements[field].disabled = !enabled;
    form.elements[field].required = enabled && required;
    if (!enabled) form.elements[field].value = "";
  }
}
$("installer-auth").addEventListener("change", updateInstallerAuth);
async function reconnectServer(id) {
  if (!connected || installerRunning) return;
  const current = generation;
  try {
    installerRunning = true;
    await api("/v1/installations/reconnect", token, {id});
    if (current === generation) notice("Checking the Agent connection. Follow progress in Servers.");
  } catch (error) {
    if (current === generation) notice(error.message, "error");
  } finally {
    if (current === generation) {
      installerRunning = false;
      await refreshInstaller();
    }
  }
}
function retryEnrollment(job) {
  const form = $("installer-form");
  form.reset();
  updateInstallerAuth();
  form.elements.id.value = job.id;
  for (const field of ["host", "port", "user", "tunnel_host", "fingerprint"]) {
    if (job.connection?.[field] != null) form.elements[field].value = job.connection[field];
  }
  form.closest("details").open = true;
  form.scrollIntoView({block: "nearest"});
  form.elements.host.focus();
  notice("Use the original SSH identity. Verify the fingerprint and enter your current SSH credentials.");
}
async function removeManagedServer(id, credentials = null) {
  if (!token || !connected || installerRunning) return;
  const current = generation;
  if (!await confirmAction(`Permanently remove ${id}? Its Agent, Probe, Fleet configuration and dedicated SSH key will be removed. Delete its tunnels, listeners and services first.`)) return;
  if (generation !== current || !token || !connected || installerRunning) return;
  try {
    await api("/v1/installations/remove", token, credentials || {id});
    if (generation !== current) return;
    installerRunning = true;
    notice("Server cleanup accepted. Follow progress in Servers.");
    await refreshInstaller();
  } catch (error) {
    if (generation === current) notice(error.message, "error");
  }
}
async function refreshInstaller() {
  if (!connected || installerPoll) return;
  const current = generation, request = {};
  installerPoll = request;
  try {
    const [result, pending] = await Promise.all([api("/v1/installations", token), api("/v1/onboarding/pending", token)]);
    if (generation !== current) return;
    installerAvailable = result.available;
    installerRunning = result.jobs.some(job => ["installing", "removing", "reconnecting"].includes(job.state));
    installerIssues = result.jobs.filter(job => ["failed", "cleanup_pending"].includes(job.state)).map(job => ({
      key: ["installation", job.action || "", job.id], source: "Server installation", node: job.id,
      resource: job.action || "Enrollment", reason: [job.category?.replaceAll("_", " "), job.result].filter(Boolean).join(" · ") ||
        "Installer reports failure without a detailed cause."
    }));
    if (activePage === "operations") renderOperationIssues();
    const availability = installerAvailable
      ? (installerRunning ? "A server operation is in progress. Other installation and cleanup actions will become available when it finishes." : "Installer ready on this Controller.")
      : "Panel installer unavailable. Enable it on the original fleet management host.";
    if ($("installer-availability").textContent !== availability) $("installer-availability").textContent = availability;
    const list = $("installer-jobs");
    const jobs = [...result.jobs];
    for (const ticket of pending) {
      if (!jobs.some(job => job.id === ticket.id)) jobs.push({id: ticket.id, state: "unfinished", result: "Unused enrollment code."});
    }
    const saved = new Map(Array.from(list.children, line => [line.dataset.jobKey, line]));
    const focusedId = list.contains(document.activeElement) ? document.activeElement.dataset.installerAction : null;
    for (const job of jobs) {
      const key = JSON.stringify([job.id, job.action || ""]);
      const previous = saved.get(key);
      saved.delete(key);
      const signature = JSON.stringify([installerAvailable, installerRunning, job.state, job.category, job.result, job.registered]);
      if (previous && installerJobDetails.get(previous)?.signature === signature) {
        installerJobDetails.get(previous).job = job;
        continue;
      }
      const line = document.createElement("div"), title = document.createElement("strong"), detail = document.createElement("p");
      line.className = "installer-job";
      line.dataset.jobKey = key;
      line.dataset.state = job.state;
      installerJobDetails.set(line, {signature, job});
      title.textContent = `${job.id} · ${job.state.replaceAll("_", " ")}`;
      detail.textContent = [job.category?.replaceAll("_", " "), job.result].filter(Boolean).join(" · ");
      detail.hidden = !detail.textContent;
      line.append(title, detail);
      if (installerAvailable && ["failed", "unfinished", "cleanup_pending"].includes(job.state) &&
          job.action !== "reconnect" && (job.action === "remove" || !job.registered)) {
        const button = actionButton(line, job.action === "remove" ? "Retry cleanup" : "Remove unfinished enrollment", () => removeManagedServer(job.id), true);
        button.dataset.installerAction = "cleanup:" + job.id;
        button.disabled = installerRunning;
        if (installerRunning) button.title = "Wait for the current server operation to finish.";
      }
      if (installerAvailable && !job.registered && ["failed", "unfinished"].includes(job.state) &&
          job.action !== "remove" && job.action !== "reconnect") {
        const button = actionButton(line, "Retry enrollment", () => retryEnrollment(installerJobDetails.get(line).job));
        button.dataset.installerAction = "enroll:" + job.id;
        button.disabled = installerRunning;
      }
      if (previous) previous.replaceWith(line);
      else list.append(line);
    }
    for (const line of saved.values()) line.remove();
    if (focusedId && !list.contains(document.activeElement)) {
      Array.from(list.querySelectorAll("button")).find(button => button.dataset.installerAction === focusedId && !button.disabled)?.focus({preventScroll: true});
    }
  } catch {
    if (generation !== current) return;
    installerAvailable = false;
    for (const line of $("installer-jobs").children) installerJobDetails.get(line).signature = null;
    for (const button of $("installer-jobs").querySelectorAll("button")) if (!button.disabled) button.disabled = true;
    updatePanelText($("installer-availability"), "Could not reach the panel installer.");
  } finally {
    if (installerPoll === request) installerPoll = null;
    if (generation === current) {
      $("installer-submit").disabled = !installerAvailable || installerRunning || !!$("installer-form").dataset.submitting;
      $("installer-cleanup-credentials").disabled = !installerAvailable || installerRunning;
    }
  }
}
$("installer-cleanup-credentials").addEventListener("click", async () => {
  const form = $("installer-form");
  if (!installerAvailable || installerRunning || !form.reportValidity()) return;
  const payload = Object.fromEntries(new FormData(form));
  payload.port = Number(payload.port);
  for (const name of ["password", "private_key", "passphrase"]) form.elements[name].value = "";
  try { await removeManagedServer(payload.id, payload); }
  finally { for (const name of ["password", "private_key", "passphrase"]) delete payload[name]; }
});
function updateButtons() {
  $("update-check").disabled = !updateAvailable || updateRunning || updateBusy;
  $("update-start").disabled = !updateAvailable || updateRunning || updateBusy || !updateCandidate;
}
function displayUpdateJob(job) {
  updaterIssue = job?.state === "failed" ? {key: ["update", job.tag], source: "Fleet update", node: "Controller",
    resource: job.tag, reason: job.result || "Updater reports failure without a detailed cause."} : null;
  if (activePage === "operations") renderOperationIssues();
  updateRunning = ["queued", "downloading", "upgrading"].includes(job?.state);
  const message = $("update-job");
  const hidden = !job || job.state === "idle";
  if (message.hidden !== hidden) message.hidden = hidden;
  updatePanelText(message, hidden ? "" : `${job.tag} · ${job.state}${job.result ? " · " + job.result : ""}`);
  if (job?.state === "succeeded" && updateCandidate === job.tag) {
    updateCandidate = "";
    $("update-release").textContent = "Fleet update completed. Check for the next release.";
  }
  updateButtons();
}
let telegramRevision = 0;
let telegramLoading = false;
let telegramChanging = false;
let telegramPaired = false;
function renderTelegram(config) {
  const configured = Boolean(config?.configured);
  $("telegram-status").textContent = configured
    ? `@${config.username} · ${config.paired ? "Linked to a private chat" : "Waiting for pairing"}`
    : "No bot connected.";
  $("telegram-error").textContent = config?.error || "";
  $("telegram-error").hidden = !config?.error;
  $("telegram-controls").hidden = !configured;
  if (configured) $("telegram-open").href = `https://t.me/${encodeURIComponent(config.username)}`;
  else $("telegram-open").removeAttribute("href");
  $("telegram-pairing").hidden = !config?.code;
  $("telegram-code").textContent = config?.code ? `/link ${config.code}` : "";
  $("telegram-expiry").textContent = config?.code ? `Expires at ${new Date(config.code_expires).toLocaleTimeString()}.` : "";
  telegramPaired = Boolean(config?.paired);
  $("telegram-backup-setting").hidden = !telegramPaired;
  $("telegram-backup-enabled").checked = Boolean(config?.backup_enabled);
  $("telegram-backup-enabled").disabled = telegramChanging || !telegramPaired;
  const schedule = $("telegram-backup-status");
  schedule.hidden = !config?.backup_enabled;
  schedule.textContent = config?.backup_enabled
    ? [config.backup_error,
        Date.parse(config.backup_last) > 0 ? `Last sent ${new Date(config.backup_last).toLocaleString()}` : "",
        config.backup_due ? `Next attempt ${new Date(config.backup_due).toLocaleString()}` : ""].filter(Boolean).join(" · ")
    : "";
}
async function refreshTelegram() {
  if (!connected || telegramLoading || telegramChanging) return;
  const current = generation, revision = telegramRevision;
  telegramLoading = true;
  try {
    const config = await api("/v1/telegram", token);
    if (current === generation && revision === telegramRevision) renderTelegram(config);
  } catch (error) {
    if (current === generation && revision === telegramRevision) {
      $("telegram-error").textContent = error.message;
      $("telegram-error").hidden = false;
    }
  } finally {
    telegramLoading = false;
  }
}
async function changeTelegram(path, payload) {
  if (!connected || telegramChanging) return;
  const current = generation, form = $("telegram-form");
  telegramRevision++;
  telegramChanging = true;
  $("telegram-backup-enabled").disabled = true;
  const buttons = [form.querySelector("button"), $("telegram-pair"), $("telegram-remove")];
  for (const button of buttons) button.disabled = true;
  formFeedback(form, "");
  try {
    const config = await api(path, token, payload);
    if (current !== generation) return;
    form.reset();
    renderTelegram(config);
  } catch (error) {
    if (current === generation) formFeedback(form, error.message, "error");
  } finally {
    telegramChanging = false;
    for (const button of buttons) button.disabled = false;
    $("telegram-backup-enabled").disabled = !telegramPaired;
    if (current === generation) refreshTelegram();
  }
}
$("telegram-form").addEventListener("submit", event => {
  event.preventDefault();
  const payload = Object.fromEntries(new FormData(event.currentTarget));
  event.currentTarget.reset();
  changeTelegram("/v1/telegram", payload);
});
$("telegram-pair").addEventListener("click", async () => {
  const current = generation;
  if (await confirmAction("Generate a new code? This will unlink the current Telegram chat.") && current === generation) {
    changeTelegram("/v1/telegram/pair", {});
  }
});
$("telegram-remove").addEventListener("click", async () => {
  const current = generation;
  if (await confirmAction("Disconnect this bot and stop Telegram monitoring and alerts?") && current === generation) {
    changeTelegram("/v1/telegram/remove", {});
  }
});
$("telegram-backup-enabled").addEventListener("change", async event => {
  const input = event.currentTarget, enabled = input.checked, current = generation;
  input.checked = !enabled;
  if (enabled && !await confirmAction("Send the encrypted backup and its passphrase together to the paired private Telegram chat every 24 hours?")) return;
  if (current === generation) changeTelegram("/v1/telegram/backup", {enabled});
});

async function refreshUpdates() {
  if (!connected || updatePoll) return;
  const current = generation, request = {};
  updatePoll = request;
  try {
    const result = await api("/v1/updates", token);
    if (generation !== current) return;
    updateAvailable = result.available;
    updatePanelText($("update-availability"), updateAvailable
      ? "Fleet updater ready on this Controller."
      : "Fleet updater unavailable. Enable it on the original fleet management host.");
    if (updateAvailable) displayUpdateJob(result.job);
  } catch {
    if (generation !== current) return;
    updateAvailable = false;
    updatePanelText($("update-availability"), "Could not reach the fleet updater.");
  } finally {
    if (updatePoll === request) updatePoll = null;
    if (generation === current) updateButtons();
  }
}
$("update-check").addEventListener("click", async () => {
  if (!token || !connected || !updateAvailable || updateBusy || updateRunning) return;
  const current = generation;
  updateBusy = true; updateCandidate = ""; updateButtons();
  const message = $("update-release");
  message.hidden = false; message.textContent = "Checking published releases…";
  try {
    const result = await api("/v1/updates/check", token, {});
    if (generation !== current) return;
    updateCandidate = result.latest || "";
    message.textContent = updateCandidate
      ? `Installed ${result.current} · Available ${updateCandidate}`
      : `${result.current} is up to date.`;
  } catch (error) {
    if (generation === current) message.textContent = error.message;
  } finally {
    if (generation === current) { updateBusy = false; updateButtons(); }
  }
});
$("update-start").addEventListener("click", async () => {
  if (!token || !connected || !updateAvailable || updateBusy || updateRunning || !updateCandidate) return;
  const current = generation, tag = updateCandidate;
  if (!await confirmAction(`Upgrade the entire fleet to ${tag}? Engine restarts may briefly interrupt active connections.`)) return;
  if (generation !== current || !connected || updateBusy || updateRunning || tag !== updateCandidate) return;
  updateBusy = true; updateButtons();
  try {
    const result = await api("/v1/updates", token, {tag});
    if (generation === current) displayUpdateJob(result.job);
  } catch (error) {
    if (generation === current) {
      $("update-release").hidden = false;
      $("update-release").textContent = error.message;
    }
  } finally {
    if (generation === current) { updateBusy = false; updateButtons(); refreshUpdates(); }
  }
});
$("installer-scan").addEventListener("click", async () => {
  if (!token || !connected || !installerAvailable) return;
  const form = $("installer-form"), current = generation;
  const host = form.elements.host.value.trim(), port = Number(form.elements.port.value);
  if (!form.elements.host.reportValidity() || !form.elements.port.reportValidity()) return;
  $("installer-scan").disabled = true;
  $("installer-fingerprints").textContent = "Reading SSH host keys…";
  try {
    const result = await api("/v1/installations/host-key", token, {host, port});
    if (generation !== current || host !== form.elements.host.value.trim() || port !== Number(form.elements.port.value)) return;
    $("installer-fingerprints").textContent = result.keys.map(key => `${key.algorithm} · ${key.fingerprint}`).join(" | ");
  } catch (error) {
    if (generation === current) $("installer-fingerprints").textContent = error.message;
  } finally { $("installer-scan").disabled = false; }
});
for (const field of ["host", "port"]) $("installer-form").elements[field].addEventListener("input", () => {
  $("installer-form").elements.fingerprint.value = "";
  $("installer-fingerprints").textContent = "Read the SSH host keys and verify the fingerprint for this address.";
});
$("installer-form").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.target;
  if (!installerAvailable || installerRunning || !token || !connected || form.dataset.submitting) return;
  const payload = Object.fromEntries(new FormData(form));
  payload.port = Number(payload.port);
  for (const name of ["password", "private_key", "passphrase"]) form.elements[name].value = "";
  try {
    await submitMutation(form, "/v1/installations", payload, "Installation accepted. Follow progress on this page.",
      () => { installerRunning = true; });
  } finally {
    for (const name of ["password", "private_key", "passphrase"]) delete payload[name];
    $("installer-submit").disabled = !installerAvailable || installerRunning;
    refreshInstaller();
  }
});
function editServer(node) {
  const form = $("server-edit-form"), section = $("server-edit");
  for (const field of ["id","display_name","tunnel_host"]) form.elements[field].value = node[field] || "";
  section.hidden = false;
  section.open = true;
  form.elements.display_name.focus();
  section.scrollIntoView({block:"nearest"});
}
$("server-edit-cancel").addEventListener("click", () => { $("server-edit").hidden = true; $("server-edit-form").reset(); });
$("server-edit-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (!token || !connected) return;
  const payload = Object.fromEntries(new FormData(event.target));
  const id = payload.id;
  delete payload.id;
  await submitMutation(event.target, `/v1/nodes/${encodeURIComponent(id)}/profile`, payload, "Server settings saved.", () => {
    $("server-edit").hidden = true;
    event.target.reset();
  });
});

function updateMetricTargets(nodes) {
  replaceOptions($("metric-target"), [["", "Select a tunnel instance"], ...nodes.flatMap(node => (node.instances || []).map(instance => [JSON.stringify([node.id, instance.id]), `${node.id} · ${instance.id} (${instance.engine})`]))]);
}

async function refreshMetrics() {
  const selected = $("metric-target").value, revision = ++metricRevision, current = generation;
  if (!token || !selected) { drawMetrics([]); return; }
  const [node, instance] = JSON.parse(selected);
  try {
    const history = await api(`/v1/metrics?${new URLSearchParams({node, instance})}`, token);
    if (revision === metricRevision && current === generation) drawMetrics(history);
  } catch (err) {
    if (revision === metricRevision && current === generation) {
      updatePanelText($("metric-caption"), metricSamples.length ? `Showing last received traffic data. ${err.message}` : err.message);
    }
  }
}

function drawMetrics(samples) {
  metricSamples = samples;
  const last = samples.at(-1);
  const speed = value => Number.isFinite(value) ? `${(value / 1e6).toFixed(2)} MB/s` : "—";
  updatePanelText($("metric-tx"), `TX ${speed(last?.tx_bytes_per_second)}`);
  updatePanelText($("metric-rx"), `RX ${speed(last?.rx_bytes_per_second)}`);
  const selected = $("metric-target").value;
  const [node, id] = selected ? JSON.parse(selected) : [];
  const engine = availableNodes.find(n => n.id === node)?.instances?.find(i => i.id === id)?.engine;
  updatePanelText($("metric-caption"), samples.length ? `${samples.length} recent samples · last seen ${new Date(last.at).toLocaleTimeString()} · ${hasPoolTelemetry(engine,last.telemetry)?`${last.telemetry.healthy_pool}/${last.telemetry.total_pool} ${poolLabel(engine)}`:"Native pool unavailable"} · ${last.telemetry.active_streams} streams` : selected ? "No recent telemetry for the selected instance." : "Select an instance to view its recent telemetry.");
  const canvas = $("traffic-chart"), width = canvas.clientWidth, height = canvas.clientHeight;
  if (!width || !height) return;
  const ratio = Math.min(window.devicePixelRatio || 1, 3);
  const points = samples.map(sample => ({time: Date.parse(sample.at), tx: sample.tx_bytes_per_second, rx: sample.rx_bytes_per_second}));
  const frame = JSON.stringify([width, height, ratio, document.documentElement.dataset.theme, selected, points]);
  if (frame === metricChartFrame) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  metricChartFrame = frame;
  overviewWidgets.clearTrafficChart();
  const pixelWidth = Math.round(width * ratio), pixelHeight = Math.round(height * ratio);
  if (canvas.width !== pixelWidth) canvas.width = pixelWidth;
  if (canvas.height !== pixelHeight) canvas.height = pixelHeight;
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.clearRect(0, 0, pixelWidth, pixelHeight);
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  if (points.length < 2) return;
  const left = width < 400 ? 44 : 64, top = 14, right = width - 12, bottom = height - 30;
  if (right <= left || bottom <= top) return;
  const first = points[0].time, end = points.at(-1).time;
  const peak = Math.max(125000, ...points.flatMap(point => [point.tx, point.rx]).filter(Number.isFinite));
  const x = time => left + (time - first) / Math.max(1, end - first) * (right - left);
  const y = rate => bottom - rate / peak * (bottom - top);
  const colors = getComputedStyle(document.documentElement);
  ctx.font = "11px system-ui"; ctx.fillStyle = colors.getPropertyValue("--muted").trim(); ctx.strokeStyle = colors.getPropertyValue("--border").trim();
  for (let tick = 0; tick <= 4; tick++) {
    const rate = peak * tick / 4, line = y(rate);
    ctx.beginPath(); ctx.moveTo(left, line); ctx.lineTo(right, line); ctx.stroke();
    ctx.fillText(`${(rate / 1e6).toFixed(2)}`, 6, line + 3);
  }
  ctx.fillText("MB/s", 6, bottom + 18);
  ctx.fillText(new Date(first).toLocaleTimeString(), left, height - 8);
  const endLabel = new Date(end).toLocaleTimeString(); ctx.fillText(endLabel, right - ctx.measureText(endLabel).width, height - 8);
  for (const [key, color] of [["tx", "--tx"], ["rx", "--rx"]]) {
    ctx.strokeStyle = colors.getPropertyValue(color).trim(); ctx.lineWidth = 2; ctx.beginPath(); let previous = null;
    ctx.setLineDash(key === "rx" ? [5,3] : []);
    for (const point of points) {
      if (!Number.isFinite(point[key])) { previous = null; continue; }
      if (previous === null || point.time - previous > 120000) ctx.moveTo(x(point.time), y(point[key]));
      else ctx.lineTo(x(point.time), y(point[key]));
      previous = point.time;
    }
    ctx.stroke();
  }
  ctx.setLineDash([]);
  overviewWidgets.decorateTrafficChart(samples, canvas, ctx);
}

$("metric-target").addEventListener("change", () => { drawMetrics([]); refreshMetrics(); });
window.addEventListener("resize", () => { if (activePage === "monitoring") drawMetrics(metricSamples); });

/* ---- Liquid Glass UI enhancements: progress bars and activity indicator.
   Purely presentational; observes panel-rendered DOM and never touches API logic. ---- */
(() => {
  const $id = id => document.getElementById(id);
  const levelFor = (pct, invert = false) => {
    const v = invert ? 100 - pct : pct;
    return v >= 90 ? "crit" : v >= 75 ? "warn" : "ok";
  };
  function meter(pct, level, indeterminate = false) {
    const bar = document.createElement("span"), fill = document.createElement("i");
    bar.className = "meter"; bar.setAttribute("role", "progressbar");
    bar.setAttribute("aria-valuemin", "0"); bar.setAttribute("aria-valuemax", "100");
    if (indeterminate) bar.dataset.indeterminate = "";
    else { bar.setAttribute("aria-valuenow", String(Math.round(pct))); bar.style.setProperty("--v", `${Math.max(0, Math.min(100, pct))}%`); }
    bar.dataset.level = level || "ok";
    bar.append(fill);
    return bar;
  }
  const watch = (el, fn, opts = {childList: true}) => {
    if (!el) return;
    if (el.tagName === "TBODY") observeTablePresentation(el, fn);
    else {
      fn();
      new MutationObserver(fn).observe(el, opts);
    }
  };
  const parseFraction = text => { const m = /^\s*(\d+)\s*\/\s*(\d+)/.exec(text || ""); return m ? [Number(m[1]), Number(m[2])] : null; };
  const fractionLevel = (a, b) => b === 0 ? "idle" : a === b ? "ok" : a / b >= .5 ? "warn" : "crit";

  // Percent cells (CPU, memory) in the node resources table.
  function enhancePercentCell(td) {
    if (!td || td.querySelector(".meter-cell")) return;
    const m = /^(\d+(?:\.\d+)?)%$/.exec(td.textContent.trim());
    if (!m) return;
    const pct = Number(m[1]), wrap = document.createElement("div"), value = document.createElement("span");
    wrap.className = "meter-cell"; wrap.dataset.kind = "pct"; value.className = "meter-value"; value.textContent = `${m[1]}%`;
    wrap.append(meter(pct, levelFor(pct)), value);
    td.replaceChildren(wrap);
  }
  watch($id("resources"), () => { for (const row of $id("resources").rows) { enhancePercentCell(row.cells[4]); enhancePercentCell(row.cells[5]); } });

  // Native pool health in the instance inventory (column "Pool health": "h/t healthy").
  watch($id("inventory"), () => {
    for (const row of $id("inventory").rows) {
      const td = row.cells[5];
      if (!td || td.querySelector(".meter-cell") || row.cells.length < 8) continue;
      const f = parseFraction(td.textContent); if (!f || !f[1]) continue;
      const wrap = document.createElement("div"), value = document.createElement("span");
      wrap.className = "meter-cell"; wrap.dataset.kind = "frac"; value.className = "meter-value"; value.textContent = td.textContent.trim();
      wrap.append(meter(f[0] / f[1] * 100, fractionLevel(f[0], f[1])), value);
      td.replaceChildren(wrap);
    }
  });

  // Overview cards and activity rows showing "a/b".
  function attachFraction(id, host, anchor) {
    const el = $id(id); if (!el || !host) return;
    const sync = () => {
      const f = parseFraction(el.textContent), pct = f && f[1] ? f[0] / f[1] * 100 : 0, level = f ? fractionLevel(f[0], f[1]) : "idle";
      let bar = host.querySelector(":scope > .meter");
      if (!bar) { bar = meter(pct, level); anchor ? anchor.after(bar) : host.append(bar); return; }
      bar.style.setProperty("--v", `${Math.max(0, Math.min(100, pct))}%`); bar.dataset.level = level; bar.setAttribute("aria-valuenow", String(Math.round(pct)));
    };
    watch(el, sync, {childList: true, characterData: true, subtree: true});
  }
  for (const id of ["nodes", "pools"]) attachFraction(id, $id(id)?.closest(".card"), $id(id));
  for (const id of ["active-tunnels", "ready-routes", "ready-groups"]) attachFraction(id, $id(id)?.closest("a"));

  // In-flight operations in the Operations table get an indeterminate bar.
  const RUNNING = /^(pending|running|queued|installing|removing|downloading|upgrading|in progress)$/i;
  watch($id("jobs"), () => {
    for (const row of $id("jobs").rows) {
      const td = row.cells[3];
      if (!td || td.querySelector(".meter") || row.cells.length < 5) continue;
      if (RUNNING.test(td.textContent.trim())) td.append(meter(0, "ok", true));
    }
  });
  watch($id("installer-jobs"), () => {
    for (const line of $id("installer-jobs").children) {
      if (line.querySelector(".meter")) continue;
      if (RUNNING.test(line.dataset.state || "")) line.append(meter(0, "ok", true));
    }
  });

  // Fleet update progress: queued -> downloading -> upgrading.
  const updateJob = $id("update-job");
  if (updateJob) {
    const steps = {queued: 12, downloading: 45, upgrading: 82, succeeded: 100};
    const bar = meter(0, "ok");
    bar.classList.add("meter-inline");
    bar.hidden = true;
    updateJob.after(bar);
    const sync = () => {
      const state = (updateJob.textContent.split("·")[1] || "").trim().toLowerCase();
      const hidden = updateJob.hidden || !Object.hasOwn(steps, state);
      if (bar.hidden !== hidden) bar.hidden = hidden;
      if (hidden || bar.getAttribute("aria-valuenow") === String(steps[state])) return;
      bar.style.setProperty("--v", `${steps[state]}%`);
      bar.setAttribute("aria-valuenow", String(steps[state]));
    };
    watch(updateJob, sync, {childList: true, characterData: true, subtree: true, attributes: true, attributeFilter: ["hidden"]});
  }

})();

const overviewWidgets = (() => {
  const $id = id => document.getElementById(id);
  const NS = "http://www.w3.org/2000/svg";
  const MAX = 60;
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const sv = (tag, attrs = {}, cls) => { const e = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); if (cls) e.setAttribute("class", cls); return e; };
  const push = (arr, v) => { arr.push(v); if (arr.length > MAX) arr.shift(); };
  const fmtTime = t => new Date(t).toLocaleTimeString();
  const levelFor = pct => pct >= 90 ? "crit" : pct >= 75 ? "warn" : "ok";

  // Graph samples live in memory. The byte totals use the shared traffic ledger.
  const hist = {t: [], online: [], total: [], instances: [], lanes: [], lanesTotal: [], pending: [], throughput: [], status: [], nodes: new Map()};
  function resetHistory() { for (const k of ["t", "online", "total", "instances", "lanes", "lanesTotal", "pending", "throughput", "status"]) hist[k].length = 0; hist.nodes.clear(); }
  function record(nodes, jobs, throughput) {
    const now = Date.now(), online = nodes.filter(n => n.online).length;
    let inst = 0, lanes = 0, lanesTotal = 0;
    for (const n of nodes) for (const i of n.instances || []) { inst++; if (n.online && i.engine !== "wildback" && i.telemetry) { lanes += i.telemetry.healthy_pool || 0; lanesTotal += i.telemetry.total_pool || 0; } }
    const failed = jobs.filter(j => j.state === "failed").length, pending = jobs.filter(j => j.state === "pending").length;
    push(hist.t, now); push(hist.online, online); push(hist.total, nodes.length); push(hist.instances, inst);
    push(hist.lanes, lanes); push(hist.lanesTotal, lanesTotal); push(hist.pending, pending); push(hist.throughput, throughput);
    push(hist.status, nodes.length && !online ? "crit" : (online < nodes.length || failed) ? "warn" : "ok");
    for (const n of nodes) {
      let h = hist.nodes.get(n.id); if (!h) hist.nodes.set(n.id, h = {cpu: [], mem: []});
      const r = n.online ? n.resources : null;
      push(h.cpu, r?.cpu_percent ?? null);
      push(h.mem, r?.memory_total ? 100 * (1 - r.memory_available / r.memory_total) : null);
    }
  }

  /* ---------- tooltip (delegated, one shared element) ---------- */
  const tip = el("div", "chart-tip"); tip.setAttribute("role", "tooltip"); tip.hidden = true; document.body.append(tip);
  const guide = el("div", "chart-guide"); guide.hidden = true; document.body.append(guide);
  function showTip(text, x, y) {
    tip.textContent = text; tip.hidden = false;
    const w = tip.offsetWidth, h = tip.offsetHeight;
    tip.style.setProperty("left", `${Math.max(8, Math.min(innerWidth - w - 8, x + 14))}px`);
    tip.style.setProperty("top", `${Math.max(8, y - h - 12)}px`);
  }
  const hideTip = () => { tip.hidden = true; guide.hidden = true; };
  document.addEventListener("pointermove", e => {
    const spark = e.target.closest?.("svg.spark");
    if (spark && spark.__tip) { const r = spark.getBoundingClientRect(); const t = spark.__tip(Math.max(0, Math.min(1, (e.clientX - r.left) / r.width))); if (t) { showTip(t, e.clientX, r.top); return; } }
    const d = e.target.closest?.("[data-tip]");
    if (d) { showTip(d.dataset.tip, e.clientX, e.clientY); return; }
    if (!e.target.closest?.("#traffic-chart")) hideTip();
  });
  document.addEventListener("pointerleave", hideTip);
  document.addEventListener("scroll", hideTip, {passive: true});

  /* ---------- sparkline (updated in place) ---------- */
  let gid = 0;
  function sparkline(color, unit = "") {
    const id = `sg${++gid}`;
    const svg = sv("svg", {viewBox: "0 0 120 36", preserveAspectRatio: "none", role: "img", "aria-hidden": "true"}, "spark");
    svg.style.setProperty("color", color);
    const defs = sv("defs"), g = sv("linearGradient", {id, x1: 0, y1: 0, x2: 0, y2: 1});
    g.append(sv("stop", {offset: "0%", "stop-color": "currentColor", "stop-opacity": ".35"}), sv("stop", {offset: "100%", "stop-color": "currentColor", "stop-opacity": "0"}));
    defs.append(g);
    const area = sv("path", {fill: `url(#${id})`}, "spark-area"), line = sv("path", {fill: "none", "vector-effect": "non-scaling-stroke"}, "spark-line");
    const dot = sv("circle", {r: 2.6}, "spark-dot");
    svg.append(defs, area, line, dot);
    let current = [];
    svg.__update = (values, times) => {
      current = values.map((v, i) => ({v, t: times?.[i]}));
      const pts = current.map((p, i) => [i, p.v]).filter(p => Number.isFinite(p[1]));
      if (pts.length < 2) { area.setAttribute("d", ""); line.setAttribute("d", ""); dot.setAttribute("visibility", "hidden"); return; }
      const lo = Math.min(...pts.map(p => p[1])), hi = Math.max(...pts.map(p => p[1])), span = hi - lo || 1;
      const x = i => i / Math.max(1, values.length - 1) * 120, y = v => 31 - (v - lo) / span * 26;
      let d = `M${x(pts[0][0]).toFixed(1)} ${y(pts[0][1]).toFixed(1)}`;
      for (let i = 1; i < pts.length; i++) { const [ax, ay] = [x(pts[i - 1][0]), y(pts[i - 1][1])], [bx, by] = [x(pts[i][0]), y(pts[i][1])], mx = (ax + bx) / 2; d += `C${mx.toFixed(1)} ${ay.toFixed(1)} ${mx.toFixed(1)} ${by.toFixed(1)} ${bx.toFixed(1)} ${by.toFixed(1)}`; }
      line.setAttribute("d", d);
      const last = pts.at(-1);
      area.setAttribute("d", `${d}L${x(last[0]).toFixed(1)} 36L${x(pts[0][0]).toFixed(1)} 36Z`);
      dot.setAttribute("visibility", "visible"); dot.setAttribute("cx", x(last[0]).toFixed(1)); dot.setAttribute("cy", y(last[1]).toFixed(1));
    };
    svg.__tip = frac => {
      const i = Math.round(frac * Math.max(0, current.length - 1)), p = current[i];
      return p && Number.isFinite(p.v) ? `${p.t ? fmtTime(p.t) + " · " : ""}${Number.isInteger(p.v) ? p.v : p.v.toFixed(1)}${unit}` : "";
    };
    return svg;
  }

  /* ---------- labelled bar gauge (updated in place) ---------- */
  function ring(label) {
    const wrap = el("div", "gauge"), bar = el("span", "meter"), fill = el("i"), text = el("span", "gauge-value", "—");
    bar.setAttribute("aria-hidden", "true"); bar.append(fill);
    wrap.append(el("span", "gauge-label", label), text, bar);
    wrap.__set = (pct, tipText) => {
      const ok = Number.isFinite(pct);
      const width = `${ok ? Math.max(0, Math.min(100, pct)) : 0}%`, level = ok ? levelFor(pct) : "idle";
      const tip = tipText || `${label}: ${ok ? pct.toFixed(1) + "%" : "no data"}`;
      if (bar.style.getPropertyValue("--v") !== width) bar.style.setProperty("--v", width);
      if (wrap.dataset.level !== level) wrap.dataset.level = bar.dataset.level = level;
      updatePanelText(text, ok ? `${Math.round(pct)}%` : "—");
      if (wrap.dataset.tip !== tip) wrap.dataset.tip = tip;
    };
    return wrap;
  }

  /* ---------- build overview widgets once ---------- */
  const overview = $id("view-overview");
  const grid = overview?.querySelector(".overview-grid");
  let fleetBody, timelineStrip, distTunnels, distJobs, timelineLabel;
  if (overview && grid) {
    const fleet = el("section", "panel fleet-panel");
    const head = el("div", "panel-heading"), hd = el("div"); hd.append(el("h2", "", "Fleet resources"), el("p", "", "Live CPU and memory per server, with recent history."));
    head.append(hd, Object.assign(el("a", "text-link", "Server details →"), {href: "#servers"}));
    fleetBody = el("div", "gauge-grid"); fleetBody.id = "fleet-gauges";
    fleet.append(head, fleetBody);
    const status = el("section", "panel status-panel");
    const h2 = el("div", "panel-heading"), hd2 = el("div"); timelineLabel = el("p", "", "Waiting for data…");
    hd2.append(el("h2", "", "Fleet status timeline"), timelineLabel); h2.append(hd2);
    timelineStrip = el("div", "timeline"); timelineStrip.setAttribute("role", "img"); timelineStrip.setAttribute("aria-label", "Recent fleet status samples");
    for (let i = 0; i < MAX; i++) timelineStrip.append(el("i"));
    const dists = el("div", "dist-grid");
    const mk = title => { const box = el("div", "dist"); const bar = el("div", "stack"); const legend = el("ul", "legend"); box.append(el("h3", "", title), bar, legend); box.__bar = bar; box.__legend = legend; return box; };
    distTunnels = mk("Tunnels by state"); distJobs = mk("Operations by state");
    dists.append(distTunnels, distJobs);
    status.append(h2, timelineStrip, dists);
    grid.before(fleet, status);
  }

  // card sparklines
  const sparks = {};
  for (const [id, color, unit] of [["throughput", "var(--tx)", " MB/s"], ["nodes", "var(--spark)", " online"], ["instances", "var(--spark)", " instances"], ["pools", "var(--spark)", " healthy lanes"], ["pending", "var(--spark)", " pending"]]) {
    const card = $id(id)?.closest(".card"); if (!card) continue;
    const s = sparkline(color, unit); card.append(s); sparks[id] = s;
  }

  const STATE_CLASS = s => /^(active|ok|ready|online|succeeded|done|healthy)$/i.test(s) ? "ok" : /^(failed|error|offline|unhealthy)$/i.test(s) ? "crit" : "warn";
  function renderDist(box, items) {
    const counts = new Map(); for (const s of items) counts.set(s || "unknown", (counts.get(s || "unknown") || 0) + 1);
    const total = items.length, entries = [...counts].sort((a, b) => a[0].localeCompare(b[0]));
    const bar = box.__bar, legend = box.__legend;
    const keys = entries.map(e => e[0]).join("|");
    if (bar.dataset.keys !== keys) {
      bar.dataset.keys = keys; bar.replaceChildren(); legend.replaceChildren();
      for (const [name] of entries) { const seg = el("i"); seg.dataset.k = name; seg.className = STATE_CLASS(name); bar.append(seg); const li = el("li"); li.dataset.k = name; li.className = STATE_CLASS(name); li.append(el("span", "dot"), el("span", "name", name), el("b")); legend.append(li); }
    }
    bar.classList.toggle("empty", !total);
    for (const [name, n] of entries) {
      const seg = bar.querySelector(`[data-k="${CSS.escape(name)}"]`); if (!seg) continue;
      seg.style.setProperty("--w", String(n)); seg.dataset.tip = `${name}: ${n} of ${total}`;
      const b = legend.querySelector(`[data-k="${CSS.escape(name)}"] b`); if (b) updatePanelText(b, n);
    }
    if (!total && !legend.children.length) legend.append(Object.assign(el("li", "muted"), {textContent: "No records yet"}));
    else if (total) legend.querySelector(".muted")?.remove();
  }

  const tiles = new Map();
  function updateWidgets(nodes, jobs, tunnels) {
    // sparklines on cards
    sparks.throughput?.__update(hist.throughput, hist.t);
    sparks.nodes?.__update(hist.online, hist.t); sparks.instances?.__update(hist.instances, hist.t);
    sparks.pools?.__update(hist.lanes, hist.t); sparks.pending?.__update(hist.pending, hist.t);
    if (!fleetBody) return;
    // fleet tiles (keyed, reused)
    const seen = new Set();
    for (const n of nodes) {
      seen.add(n.id);
      let t = tiles.get(n.id);
      if (!t) {
        const root = el("article", "node-tile"), top = el("div", "tile-top"), name = el("strong"), badge = el("span", "badge");
        const rings = el("div", "rings"), cpu = ring("CPU"), mem = ring("Memory"), info = el("div", "tile-info"), load = el("span", "muted"), seenAt = el("span", "muted");
        info.append(load, seenAt); rings.append(cpu, mem, info);
        const sp = sparkline("var(--spark)", "% CPU");
        const traffic = el("div", "tile-traffic");
        top.append(name, badge); root.append(top, rings, traffic, sp);
        root.dataset.node = n.id; t = {root, name, badge, cpu, mem, load, seenAt, traffic, sp}; tiles.set(n.id, t); fleetBody.append(root);
      }
      const r = n.online ? n.resources : null, h = hist.nodes.get(n.id);
      updatePanelText(t.name, n.display_name ? `${n.display_name} (${n.id})` : n.id);
      updatePanelText(t.badge, n.online ? "online" : "offline");
      const badgeClass = `badge ${n.online ? "ok" : "idle"}`;
      if (t.badge.className !== badgeClass) t.badge.className = badgeClass;
      t.cpu.__set(r?.cpu_percent ?? NaN); t.mem.__set(r?.memory_total ? 100 * (1 - r.memory_available / r.memory_total) : NaN);
      updatePanelText(t.load, Number.isFinite(r?.load_1) ? `Load ${r.load_1.toFixed(2)}` : "No resource data");
      updatePanelText(t.seenAt, n.last_seen && new Date(n.last_seen).getFullYear() > 2000 ? `Seen ${fmtTime(n.last_seen)}` : "");
      t.sp.__update(h?.cpu || [], hist.t);
    }
    for (const [id, t] of tiles) if (!seen.has(id)) { t.root.remove(); tiles.delete(id); }
    // timeline
    const cells = timelineStrip.children, offset = MAX - hist.status.length;
    for (let i = 0; i < MAX; i++) {
      const c = cells[i], k = i - offset;
      if (k < 0) { if (c.className) c.className = ""; c.removeAttribute("data-tip"); continue; }
      if (c.className !== hist.status[k]) c.className = hist.status[k]; c.dataset.tip = `${fmtTime(hist.t[k])} · ${hist.status[k] === "ok" ? "All healthy" : hist.status[k] === "warn" ? "Degraded" : "Down"} (${hist.online[k]}/${hist.total[k]} servers online)`;
    }
    const last = hist.status.at(-1);
    updatePanelText(timelineLabel, `${hist.status.length} samples this session · currently ${last === "ok" ? "healthy" : last === "warn" ? "degraded" : last ? "down" : "unknown"}`);
    renderDist(distTunnels, tunnels.map(t => t.state));
    renderDist(distJobs, jobs.map(j => j.state));
  }

  /* ---------- traffic chart: area fill, hover readout, skip identical redraws ---------- */
  let geom = null;
  function decorateTrafficChart(samples, canvas, ctx) {
    geom = null;
    const width = canvas.clientWidth, height = canvas.clientHeight;
    const points = samples.map(s => ({time: Date.parse(s.at), tx: s.tx_bytes_per_second, rx: s.rx_bytes_per_second, pool: s.telemetry}));
    if (!width || !height || points.length < 2) return;
    const left = width < 400 ? 44 : 64, top = 14, right = width - 12, bottom = height - 30;
    if (right <= left || bottom <= top) return;
    const first = points[0].time, end = points.at(-1).time;
    const peak = Math.max(125000, ...points.flatMap(p => [p.tx, p.rx]).filter(Number.isFinite));
    const x = t => left + (t - first) / Math.max(1, end - first) * (right - left), y = v => bottom - v / peak * (bottom - top);
    const css = getComputedStyle(document.documentElement);
    ctx.save(); ctx.globalCompositeOperation = "destination-over";
    for (const [key, color] of [["rx", "--rx"], ["tx", "--tx"]]) {
      const c = css.getPropertyValue(color).trim(), grad = ctx.createLinearGradient(0, top, 0, bottom);
      grad.addColorStop(0, c + (key === "rx" ? "2b" : "4d")); grad.addColorStop(1, c + "00");
      ctx.fillStyle = grad; let prev = null, start = null;
      const close = () => { if (start != null) { ctx.lineTo(x(prev), bottom); ctx.lineTo(x(start), bottom); ctx.closePath(); ctx.fill(); } start = null; };
      for (const p of points) {
        if (!Number.isFinite(p[key])) { close(); prev = null; continue; }
        if (prev === null || p.time - prev > 120000) { close(); ctx.beginPath(); ctx.moveTo(x(p.time), y(p[key])); start = p.time; }
        else ctx.lineTo(x(p.time), y(p[key]));
        prev = p.time;
      }
      close();
    }
    ctx.restore();
    geom = {points, x, left, right, top, bottom};
  }
  const chart = $id("traffic-chart");
  if (chart) {
    const speed = v => Number.isFinite(v) ? `${(v / 1e6).toFixed(2)} MB/s` : "—";
    chart.addEventListener("pointermove", e => {
      if (!geom) return;
      const r = chart.getBoundingClientRect(), px = e.clientX - r.left;
      let best = null, dist = Infinity;
      for (const p of geom.points) { const d = Math.abs(geom.x(p.time) - px); if (d < dist) { dist = d; best = p; } }
      if (!best || px < geom.left - 4 || px > geom.right + 4) { hideTip(); return; }
      guide.hidden = false; guide.style.setProperty("left", `${r.left + geom.x(best.time)}px`); guide.style.setProperty("top", `${r.top + geom.top}px`); guide.style.setProperty("height", `${geom.bottom - geom.top}px`);
      showTip(`${fmtTime(best.time)}\nTX ${speed(best.tx)}\nRX ${speed(best.rx)}`, e.clientX, r.top + geom.top + 30);
    });
    chart.addEventListener("pointerleave", hideTip);
    chart.setAttribute("role", "img"); chart.setAttribute("aria-label", "Traffic history chart: transmit and receive rate over time");
  }
  function updateTraffic() {
    for (const [id, tile] of tiles) {
      const totals = trafficLedger.get(id);
      updatePanelText(tile.traffic, totals ? `Total traffic · ↑ ${formatBytes(totals.tx)}   ↓ ${formatBytes(totals.rx)}` : "Waiting for traffic totals");
    }
  }
  return {
    update(nodes, jobs, tunnels, throughput) {
      record(nodes, jobs, throughput);
      const enrolled = new Set(nodes.map(node => node.id));
      for (const id of hist.nodes.keys()) if (!enrolled.has(id)) hist.nodes.delete(id);
      updateWidgets(nodes, jobs, tunnels);
      updateTraffic();
    },
    clear() {
      resetHistory();
      updateWidgets([], [], []);
      hideTip();
    },
    decorateTrafficChart,
    clearTrafficChart() { geom = null; },
    updateTraffic,
  };
})();


/* ---- Liquid Glass UI v3: state badges, route-health bars, per-page summaries (presentation only) ---- */
(() => {
  const $id = id => document.getElementById(id);
  const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const watch = observeTablePresentation;
  const kind = s => /^(active|ok|ready|online|succeeded|done|healthy|installed|running)/i.test(s) ? "ok"
    : /(fail|error|offline|unhealthy|rollback_failed|cleanup_failed|revoked|conflict)/i.test(s) ? "crit"
    : /^(pending|queued|installing|removing|downloading|upgrading|deleting|provisioning|unfinished|cleanup_pending|waiting)/i.test(s) ? "warn" : "idle";
  function badgeify(body, index) {
    if (!body) return;
    for (const row of body.rows) {
      const td = row.cells[index];
      if (!td || td.colSpan > 1 || td.querySelector(".badge") || row.cells.length <= index + 1) continue;
      const node = td.firstChild;
      if (!node || node.nodeType !== Node.TEXT_NODE) continue;
      const text = node.textContent.trim(); if (!text || text === "—" || text.length > 28) continue;
      const b = mk("span", `badge ${kind(text)}`, text); td.className = ""; node.replaceWith(b);
    }
  }
  const bar = (pct, level) => {
    const m = mk("span", "meter"), i = document.createElement("i"); m.setAttribute("role", "progressbar");
    m.setAttribute("aria-valuemin", "0"); m.setAttribute("aria-valuemax", "100"); m.setAttribute("aria-valuenow", String(Math.round(pct)));
    m.dataset.level = level; m.style.setProperty("--v", `${Math.max(0, Math.min(100, pct))}%`); m.append(i); return m;
  };
  function meterCell(td, pct, level, kind) {
    if (!td || td.querySelector(".meter-cell")) return;
    const wrap = mk("div", "meter-cell"), value = mk("span", "meter-value", td.textContent.trim());
    wrap.dataset.kind = kind || "pct";
    wrap.append(bar(pct, level), value); td.replaceChildren(wrap);
  }
  const num = t => { const m = /-?\d+(?:\.\d+)?/.exec(t || ""); return m ? Number(m[0]) : NaN; };

  watch($id("tunnels"), () => badgeify($id("tunnels"), 8));
  watch($id("jobs"), () => badgeify($id("jobs"), 3));
  watch($id("inventory"), () => badgeify($id("inventory"), 3));
  watch($id("route-health"), () => {
    const body = $id("route-health"); badgeify(body, 3);
    const rows = [...body.rows].filter(r => r.cells.length >= 9 && !r.cells[4].querySelector(".meter-cell"));
    if (!rows.length) return;
    const maxSpeed = Math.max(1, ...[...body.rows].filter(r => r.cells.length >= 9).flatMap(r => [num(r.cells[7].textContent), num(r.cells[8].textContent)]).filter(Number.isFinite));
    for (const r of rows) {
      const rtt = num(r.cells[4].textContent), loss = num(r.cells[6].textContent);
      if (Number.isFinite(rtt)) meterCell(r.cells[4], rtt / 400 * 100, rtt < 150 ? "ok" : rtt < 300 ? "warn" : "crit", "rtt");
      if (Number.isFinite(loss)) meterCell(r.cells[6], loss * 10, loss < 1 ? "ok" : loss < 3 ? "warn" : "crit", "loss");
      for (const i of [7, 8]) { const v = num(r.cells[i].textContent); if (Number.isFinite(v)) { meterCell(r.cells[i], v / maxSpeed * 100, "ok", "speed"); r.cells[i].querySelector(".meter-cell").dataset.max = String(maxSpeed); } }
    }
  });
  watch($id("entry-groups"), () => {
    for (const row of $id("entry-groups").rows) {
      const td = row.cells[2]; if (!td || td.querySelector(".meter-cell") || row.cells.length < 5) continue;
      const m = /^(\d+)\s*\/\s*(\d+)/.exec(td.textContent.trim()); if (!m || !Number(m[2])) continue;
      const a = Number(m[1]), b = Number(m[2]);
      meterCell(td, a / b * 100, td.classList.contains("failed") ? "crit" : a >= 2 ? "ok" : a ? "warn" : "crit", "group");
    }
  });
  watch($id("services"), () => {
    const body = $id("services");
    for (const row of body.rows) {
      const td = row.cells[5]; if (!td || row.cells.length < 7 || td.querySelector(".badge")) continue;
      const text = td.textContent.trim(); if (!text || text === "—") continue;
      const cls = td.classList.contains("online") ? "ok" : td.classList.contains("failed") ? "crit" : kind(text) === "idle" ? "warn" : kind(text);
      const b = mk("span", `badge ${cls}`, text); b.title = text; td.className = ""; td.replaceChildren(b);
    }
  });
  watch($id("removals"), () => {
    for (const row of $id("removals").rows) { const td = row.cells[3]; if (td && row.cells.length >= 5 && !td.querySelector(".meter") && /waiting/i.test(td.textContent) && !td.classList.contains("failed")) { const b = bar(0, "ok"); b.dataset.indeterminate = ""; b.removeAttribute("aria-valuenow"); td.append(b); } }
  });
})();


/* ---- "Needs attention": problems derived from the data already fetched (no extra API calls) ---- */
const updateAttention = (() => {
  const $id = id => document.getElementById(id);
  const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const overview = $id("view-overview"), cards = overview?.querySelector(".cards"); if (!overview || !cards) return;
  const setText = (n, t) => { if (n.textContent !== t) n.textContent = t; };
  const time = t => new Date(t).toLocaleTimeString();
  const noticed = new Map();   // item key -> first time this panel saw the problem

  // ---- panel (built once) ----
  const panel = mk("section", "panel attention-panel"); panel.id = "attention"; panel.setAttribute("aria-labelledby", "attention-title");
  const head = mk("div", "panel-heading"), hd = mk("div"), title = mk("h2", "", "Needs attention"); title.id = "attention-title";
  const sub = mk("p", "", "Waiting for data…"); hd.append(title, sub);
  const chips = mk("div", "attention-chips"), cCrit = mk("span", "badge crit", "0 critical"), cWarn = mk("span", "badge warn", "0 warnings");
  chips.append(cCrit, cWarn); head.append(hd, chips);
  const list = mk("ul", "attention-list"); list.id = "attention-list"; list.setAttribute("aria-live", "polite");
  const ok = mk("div", "attention-ok"); ok.hidden = true;
  const okIcon = mk("span", "ok-icon", "✓"); okIcon.setAttribute("aria-hidden", "true");
  const okText = mk("div"); okText.append(mk("strong", "", "All systems healthy"), mk("span", "", "No offline servers, failed operations or degraded paths right now."));
  ok.append(okIcon, okText);
  panel.append(head, list, ok); panel.hidden = true; $id("attention-slot").append(panel);

  // nav badge on the Overview entry
  const navLink = document.querySelector('[data-nav="overview"]');
  const navBadge = mk("span", "nav-count nav-attention"); navBadge.hidden = true; navBadge.setAttribute("aria-label", "Items needing attention");
  navLink?.append(navBadge);

  // ---- derive problems ----
  function derive(nodes, jobs, tunnels, groups, services, removals) {
    const items = [];
    const add = (key, sev, what, where, page, since) => items.push({key, sev, what, where, page, since});
    const nodeName = n => n.display_name ? `${n.display_name} (${n.id})` : n.id;
    for (const n of nodes) {
      const seen = n.last_seen && new Date(n.last_seen).getFullYear() > 2000 ? n.last_seen : null;
      if (!n.online) { add(`node-offline:${n.id}`, "crit", `${nodeName(n)} is offline`, "Server offline", "servers", seen ? `Last seen ${time(seen)}` : "Never reported"); continue; }
      const r = n.resources;
      if (r?.cpu_percent >= 90) add(`cpu:${n.id}`, "warn", `High CPU ${r.cpu_percent.toFixed(0)}%`, nodeName(n), "servers");
      if (r?.memory_total) { const m = 100 * (1 - r.memory_available / r.memory_total); if (m >= 90) add(`mem:${n.id}`, "warn", `High memory ${m.toFixed(0)}%`, nodeName(n), "servers"); }
      for (const i of n.instances || []) {
        const where = `${nodeName(n)} · ${i.id} (${i.engine})`, st = String(i.state || "");
        if (i.error) add(`inst-err:${n.id}:${i.id}`, "crit", `Instance error: ${i.error}`, where, "monitoring");
        else if (/fail|error|crash|dead/i.test(st)) add(`inst-state:${n.id}:${i.id}`, "crit", `Instance ${st}`, where, "monitoring");
        else if (st && !/^(active|running|stopped|inactive|installed|ready)$/i.test(st)) add(`inst-state:${n.id}:${i.id}`, "warn", `Instance ${st}`, where, "monitoring");
        const t = i.telemetry;
        if (i.engine !== "wildback" && t && Number.isFinite(t.total_pool) && t.total_pool > 0 && t.healthy_pool < t.total_pool)
          add(`pool:${n.id}:${i.id}`, t.healthy_pool === 0 ? "crit" : "warn", `Degraded lanes ${t.healthy_pool}/${t.total_pool}`, where, "monitoring");
      }
      for (const route of n.routes || []) {
        if (route.ready === false) add(`route-notready:${n.id}:${route.id}`, "warn", "Route not ready", `${nodeName(n)} · ${route.id}`, "services");
        else if (route.reason?.startsWith("TCP forwarding failed: ")) {
          add(`route-forwarding:${n.id}:${route.id}`, "crit", "TCP forwarding failed", `${nodeName(n)} · ${route.id}`, "operations");
        }
        for (const m of route.measurements || []) {
          const where = `${route.id} → ${m.candidate_id} (${m.destination})`;
          const loss = m.sent ? 100 * (1 - m.received / m.sent) : 0;
          if (loss >= 1) add(`loss:${n.id}:${route.id}:${m.candidate_id}`, loss >= 3 ? "crit" : "warn", `Packet loss ${loss.toFixed(1)}%`, where, "failover");
          if (Number.isFinite(m.p95_rtt_ms) && m.p95_rtt_ms >= 150) add(`rtt:${n.id}:${route.id}:${m.candidate_id}`, m.p95_rtt_ms >= 400 ? "crit" : "warn", `High latency p95 ${m.p95_rtt_ms.toFixed(0)} ms`, where, "failover");
        }
        for (const [candidate, healthy] of Object.entries(route.health || {})) {
          if (healthy === false) {
            const where = `${nodeName(n)} · ${route.id} → ${candidate}`;
            add(`unhealthy:${n.id}:${route.id}:${candidate}`, "warn", "Candidate unhealthy", where, "failover");
          }
        }
      }
    }
    for (const t of tunnels) {
      const st = String(t.state || ""), where = `${t.id} (${t.entry} → ${t.exit})`;
      if (t.deleting) continue;
      if (t.error || /fail/i.test(st)) add(`tunnel:${t.id}`, "crit", `Tunnel ${st || "error"}${t.error ? `: ${t.error}` : ""}`, where, "tunnels");
      else if (/^stopped$/i.test(st)) add(`tunnel:${t.id}`, "warn", "Tunnel stopped", where, "tunnels");
      else if (st && !/^(active|pending|provisioning|unmanaged)$/i.test(st)) add(`tunnel:${t.id}`, "warn", `Tunnel ${st.replaceAll("_", " ")}`, where, "tunnels");
    }
    for (const s of services) for (const p of s.ports || []) {
      const where = `${s.id} · ${p.route?.listen || ""}`;
      if (p.error) add(`svc:${s.id}:${p.route?.id}`, "crit", `Service error: ${p.error}`, where, "services");
    }
    for (const g of groups) {
      if (g.vip_conflict) add(`grp-vip:${g.id}`, "crit", "Virtual IP conflict", g.id, "failover");
      else if (!g.removing && g.members?.length >= 2 && g.ready < 2) add(`grp-ready:${g.id}`, "warn", `Only ${g.ready}/${g.members.length} entries ready`, g.id, "failover");
      for (const m of g.status || []) if (m.error) add(`grp-err:${g.id}:${m.node}`, "crit", `Entry error: ${m.error}`, `${g.id} · ${m.node}`, "failover");
    }
    for (const j of jobs) if (j.state === "failed") add(`job:${j.id}`, "crit", `Operation failed: ${j.action}${j.error ? ` — ${j.error}` : ""}`, `${j.node} · ${j.instance}`, "operations");
    for (const r of removals) if (r.state === "failed") add(`removal:${r.id}`, "crit", `Deletion failed${r.error ? `: ${r.error}` : ""}`, `${r.kind} · ${r.target}`, "operations");
    return items;
  }

  // ---- keyed in-place list ----
  const els = new Map();
  function node(item) {
    let e = els.get(item.key);
    if (e && e.li.isConnected) return e;
    const li = mk("li", "attention-item enter"), badge = mk("span", "badge"), body = mk("div", "attention-body"), what = mk("strong"), meta = mk("span", "attention-meta");
    const link = mk("a", "attention-link", "View"); body.append(what, meta); li.append(badge, body, link);
    li.addEventListener("animationend", () => li.classList.remove("enter"), {once: true});
    e = {li, badge, what, meta, link}; els.set(item.key, e); return e;
  }
  const LABEL = {servers: "Servers", monitoring: "Monitoring", services: "Services", failover: "Failover", tunnels: "Tunnels", operations: "Operations"};
  function paint(items) {
    const rank = {crit: 0, warn: 1};
    items.sort((a, b) => rank[a.sev] - rank[b.sev] || a.what.localeCompare(b.what) || a.where.localeCompare(b.where));
    const keys = new Set(items.map(i => i.key));
    for (const [k, e] of els) if (!keys.has(k)) { e.li.remove(); els.delete(k); noticed.delete(k); }
    items.forEach((it, idx) => {
      if (!noticed.has(it.key)) noticed.set(it.key, Date.now());
      const e = node(it);
      const sevText = it.sev === "crit" ? "Critical" : "Warning", cls = `badge ${it.sev}`;
      if (e.badge.className !== cls) e.badge.className = cls; setText(e.badge, sevText);
      if (e.li.dataset.sev !== it.sev) e.li.dataset.sev = it.sev;
      setText(e.what, it.what);
      setText(e.meta, `${it.where} · ${it.since || `noticed ${time(noticed.get(it.key))}`}`);
      const href = `#${it.page}`; if (e.link.getAttribute("href") !== href) e.link.setAttribute("href", href);
      setText(e.link, `Open ${LABEL[it.page] || "page"} →`);
      if (list.children[idx] !== e.li) list.insertBefore(e.li, list.children[idx] || null);
    });
    const crit = items.filter(i => i.sev === "crit").length, warn = items.length - crit;
    setText(cCrit, `${crit} critical`); setText(cWarn, `${warn} ${warn === 1 ? "warning" : "warnings"}`);
    cCrit.hidden = !crit; cWarn.hidden = !warn; chips.hidden = !items.length;
    ok.hidden = items.length > 0; list.hidden = !items.length;
    setText(sub, items.length ? `${items.length} ${items.length === 1 ? "item needs" : "items need"} a look, most severe first.` : "Everything the controller reports looks fine.");
    panel.dataset.state = crit ? "crit" : warn ? "warn" : "ok";
    navBadge.hidden = !items.length; setText(navBadge, String(items.length)); navBadge.dataset.sev = crit ? "crit" : "warn";
  }

  return (nodes, jobs, tunnels, groups, services, removals, hasData = true) => {
    const items = hasData ? derive(nodes, jobs, tunnels, groups, services, removals) : [];
    panel.hidden = !hasData || (!nodes.length && !items.length);
    paint(items);
  };
})();


const drawLivePaths = (() => {
  const $id = id => document.getElementById(id);
  const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const setText = (n, t) => { if (n.textContent !== t) n.textContent = t; };
  const map = $id("path-map"), svg = $id("path-lines"), entries = $id("path-entries"), middle = $id("path-tunnels"), exits = $id("path-exits"), empty = $id("path-empty");
  if (!map) return;
  const LIMIT = 10;
  const rate = value => formatBytes(value) + "/s";
  const kind = t => t.deleting || /^(pending|provisioning|editing)/i.test(t.state) ? "warn" : t.error || /fail/i.test(t.state) ? "crit" : t.state === "active" ? "ok" : "idle";

  let rates = new Map();
  // ---- map ----
  let signature = null, rows = [], nodeEls = new Map(), framePending = false;
  const more = mk("a", "path-more"); more.href = "#tunnels";
  const NS = "http://www.w3.org/2000/svg";
  const attr = (el, name, value) => { if (el.getAttribute(name) !== value) el.setAttribute(name, value); };
  function server(id, side) {
    const a = mk("a", "path-node"); a.href = "#servers";
    a.append(mk("strong"), mk("small"));
    nodeEls.set(`${side}:${id}`, {id, a}); return a;
  }
  function build(shown) {
    nodeEls = new Map(); rows = [];
    svg.replaceChildren();
    const order = side => [...new Set(shown.map(t => t[side]))];
    const left = order("entry"), right = order("exit");
    // order exits by the average position of their tunnels, which keeps crossings low
    const mean = id => { const at = shown.map((t, i) => t.exit === id ? i : -1).filter(i => i >= 0); return at.reduce((s, i) => s + i, 0) / at.length; };
    right.sort((a, b) => mean(a) - mean(b));
    entries.replaceChildren(...left.map(id => server(id, "in")));
    exits.replaceChildren(...right.map(id => server(id, "out")));
    middle.replaceChildren(...shown.map(t => {
      const a = mk("a", "path-tunnel"), text = mk("span", "path-name"), value = mk("span", "path-rate"), carrier = mk("small"); a.href = "#tunnels";
      text.append(mk("strong", "", t.id), carrier, mk("small", "path-ends", `${t.entry} → ${t.exit}`));
      const lines = Array.from({length: 2}, () => {
        const line = document.createElementNS(NS, "path"), pulse = document.createElementNS(NS, "path");
        pulse.setAttribute("class", "path-pulse"); pulse.setAttribute("display", "none");
        svg.append(line, pulse);
        return {line, pulse};
      });
      a.append(text, value); rows.push({t, a, value, carrier, lines}); return a;
    }), more);
  }
  function draw() {
    if (!map.clientWidth || getComputedStyle(svg).display === "none") return;
    const w = map.clientWidth, h = map.clientHeight, peak = Math.max(1, ...rates.values());
    const counts = new Map(), ports = new Map();
    for (const {t} of rows) for (const key of [`in:${t.entry}`, `out:${t.exit}`]) counts.set(key, (counts.get(key) || 0) + 1);
    const port = (el, key) => {
      const index = (ports.get(key) || 0) + 1;
      ports.set(key, index);
      return el.offsetTop + el.offsetHeight * index / (counts.get(key) + 1);
    };
    const layout = rows.map(r => {
      const from = nodeEls.get(`in:${r.t.entry}`).a, to = nodeEls.get(`out:${r.t.exit}`).a, y = r.a.offsetTop + r.a.offsetHeight / 2;
      const ends = [[from.offsetLeft + from.offsetWidth, port(from, `in:${r.t.entry}`), r.a.offsetLeft, y], [r.a.offsetLeft + r.a.offsetWidth, y, to.offsetLeft, port(to, `out:${r.t.exit}`)]];
      return {r, ends};
    });
    attr(svg, "viewBox", `0 0 ${w} ${h}`);
    for (const {r, ends} of layout) {
      const sum = rates.get(r.t.id) || 0, state = kind(r.t), width = String(1.5 + 3 * Math.sqrt(sum / peak));
      ends.forEach(([x1, y1, x2, y2], i) => {
        const mid = (x1 + x2) / 2, d = `M${x1} ${y1}C${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`;
        const {line, pulse} = r.lines[i];
        attr(line, "d", d); attr(line, "class", `path-line ${state}`); attr(line, "stroke-width", width);
        attr(pulse, "d", d); attr(pulse, "stroke-width", width);
        attr(pulse, "display", state === "ok" && sum > 0 ? "inline" : "none");
      });
    }
  }
  function scheduleDraw() {
    if (framePending) return;
    framePending = true;
    requestAnimationFrame(() => { framePending = false; draw(); });
  }
  function paint(nodes, tunnels, currentRates) {
    rates = currentRates;
    const rank = {crit: 0, warn: 1, ok: 2, idle: 3};
    const byId = new Map(tunnels.map(t => [t.id, t]));
    const shown = rows.map(r => byId.get(r.t.id)).filter(Boolean);
    const retained = new Set(shown.map(t => t.id));
    if (shown.length < Math.min(LIMIT, tunnels.length)) {
      shown.push(...tunnels.filter(t => !retained.has(t.id))
        .sort((a, b) => rank[kind(a)] - rank[kind(b)] || (rates.get(b.id) || 0) - (rates.get(a.id) || 0))
        .slice(0, LIMIT - shown.length)
        .sort((a, b) => a.entry.localeCompare(b.entry) || a.exit.localeCompare(b.exit) || a.id.localeCompare(b.id)));
    }
    const next = JSON.stringify(shown.map(t => [t.id, t.entry, t.exit]));
    if (next !== signature) { signature = next; build(shown); }
    const nodesById = new Map(nodes.map(n => [n.id, n]));
    for (const {id, a} of nodeEls.values()) {
      const n = nodesById.get(id);
      setText(a.firstChild, n?.display_name || id);
      setText(a.lastChild, n?.display_name ? n.online ? id : `${id}, offline` : n?.online ? "online" : "offline");
      attr(a, "data-state", n?.online ? "ok" : "crit");
    }
    for (const r of rows) {
      r.t = byId.get(r.t.id);
      const measured = rates.get(r.t.id);
      const status = r.t.deleting ? "deleting" : r.t.state.replaceAll("_", " ");
      setText(r.carrier, `${engineNames[r.t.engine] || r.t.engine} · ${r.t.carrier}`);
      setText(r.value, kind(r.t) === "ok" ? measured == null ? "measuring" : rate(measured) : status);
      attr(r.a, "data-tip", r.t.error || `${r.t.id} · ${status}`);
      attr(r.a, "data-state", kind(r.t));
    }
    const used = new Set(tunnels.flatMap(t => [t.entry, t.exit])), idle = nodes.filter(n => !used.has(n.id));
    const remaining = tunnels.length - shown.length;
    more.hidden = remaining === 0; setText(more, remaining ? `${remaining} more tunnels` : "");
    empty.hidden = shown.length > 0 && !idle.length;
    setText(empty, !nodes.length ? "No servers enrolled yet. Install one from Servers to begin." : !shown.length ? "No tunnels yet. Create one to connect an entry server to an exit server." : idle.length ? `Not used by any tunnel: ${idle.map(n => n.display_name || n.id).join(", ")}` : "");
    map.hidden = !shown.length;
    scheduleDraw();
  }
  new ResizeObserver(scheduleDraw).observe(map);

  return paint;
})();


/* ---- Symbiote theme toggle ----
 * Ported from https://github.com/vishalx0707/symbiote. The ink geometry is unchanged.
 *
 * Colour model (changed from upstream): upstream fakes the other theme by inverting the page with
 * mix-blend-mode: difference, which only works for near black-and-white pages. Here the View Transitions API
 * holds the two REAL renderings (old theme and new theme) and the moving outline only decides which one shows
 * where. No pixel is inverted or blended, so there is nothing to drift or jump at the start or the end.
 * The outline is always the dark side: it grows from the button to go dark and shrinks into it to go light.
 *
 * MIT License
 * Copyright (c) 2026 Vishal Kaithoju
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
(function () {
'use strict'

const root = document.documentElement
const button = document.getElementById('theme-toggle')
const reduced = matchMedia('(prefers-reduced-motion: reduce)')
let running = null

function apply(dark) {
  root.dataset.theme = dark ? 'dark' : 'light'
  button.setAttribute('aria-pressed', String(dark))
  document.querySelector('meta[name="theme-color"]').content = getComputedStyle(root).getPropertyValue('--bg').trim()
}

// Persistence stays with the panel's own preference (wildcontrol-theme + select#theme).
function remember(dark) {
  const select = document.getElementById('theme')
  select.value = dark ? 'dark' : 'light'
  savePreference('wildcontrol-theme', select.value)
}

function toggle() {
  const dark = running ? !running.dark : root.dataset.theme !== 'dark'
  button.setAttribute('aria-pressed', String(dark))
  remember(dark)
  // A second click only turns the outline around; both renderings already exist.
  if (running) {
    running.dark = dark
    running.resetTimeout()
  } else if (!document.startViewTransition || !window.Path2D || reduced.matches || document.hidden) {
    apply(dark)
  } else {
    sweep(dark)
  }
}

function sweep(target) {
  const mobile = matchMedia('(max-width: 767px), (pointer: coarse)').matches
  const ms = mobile ? (target ? 1280 : 1140) : target ? 1780 : 1620
  const rect = button.getBoundingClientRect()
  const ink = layer()
  const events = new AbortController()
  const state = { dark: target, resetTimeout }
  let transition, clip, frame, timeout
  running = state
  root.dataset.symTarget = target ? 'dark' : 'light'
  button.style.viewTransitionName = 'sym-toggle'

  function resetTimeout() {
    clearTimeout(timeout)
    timeout = setTimeout(finish, ms + 1000)
  }

  function finish() {
    if (running !== state) return
    events.abort()
    clearTimeout(timeout)
    cancelAnimationFrame(frame)
    // The page already wears `target`; only a reversed sweep has to switch back.
    if ((root.dataset.theme === 'dark') !== state.dark) apply(state.dark)
    transition.skipTransition()
  }

  function cleanup() {
    if (running !== state) return
    running = null
    events.abort()
    clearTimeout(timeout)
    cancelAnimationFrame(frame)
    clip?.cancel()
    ink.remove()
    ink.width = 0
    button.style.viewTransitionName = ''
    delete root.dataset.symTarget
  }

  transition = document.startViewTransition(() => {
    // The NEW rendering is always `target`, also if the button was hit again before this ran.
    root.dataset.theme = target ? 'dark' : 'light'
    button.setAttribute('aria-pressed', String(state.dark))
    document.body.append(ink)
  })
  transition.finished.then(cleanup, cleanup)

  transition.ready.then(() => {
    const w = root.clientWidth, h = root.clientHeight
    const empty = 'path("M0 0Z")', full = `path("M0 0H${w}V${h}H0Z")`
    const frames = (value) => [{ clipPath: value }, { clipPath: value }]
    // Long-lived animation on the dark rendering; its keyframes are replaced on every frame.
    clip = root.animate(frames(target ? empty : full), {
      duration: 60000,
      fill: 'both',
      pseudoElement: target ? '::view-transition-new(root)' : '::view-transition-old(root)',
    })
    const render = makeField(
      ink,
      (outline) => clip.effect.setKeyframes(frames(`path("${outline}Z")`)),
      rect.left + rect.width / 2,
      rect.top + rect.height / 2,
      target,
      mobile,
    )
    if (!render) return finish()

    const settle = () => finish()
    const passive = { signal: events.signal, passive: true }
    for (const event of ['resize', 'scroll', 'pagehide']) window.addEventListener(event, settle, passive)
    document.addEventListener('visibilitychange', settle, passive)
    reduced.addEventListener('change', settle, passive)
    window.visualViewport?.addEventListener('resize', settle, passive)
    // While a transition runs, clicks land on <html>; map the ones over the button back to it.
    document.addEventListener('click', (event) => {
      if (event.target !== root) return
      const r = button.getBoundingClientRect()
      if (event.clientX >= r.left && event.clientX <= r.right && event.clientY >= r.top && event.clientY <= r.bottom) toggle()
    }, { signal: events.signal })

    let previous = performance.now()
    let progress = target ? 0 : 1
    function paint(now) {
      if (running !== state) return
      const elapsed = now - previous
      if (elapsed > 250) return finish()
      if (elapsed >= 15) {
        previous = now
        progress = clamp(progress + (state.dark ? elapsed : -elapsed) / ms)
        if (progress === 0 || progress === 1) return finish()
        try {
          render(progress)
        } catch {
          return finish()
        }
      }
      frame = requestAnimationFrame(paint)
    }
    resetTimeout()
    frame = requestAnimationFrame(paint)
  }).catch(() => finish())
}

function layer() {
  const canvas = document.createElement('canvas')
  canvas.dataset.symbiote = 'ink'
  canvas.setAttribute('aria-hidden', 'true')
  return canvas
}

const { min, max, hypot, sin, cos, PI } = Math
const tau = 2 * PI
const clamp = (u) => max(0, min(1, u))
function smooth(u) {
  const s = clamp(u)
  return s * s * (3 - 2 * s)
}

// Draw contours with a changing cross section instead of constant-width strokes.
// Highlights follow the normals of the strand and break up around each bend.
function ribbon(c, points, color, offset, thickness, closed = false) {
  const count = points.length
  const path = new Path2D()
  for (const side of [1, -1]) {
    for (let j = 0; j <= count; j++) {
      const n = closed ? j % count : min(j, count - 1)
      const p = points[side === 1 ? n : count - 1 - n]
      const half = typeof thickness === 'number' ? thickness : thickness(p)
      const d = p.r * (offset + side * half)
      path.lineTo(p.x + p.nx * d, p.y + p.ny * d)
    }
  }
  c.fillStyle = color
  c.fill(path)
}

function coat(c, points, closed = false) {
  // Round tight turns before offsetting the spine into two edges.
  if (!closed) {
    for (let pass = 0; pass < 2; pass++) {
      let prev = points[0]
      for (let i = 1; i < points.length - 1; i++) {
        const p = points[i],
          next = points[i + 1]
        const x = (prev.x + 2 * p.x + next.x) / 4,
          y = (prev.y + 2 * p.y + next.y) / 4
        prev = p
        points[i] = { ...p, x, y }
      }
    }
  }
  for (let i = 0; i < points.length; i++) {
    const p = points[i]
    const prev = points[i - 1] || (closed ? points.at(-1) : p)
    const next = points[i + 1] || (closed ? points[0] : p)
    const dx = next.x - prev.x,
      dy = next.y - prev.y
    const length = hypot(dx, dy) || 1
    p.nx = -dy / length
    p.ny = dx / length
    const facing = 0.55 * p.nx + 0.83 * p.ny
    p.light = smooth(0.57 + 0.48 * facing + 0.34 * sin(p.phase))
    p.glint = smooth(2.8 * (p.light - 0.67) + 0.27 * cos(1.7 * p.phase))
  }
  // Paint a narrow contact shadow along the body, avoiding a full-screen blur.
  c.save()
  c.translate(0, 2)
  ribbon(c, points, '#00091a14', 0, 1.2, closed)
  ribbon(c, points, '#00091a1a', 0, 1.07, closed)
  c.restore()
  ribbon(c, points, '#040508', 0, 1, closed)
  ribbon(c, points, '#11151d', -0.29, (p) => 0.31 * p.light, closed)
  ribbon(c, points, '#28313e', -0.44, (p) => 0.16 * p.light, closed)
  ribbon(c, points, '#627589', -0.49, (p) => 0.07 * p.glint, closed)
  ribbon(c, points, '#c1d4e5', -0.51, (p) => 0.026 * p.glint * p.glint, closed)
  ribbon(c, points, '#1b232e', 0.69, (p) => 0.14 * (1 - 0.8 * p.light), closed)
  ribbon(c, points, '#8e9bae', 0.7, (p) => 0.032 * smooth(0.75 - p.light + 0.32 * cos(p.phase)), closed)
}

function makeField(canvas, shade, x, y, spreading, mobile) {
  const root = document.documentElement
  const w = root.clientWidth,
    h = root.clientHeight
  if (!w || !h) return null
  const far = hypot(max(x, w - x), max(y, h - y))
  const scale = min(mobile ? min(w, h) / 530 : 1.55, far / 1110)
  // A bounded, CPU-backed drawing surface keeps ribbon tessellation off the GPU.
  const dpr = min(1.25, devicePixelRatio, Math.sqrt((mobile ? 540000 : 1250000) / (w * h)))
  canvas.width = Math.ceil(w * dpr)
  canvas.height = Math.ceil(h * dpr)
  const c = canvas.getContext('2d', { willReadFrequently: true })
  if (!c) return null
  c.scale(canvas.width / w, canvas.height / h)
  const count = mobile ? 36 : 54
  const arms = Array.from({ length: count }, (_, i) => {
    const angle = (tau * (i + 0.31 * sin(i * 31))) / count
    const seed = 3.71 * i
    return {
      angle,
      seed,
      dx: cos(angle),
      dy: sin(angle),
      length: 153 + 80 * sin(8.6 * i) + 46 * cos(i * 17),
      size: 20 + 8 * cos(i * 5.6) + 5 * sin(i * 7.8),
      speed: 17 + 4 * sin(i * 7),
      side: i % 2 ? 1 : -1,
    }
  })
  const segments = mobile ? 160 : 352
  const trunkSteps = mobile ? 26 : 48,
    forkSteps = mobile ? 12 : 22
  const rootSteps = mobile ? 6 : 12
  const angles = Array.from({ length: segments }, (_, i) => {
    const a = (i * tau) / segments
    return { a, dx: cos(a), dy: sin(a) }
  })
  return (t) => {
    c.clearRect(0, 0, w, h)
    const pulse = sin(PI * t)
    const strength = scale * smooth(t * 3.8) * smooth((1 - t) * 4.4)
    const radius = (far + 8) * (0.62 * t + 0.38 * smooth(t))
    const wave = t * 7.5
    function boundary(a) {
      const folds =
        44 * sin(5 * a + wave * 0.4) +
        33 * cos(9 * a - wave * 0.36) +
        20 * sin(16 * a + wave * 0.7) +
        8 * cos(29 * a - wave) +
        4 * sin(43 * a + wave)
      return radius + folds * strength
    }
    const rim = []
    let outline = ''
    for (const { a, dx, dy } of angles) {
      const r = boundary(a)
      const px = x + dx * r,
        py = y + dy * r
      const phase = 23 * a + wave
      rim.push({ x: px, y: py, r: strength * (11 + 4 * sin(phase) + 3 * cos(7 * a - wave)), phase })
      outline += (outline ? 'L' : 'M') + px.toFixed(1) + ' ' + py.toFixed(1)
    }
    shade(outline)
    if (strength < 0.01) return
    coat(c, rim, true)

    for (const { angle, seed, dx, dy, length, size, speed, side } of arms) {
      const base = boundary(angle)
      const bx = x + dx * base,
        by = y + dy * base
      if (bx < -90 * scale || bx > w + 90 * scale || by < -90 * scale || by > h + 90 * scale) continue
      // The tip finds purchase, stretches out and waits while the root catches up.
      // On release, adhesion holds each tip a little longer before it lets go.
      const cycle = t * speed + seed
      const grip = smooth(0.5 + 0.5 * sin(cycle))
      const pull = spreading ? 1 : 0.88 + 0.34 * smooth(0.45 + 0.65 * sin(cycle - 1))
      const reach = strength * (length * (0.74 + 0.32 * grip) + 14 * sin(cycle * 0.63)) * pull
      const thickness = (size * strength * (0.91 - 0.24 * grip)) / Math.sqrt(pull)
      const bend = 0.55 + 0.45 * pulse
      // Sample along a trail fixed in page coordinates. As the root advances,
      // the same bends travel down the body rather than sliding over the page.
      function trail(distance) {
        const k = distance / scale
        return (
          (25 * sin(k * 0.025 + seed) + 10 * cos(k * 0.049 + seed * 3) + 22 * sin(k * 0.014 - seed)) *
          strength *
          bend
        )
      }
      const start = trail(base)
      function center(u) {
        const distance = base + reach * u
        const offset =
          trail(distance) -
          start * (1 - smooth(u * 1.4)) +
          strength * u * (11 * sin(cycle - 5 * u) + 18 * side * cos(cycle * 0.52 - 6 * u))
        return { x: x + dx * distance - dy * offset, y: y + dy * distance + dx * offset }
      }
      const points = []
      // A submerged root narrows into the dark surface behind the advancing rim.
      for (let i = rootSteps; i > 0; i--) {
        const v = i / rootSteps
        const distance = base - 58 * strength * v
        const offset = (trail(distance) - start) * 0.56
        points.push({
          x: x + distance * dx - offset * dy,
          y: y + distance * dy + offset * dx,
          r: thickness * (1 - smooth(v)),
          phase: (distance / scale) * 0.064 - wave + seed,
        })
      }
      for (let i = 0; i <= trunkSteps; i++) {
        const u = i / trunkSteps
        const phase = ((base + reach * u) / scale) * 0.064 - wave + seed
        const taper = 0.72 * (1 - u) ** 2 + 0.28 * (1 - u) + 0.08
        const bulge = (0.15 * sin(phase) + 0.09 * cos(phase * 1.86)) * smooth(u * 6)
        const tip = 0.11 * grip * smooth((u - 0.84) * 9)
        const r = thickness * (taper * (1 + bulge) + tip) * Math.sqrt(clamp((1 - u) * 18))
        points.push({ ...center(u), r, phase })
      }
      // Smaller filaments split away from the trunk on their own rhythm.
      const forks = length > (mobile ? 205 : 140) ? 2 : 1
      for (let j = 0; j < forks; j++) {
        const fork = []
        const origin = j ? 0.53 : 0.25
        const sign = j ? -side : side
        const split = seed + j * 2 + wave * 1.43
        const span = 0.53 + 0.2 * sin(split)
        for (let i = 0; i <= forkSteps; i++) {
          const u = i / forkSteps
          const p = center(origin + u * span)
          const spread = sign * strength * u * (49 + 22 * sin(split + 4 * u) + 13 * sin(seed - u * 9))
          fork.push({
            x: p.x - dy * spread,
            y: p.y + dx * spread,
            r: thickness * (j ? 0.16 : 0.25) * (1 - u) ** 1.25,
            phase: split + u * 9,
          })
        }
        coat(c, fork)
      }
      coat(c, points)
    }
  }
}


button.setAttribute('aria-pressed', String(root.dataset.theme === 'dark'))
button.addEventListener('click', toggle)
// Keep aria-pressed and the charts in step when the theme changes any other way (Settings select, system, load).
new MutationObserver(() => {
  if (activePage === 'monitoring') drawMetrics(metricSamples)
  if (!running) button.setAttribute('aria-pressed', String(root.dataset.theme === 'dark'))
}).observe(root, { attributes: true, attributeFilter: ['data-theme'] })
})();


/* Overview cards: mark placeholder values so CSS can dim them while data is loading. */
(function () {
  const cards = document.querySelector("#view-overview .cards");
  if (!cards) return;
  const mark = () => cards.querySelectorAll(":scope > .card > strong").forEach((s) => s.toggleAttribute("data-empty", /^[—-]?$/.test(s.textContent.trim())));
  mark();
  new MutationObserver(mark).observe(cards, { subtree: true, childList: true, characterData: true });
})();

initTables(); initChoices();
$("reset-traffic").disabled = true;
for (const body of document.querySelectorAll("tbody")) emptyRow(body, body.closest("table").tHead.rows[0].cells.length, "Connect to view records.");
for (const [id, key, fallback] of [["theme", "wildcontrol-theme", "dark"], ["polling", "wildcontrol-polling", "2000"]]) {
  const select = $(id), value = readPreference(key, fallback);
  if ([...select.options].some(option => option.value === value)) select.value = value;
}
applyTheme(); setPolling(); renderOverview(); decorateTables();
showPage(location.hash.slice(1));
setConnection("disconnected", "Disconnected", "Connect to start");
