const $ = id => document.getElementById(id);
let token = "", generation = 0, connected = false, refreshTask = null;
let tunnelInventory = [];
let availableNodes = [];
let removalPlans = [];
let standbyDraft = null, standbyCutoverID = "", standbyCutoverRoutes = "";
let metricRevision = 0, metricSamples = [], rankingRevision = 0;
let activePage = "", pollTimer = null;
let installerAvailable = false, installerRunning = false, installerPoll = null, installerJobsSignature = "";
let updateAvailable = false, updateRunning = false, updateBusy = false, updatePoll = null, updateCandidate = "";
const pendingRequests = new Set();
let trafficSamples = new Map();
const trafficStorageKey = "wildcontrol-observed-traffic-v1";
let trafficLedger = new Map(), trafficStorageAvailable = true;
const pages = {
  overview: ["Overview", "Monitor the health and activity of your network."],
  servers: ["Servers", "Enroll servers and review their resource usage and connectivity."],
  tunnels: ["Tunnels", "Configure, verify and manage your native tunnel deployments."],
  services: ["Services", "Publish public listeners and configure multiple exit locations and ports."],
  failover: ["Failover & HA", "Review route health and configure redundant entry servers."],
  monitoring: ["Monitoring", "Inspect engine traffic, test instances and compare measured paths."],
  operations: ["Operations", "Track deployment, testing and diagnostic results."],
  settings: ["Settings", "Manage the panel display and refresh preferences."]
};
function notice(message, kind = "info", source = "") {
  $("notice").textContent = message;
  $("feedback").dataset.kind = kind;
  $("feedback").dataset.source = source;
  $("feedback").hidden = !message;
  $("login-feedback").textContent = connected ? "" : message;
  $("login-feedback").hidden = connected || !message;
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
  if (page === "settings" && connected) refreshUpdates();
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
  $("connection-indicator").dataset.state = state;
  $("connection-state").textContent = label;
  if (detail !== undefined) $("last-sync").textContent = detail;
  $("refresh").disabled = !connected || !!refreshTask;
  $("logout").disabled = !token;
  $("login-screen").hidden = connected;
  $("app-shell").hidden = !connected;
  if (connected) { $("login-feedback").hidden = true; document.title = `${pages[activePage || "overview"][0]} · WildPaqet Control`; }
  else document.title = "Admin sign in · WildPaqet Control";
  $("login").querySelector("button").textContent = state === "connecting" ? "Connecting…" : "Connect";
  if (state === "stale") {
    trafficSamples.clear();
    $("flow-state").textContent = "Last received data";
    $("throughput").textContent = "—";
    $("throughput-detail").textContent = "Connection interrupted";
    for (const rate of $("path-map").querySelectorAll(".path-rate")) rate.textContent = "—";
  }
  $("login").querySelector("button").disabled = state === "connecting";
  for (const form of document.querySelectorAll(".workspace-page form")) {
    form.inert = !connected;
    form.toggleAttribute("data-locked", !connected);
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
$("theme-toggle").addEventListener("click", () => { $("theme").value = document.documentElement.dataset.theme === "dark" ? "light" : "dark"; savePreference("wildcontrol-theme",$("theme").value); applyTheme(); });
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
function setPolling() {
  clearInterval(pollTimer);
  const delay = Number($("polling").value);
  if (delay > 0) pollTimer = setInterval(() => { if (!document.hidden) refresh(); }, delay);
  if (connected) {
    const last = $("last-sync").textContent.replace(/ · paused$/, "");
    $("last-sync").textContent = last + (delay === 0 ? " · paused" : "");
  }
}
$("theme").addEventListener("change", () => { savePreference("wildcontrol-theme", $("theme").value); applyTheme(); });
$("polling").addEventListener("change", () => { savePreference("wildcontrol-polling", $("polling").value); setPolling(); });
mediaTheme.addEventListener("change", applyTheme);
document.addEventListener("visibilitychange", () => { if (!document.hidden && Number($("polling").value)) refresh(); });

const tableSearch = new Map();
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
    search.addEventListener("input", () => decorateTable(body));
  }
}
function decorateTable(body) {
  const headers = [...body.closest("table").tHead.rows[0].cells].map(cell => cell.textContent);
  const filter = tableSearch.get(body.id);
  const query = filter?.search.value.trim().toLocaleLowerCase() || "";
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
    row.dataset.key = [...row.cells].slice(0, 2).map(cell => cell.textContent.trim()).join("\n");
    const match = empty || !query || row.textContent.toLocaleLowerCase().includes(query);
    row.hidden = !match;
    if (!empty) { total++; if (match) visible++; }
  }
  if (filter) filter.count.textContent = query ? `${visible} of ${total}` : `${total} ${total === 1 ? "record" : "records"}`;
}
function decorateTables() { for (const table of document.querySelectorAll("tbody")) decorateTable(table); }
function currentRowFocus() {
  const button = document.activeElement?.closest("tbody button");
  if (!button) return null;
  return {body: button.closest("tbody").id, row: button.closest("tr").dataset.key, label: button.textContent};
}
function restoreRowFocus(focus) {
  if (!focus) return;
  const row = [...$(focus.body).rows].find(row => row.dataset.key === focus.row && !row.hidden);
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
    choiceLists.set(select.id, {list, count, signature: null});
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
  const options = [...select.options], signature = JSON.stringify(options.map(option => [option.value, option.textContent]));
  if (signature !== state.signature) {
    state.list.replaceChildren(); state.signature = signature;
    for (const option of options) {
      const label = document.createElement("label"), checkbox = document.createElement("input"), text = document.createElement("span");
      checkbox.type = "checkbox"; checkbox.value = option.value; text.textContent = option.textContent;
      checkbox.addEventListener("change", () => {
        const selected = [...select.options].find(item => item.value === checkbox.value);
        if (checkbox.checked && ["service-exits", "route-candidates"].includes(select.id) && select.selectedOptions.length >= 8) {
          checkbox.checked = false; formFeedback(select.form, "Select no more than eight candidates.", "error"); return;
        }
        if (selected) selected.selected = checkbox.checked;
        formFeedback(select.form, "");
        syncChoiceList(select);
      });
      label.append(checkbox, text); state.list.append(label);
    }
    if (!options.length) { const empty = document.createElement("p"); empty.className = "muted"; empty.textContent = "No available candidates"; state.list.append(empty); }
  }
  for (const checkbox of state.list.querySelectorAll("input")) checkbox.checked = options.some(option => option.value === checkbox.value && option.selected);
  state.count.textContent = `${select.selectedOptions.length} selected`;
}
function replaceOptions(select, choices) {
  const previous = [...select.options];
  const selection = new Set([...select.selectedOptions].map(option => option.value));
  const same = previous.length === choices.length && previous.every((option, index) => option.value === choices[index][0] && option.textContent === choices[index][1]);
  if (!same) {
    select.replaceChildren(...choices.map(([value, label]) => new Option(label, value, false, selection.has(value))));
    if (!select.multiple && !choices.some(([value]) => selection.has(value))) select.selectedIndex = 0;
  }
  syncChoiceList(select);
}
async function api(path, credential, payload) {
  const current = generation;
  const request = {};
  pendingRequests.add(request);
  $("top-progress").toggleAttribute("data-busy", true);
  try {
    const response = await fetch(path, {
      method: payload ? "POST" : "GET",
      headers: { "Authorization": "Bearer " + credential, "Content-Type": "application/json" },
      body: payload ? JSON.stringify(payload) : undefined,
      cache: "no-store", redirect: "error"
    });
    if (!response.ok) {
      const error = new Error((await response.text()).trim() || "HTTP " + response.status);
      error.status = response.status;
      throw error;
    }
    if (path === "/v1/nodes" && generation === current && credential === token) {
      const version = response.headers.get("X-WildControl-Version") || "Unavailable";
      $("panel-version").textContent = "WildControl " + version;
      $("settings-version").textContent = version;
    }
    return await response.json();
  } finally {
    pendingRequests.delete(request);
    $("top-progress").toggleAttribute("data-busy", pendingRequests.size > 0);
  }
}
function cell(row, value, style = "") {
  const td = row.insertCell(); td.textContent = value ?? "—"; td.className = style; return td;
}
function emptyRow(table, columns, message) {
  const td = cell(table.insertRow(), message, "muted"); td.colSpan = columns;
}
function actionButton(container,label,action,danger=false){const button=document.createElement("button");button.type="button";button.textContent=label;if(danger)button.className="danger";button.addEventListener("click",action);container.append(button);return button;}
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
function parseTrafficLedger(raw) {
  let entries;
  try { entries = JSON.parse(raw); } catch { return new Map(); }
  if (!Array.isArray(entries)) return new Map();
  return new Map(entries.filter(entry => {
    if (!Array.isArray(entry) || typeof entry[0] !== "string") return false;
    const record = entry[1];
    return Number.isFinite(record?.at) && Number.isFinite(record.tx) && record.tx >= 0 &&
      Number.isFinite(record.rx) && record.rx >= 0 && record.counters && typeof record.counters === "object";
  }));
}
function loadLegacyTrafficLedger() {
  let legacy;
  try {
    legacy = JSON.parse(localStorage.getItem("wildcontrol-traffic:" + location.origin));
  } catch {
    return new Map();
  }
  if (legacy?.v !== 1 || !legacy.totals || typeof legacy.totals !== "object" || Array.isArray(legacy.totals)) {
    return new Map();
  }
  const migrated = new Map();
  for (const [id, totals] of Object.entries(legacy.totals)) {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(id) || !validByteCount(totals?.tx) || !validByteCount(totals?.rx)) continue;
    // The old overlay stored totals without report times or engine IDs.
    migrated.set(id, {at: 0, tx: totals.tx, rx: totals.rx, counters: {}});
  }
  return migrated;
}
function recordTrafficTotals(ledger, reports) {
  for (const {id, at, counters} of reports) {
    const previous = ledger.get(id);
    if (previous && at <= previous.at) continue;
    if (!previous && !Object.values(counters).some(Boolean)) continue;
    const record = {at, tx: previous?.tx ?? 0, rx: previous?.rx ?? 0, counters: {}};
    for (const [key, counter] of Object.entries(counters)) {
      const baseline = previous?.counters[key];
      const validBaseline = validByteCount(baseline?.tx) && validByteCount(baseline?.rx);
      if (!counter) {
        if (validBaseline) record.counters[key] = baseline;
        continue;
      }
      const {tx, rx} = counter;
      record.counters[key] = counter;
      if (!validBaseline || tx < baseline.tx || rx < baseline.rx) continue;
      record.tx += tx - baseline.tx;
      record.rx += rx - baseline.rx;
    }
    ledger.set(id, record);
  }
}
async function saveTrafficTotals(nodes, reports, reset = false) {
  const current = generation;
  const update = () => {
    if (generation !== current || !connected) return;
    let stored = null;
    if (trafficStorageAvailable) {
      try {
        stored = localStorage.getItem(trafficStorageKey);
        trafficLedger = stored === null ? loadLegacyTrafficLedger() : parseTrafficLedger(stored);
      } catch { trafficStorageAvailable = false; }
    }
    recordTrafficTotals(trafficLedger, reports);
    if (reset) {
      const enrolled = new Set(nodes.map(node => node.id));
      for (const [id, record] of trafficLedger) {
        if (enrolled.has(id)) record.tx = record.rx = 0;
        else trafficLedger.delete(id);
      }
    }
    if (trafficStorageAvailable) {
      try {
        const encoded = JSON.stringify([...trafficLedger]);
        if (encoded !== stored) localStorage.setItem(trafficStorageKey, encoded);
      } catch { trafficStorageAvailable = false; }
    }
    $("traffic-storage-unavailable").hidden = trafficStorageAvailable;
    renderTrafficTotals(availableNodes);
  };
  if (navigator.locks) {
    await navigator.locks.request(trafficStorageKey, update);
  } else {
    update();
  }
}
function renderTrafficTotals(nodes) {
  const table = $("observed-traffic");
  table.replaceChildren();
  for (const node of nodes) {
    const totals = trafficLedger.get(node.id);
    if (!totals) continue;
    const row = table.insertRow();
    cell(row, node.display_name || node.id);
    cell(row, formatBytes(totals.tx));
    cell(row, formatBytes(totals.rx));
  }
  $("reset-traffic").disabled = !table.rows.length;
  if (!table.rows.length) emptyRow(table, 3, "Waiting for server reports with traffic counters.");
  decorateTable(table);
}
window.addEventListener("storage", event => {
  if (!connected || !trafficStorageAvailable ||
      (event.key !== trafficStorageKey && event.key !== null)) return;
  try {
    if (event.storageArea !== localStorage) return;
    trafficLedger = parseTrafficLedger(localStorage.getItem(trafficStorageKey));
    renderTrafficTotals(availableNodes);
  } catch { trafficStorageAvailable = false; }
});
$("reset-traffic").addEventListener("click", async () => {
  const current = generation;
  if (!connected || !await confirmAction("Reset the recorded traffic totals in this browser?")) return;
  if (generation !== current || !connected) return;
  await saveTrafficTotals(availableNodes, trafficReports(availableNodes), true);
});
function panelElement(tag, text, className = "") {
  const element = document.createElement(tag);
  element.textContent = text;
  if (className) element.className = className;
  return element;
}
function renderLivePaths(nodes, tunnels) {
  const byId = new Map(nodes.map(node => [node.id, node]));
  function endpoint(id, role) {
    const node = byId.get(id);
    const element = panelElement("div", "", "path-node");
    element.toggleAttribute("data-offline", !!node && !node.online);
    element.append(panelElement("small", role), panelElement("strong", node?.display_name || id));
    return element;
  }
  const rates = new Map();
  const active = tunnels.filter(tunnel => tunnel.state === "active" && !tunnel.deleting);
  for (const tunnel of active) {
    const entry = trafficSamples.get(sampleKey(tunnel.entry, tunnel.id, tunnel.engine));
    const exit = trafficSamples.get(sampleKey(tunnel.exit, tunnel.id, tunnel.engine));
    const rate = entry?.rate ?? exit?.rate;
    if (rate != null) rates.set(tunnel.id, rate);
  }
  const total = [...rates.values()].reduce((sum, rate) => sum + rate, 0);
  $("throughput").textContent = rates.size ? formatBytes(total) + "/s" : "—";
  $("throughput-detail").textContent = rates.size
    ? rates.size + " of " + active.length + " active tunnels measured"
    : active.length ? "Waiting for consecutive server reports" : "No active tunnels";
  const paths = $("path-map"), limit = 10;
  paths.replaceChildren();
  for (const tunnel of tunnels.slice(0, limit)) {
    const row = panelElement("li", "", "path-row");
    const center = panelElement("div", "", "path-name");
    const state = tunnel.deleting ? "Deleting" : tunnel.state.replaceAll("_", " ");
    const rate = rates.get(tunnel.id);
    center.append(panelElement("strong", tunnel.id), panelElement("small", (engineNames[tunnel.engine] || tunnel.engine) + " · " + state),
      panelElement("span", rate == null ? "—" : formatBytes(rate) + "/s", "path-rate"));
    row.append(endpoint(tunnel.entry, "Entry"), center, endpoint(tunnel.exit, "Exit"));
    paths.append(row);
  }
  paths.hidden = !tunnels.length;
  $("path-empty").hidden = !!tunnels.length;
  $("path-more").hidden = tunnels.length <= limit;
  $("path-more").textContent = tunnels.length > limit ? "View all " + tunnels.length + " tunnels" : "";
}
let attentionSignature = "";
function renderAttention(nodes, jobs, tunnels, groups, services, removals) {
  const issues = [];
  const add = (text, page, severity = "crit") => issues.push({text, page, severity});
  for (const node of nodes) {
    const name = node.display_name || node.id;
    if (!node.online) {
      add(name + " is offline", "servers");
      continue;
    }
    const resources = node.resources;
    if (resources?.cpu_percent >= 90) add(name + " has high CPU use", "servers", "warn");
    if (resources?.memory_total > 0 && resources.memory_available <= resources.memory_total * .1) {
      add(name + " has high memory use", "servers", "warn");
    }
    for (const instance of node.instances || []) {
      const detail = name + " · " + instance.id;
      const pool = instance.telemetry;
      if (instance.error) add(detail + " reported an instance error", "monitoring");
      else if (instance.state === "active" && instance.engine !== "wildback" && pool?.total_pool > pool?.healthy_pool) {
        add(detail + " has degraded lanes", "monitoring", pool.healthy_pool ? "warn" : "crit");
      }
    }
    for (const route of node.routes || []) {
      if (route.ready === false) add(name + " · " + route.id + " is not ready", "services", "warn");
    }
  }
  for (const tunnel of tunnels) {
    if (!tunnel.deleting && (tunnel.error || tunnel.state.includes("failed"))) add(tunnel.id + " reported a tunnel error", "tunnels");
  }
  for (const group of groups) {
    if (group.vip_conflict) add(group.id + " has a virtual IP conflict", "failover");
    else if (!group.removing && group.ready < 2) add(group.id + " has fewer than two ready entries", "failover", "warn");
  }
  for (const service of services) {
    for (const port of service.ports || []) {
      if (port.error) add(service.id + " · " + port.route.listen + " reported a service error", "services");
    }
  }
  for (const job of jobs) {
    if (job.state === "failed") add(job.node + " · " + job.action + " failed", "operations");
  }
  for (const removal of removals) {
    if (removal.state === "failed") add(removal.target + " deletion failed", "operations");
  }
  issues.sort((a, b) => a.severity.localeCompare(b.severity) || a.text.localeCompare(b.text));
  const signature = JSON.stringify(issues);
  if (signature === attentionSignature) return;
  attentionSignature = signature;
  $("attention").hidden = !issues.length;
  $("attention-summary").textContent = issues.length === 1 ? "1 issue" : issues.length + " issues";
  const list = $("attention-list");
  const focused = list.contains(document.activeElement) ? document.activeElement : null;
  const rows = issues.map(issue => {
    const row = panelElement("li", "", "attention-item");
    const link = panelElement("a", "Open " + pages[issue.page][0], "text-link attention-link");
    link.href = "#" + issue.page;
    row.append(panelElement("strong", issue.text), panelElement("span", issue.severity === "crit" ? "Critical" : "Warning", "badge " + issue.severity), link);
    return row;
  });
  list.replaceChildren(...rows);
  if (focused) {
    rows.find(row => row.textContent === focused.parentElement.textContent)?.querySelector("a").focus({preventScroll: true});
  }
}
function renderOverview(nodes = [], jobs = [], tunnels = [], groups = [], hasData = false) {
  const engines = $("engine-health"); engines.replaceChildren();
  for (const [engine, name] of Object.entries(engineNames)) {
    const instances = nodes.flatMap(node => (node.instances || []).filter(item => item.engine === engine).map(item => ({item, online: node.online})));
    const reporting = instances.filter(({item, online}) => online && hasPoolTelemetry(item.engine, item.telemetry));
    const active = instances.filter(({item, online}) => online && item.state === "active").length;
    const lanes = reporting.reduce((total, {item}) => total + item.telemetry.total_pool, 0);
    const healthy = reporting.reduce((total, {item}) => total + item.telemetry.healthy_pool, 0);
    const row = document.createElement("div"), title = document.createElement("span"), state = document.createElement("span"), detail = document.createElement("small");
    row.className = "engine-row"; title.className = "engine-name"; state.className = "engine-state";
    title.textContent = name;
    state.textContent = !hasData ? "Awaiting connection" : !instances.length ? "No instances" : `${active}/${instances.length} active`;
    state.classList.add(active > 0 ? "online" : "muted");
    detail.textContent = reporting.length ? `${healthy}/${lanes} ${poolLabel(engine)} · ${reporting.length} reporting` : "No native pool telemetry reported";
    row.append(title, state, detail);
    if (lanes > 0) {
      const meter = panelElement("div", "", "meter");
      meter.setAttribute("aria-hidden", "true");
      meter.dataset.level = healthy === lanes ? "ok" : healthy ? "warn" : "crit";
      meter.style.setProperty("--v", Math.min(100, 100 * healthy / lanes) + "%");
      meter.append(document.createElement("i"));
      row.append(meter);
    }
    engines.append(row);
  }
  const routes = nodes.flatMap(node => node.routes || []);
  $("active-tunnels").textContent = hasData ? `${tunnels.filter(t => t.state === "active").length}/${tunnels.length}` : "—";
  $("ready-routes").textContent = hasData ? `${routes.filter(r => r.ready).length}/${routes.length}` : "—";
  $("ready-groups").textContent = hasData ? `${groups.filter(g => g.ready >= 2 && !g.vip_conflict).length}/${groups.length}` : "—";
  $("failed-jobs").textContent = hasData ? jobs.filter(j => j.state === "failed").length : "—";
  const pending = jobs.filter(j => j.state === "pending").length;
  $("nav-pending").textContent = pending;
  $("nav-pending").hidden = !pending;
  const online=nodes.filter(n=>n.online).length, lanes=nodes.flatMap(n=>n.online?(n.instances||[]):[]).filter(i=>i.engine!=="wildback").reduce((sum,i)=>sum+(i.telemetry?.healthy_pool||0),0);
  $("flow-nodes").textContent=hasData?`${online}/${nodes.length}`:"—";$("flow-lanes").textContent=hasData?lanes:"—";$("flow-state").textContent=hasData?"Reporting":"Awaiting data";
}
function render(nodes, jobs, tunnels, groups, services, removals) {
  const focus = currentRowFocus();
  availableNodes = nodes;
  removalPlans = removals;
  const inventory = $("inventory"), operations = $("jobs");
  const openInspections = new Map([...operations.querySelectorAll("details[open]")].map(details => {
    const log = details.querySelector("pre");
    return [details.dataset.job, {top: log.scrollTop, left: log.scrollLeft}];
  }));
  inventory.replaceChildren(); operations.replaceChildren();
  let instances = 0, healthy = 0, total = 0, telemetry = 0;
  const pendingNodes = new Set(jobs.filter(j => j.state === "pending").map(j => j.node));
  const resources=$("resources");resources.replaceChildren();
  for (const node of nodes) {
    const resourceRow=resources.insertRow(),resource=node.online?node.resources:null;cell(resourceRow,node.display_name?`${node.display_name} (${node.id})`:node.id);cell(resourceRow,node.tunnel_host||"—");cell(resourceRow,node.online?"online":"offline",node.online?"online":"muted");cell(resourceRow,node.core_version||"—");cell(resourceRow,resource?.cpu_percent!=null?`${resource.cpu_percent.toFixed(1)}%`:"—");cell(resourceRow,resource?.memory_total?`${(100*(1-resource.memory_available/resource.memory_total)).toFixed(1)}%`:"—");cell(resourceRow,resource?resource.load_1.toFixed(2):"—");cell(resourceRow,node.last_seen&&new Date(node.last_seen).getFullYear()>2000?new Date(node.last_seen).toLocaleTimeString():"—");const controls=resourceRow.insertCell();controls.className="actions";if(node.tunnel_host&&node.online)actionButton(controls,"Edit",()=>editServer(node));actionButton(controls,"Delete server",()=>removeManagedServer(node.id),true);if(node.panel_enrolled)actionButton(controls,"Emergency revoke",()=>perform(`/v1/nodes/${encodeURIComponent(node.id)}/revoke`,{},`Revoke ${node.id} management credentials? Existing engines may continue running.`),true);
    actionButton(controls, "Retry connection", () => reconnectServer(node.id));
    if (!node.instances?.length) {
      const row = inventory.insertRow(); cell(row, node.id, node.online ? "online" : "muted"); cell(row, node.online ? "No instances" : "Offline").colSpan = 8;
    }
    for (const instance of node.instances || []) {
      instances++; const live = node.online ? instance.telemetry : null;
      const poolReported = hasPoolTelemetry(instance.engine, live);
      if (poolReported && instance.engine !== "wildback") { telemetry++; healthy += live.healthy_pool; total += live.total_pool; }
      const row = inventory.insertRow(); cell(row, node.id, node.online ? "online" : "muted"); cell(row, instance.id); cell(row, instance.engine);
      cell(row, node.online ? (instance.error || instance.state) : "offline", instance.error ? "failed" : "");
      cell(row, instance.pool || "engine default"); const poolCell=cell(row, poolReported ? `${live.healthy_pool}/${live.total_pool} ${instance.engine === "wildback" ? "native" : "healthy"}` : "—");if(live&&!poolReported)poolCell.title="Native engine does not report a pool for this role";cell(row, live?.carrier || "—");
      cell(row,live?`${live.active_streams} / ${live.tx_bytes.toLocaleString()} / ${live.rx_bytes.toLocaleString()}`:"—");
      const actions = row.insertCell(); actions.className = "actions";
      for (const action of ["start", "stop", "probe","inspect"]) {
        const button = document.createElement("button"); button.type = "button"; button.textContent = action === "inspect" ? "Inspect" : action === "probe" ? "Test" : action === "start" ? "Start" : "Stop";
        button.disabled = !node.online || !instance.installed || pendingNodes.has(node.id) || (action === "probe" ? !instance.probe_available : action!=="inspect"&&!instance.managed);
        button.className = action === "stop" ? "danger" : "";
        button.addEventListener("click", async () => {
          const current = generation;
          if (!token || !connected || !await confirmAction(`${action} ${instance.id} on ${node.id}?`)) return;
          if (generation !== current || !token || !connected) return;
          button.disabled = true;
          try { await api("/v1/jobs", token, { node: node.id, instance: instance.id, action }); if (generation === current) { await refresh(); notice("Operation queued. View its result in Operations."); } }
          catch (err) { if (generation === current) notice(err.message, "error"); button.disabled = false; }
        }); actions.append(button);
      }
    }
  }
  if (!nodes.length) emptyRow(inventory, 9, "No nodes enrolled.");
  if (!nodes.length) emptyRow(resources, 9, "No servers enrolled.");
  tunnelInventory=tunnels;
  const rows=$("tunnels");rows.replaceChildren();for(const t of tunnels){const row=rows.insertRow();for(const value of [t.id,t.entry,t.exit,t.engine,t.carrier,t.settings?.direction||(t.engine==="wildback"?"reverse":"direct"),t.settings?.tunnel_port||"—",t.forward,t.deleting?"Deleting":t.state,t.error||"—"])cell(row,value);const actions=row.insertCell();actions.className="actions";
    if(t.deleting){actionButton(actions,"View deletion",()=>navigate("operations"));continue;}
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
  if(!tunnels.length)emptyRow(rows,11,"No managed deployments.");
  renderPublishedRoutes(nodes, jobs, tunnels, groups, services, removals);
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
  renderServices(services, nodes, jobs, tunnels);
  renderStandbyPlans(services, nodes, tunnels, jobs);
  renderRemovals(removals);
  for (const job of jobs) {
    const row = operations.insertRow(); cell(row, job.node); cell(row, job.instance);
    cell(row, job.action === "route" && !job.route ? "route check" : job.action);
    cell(row, job.state, job.state === "failed" ? "failed" : "");
    const m = job.measurement;
    const resultCell=cell(row, job.error || (m ? `${m.received}/${m.sent} · RTT p95 ${m.p95_rtt_ms.toFixed(1)} ms · ↑ ${formatProbeSpeed(m.upload_mbps)} ↓ ${formatProbeSpeed(m.download_mbps)}` : "—"));
    if(job.inspection){resultCell.replaceChildren();if(job.error){const message=document.createElement("p");message.textContent=job.error;resultCell.append(message);}const details=document.createElement("details"),summary=document.createElement("summary"),pre=document.createElement("pre");details.dataset.job=job.id;details.open=openInspections.has(job.id);summary.textContent="Redacted settings & logs";pre.textContent=job.inspection.config+(job.inspection.logs?"\n\n"+job.inspection.logs:"");details.append(summary,pre);resultCell.append(details);const position=openInspections.get(job.id);if(position){pre.scrollTop=position.top;pre.scrollLeft=position.left;}}
    const actions=row.insertCell();actions.className="actions";if(job.state!=="pending"&&!job.protected)actionButton(actions,"Delete record",()=>perform(`/v1/jobs/${encodeURIComponent(job.id)}/remove`,{},`Permanently delete this ${job.action} operation record?`),true);
  }
  if (!jobs.length) emptyRow(operations, 6, "No operations yet.");
  const paths = new Set(jobs.filter(j => j.measurement).map(j => JSON.stringify([j.measurement.source, j.measurement.destination])));
  const previousPath = $("path").value;
  replaceOptions($("path"), [["", "Select a measured path"], ...[...paths].map(path => { const [source,destination] = JSON.parse(path); return [path, `${source} → ${destination}`]; })]);
  if (previousPath !== $("path").value || $("ranking").textContent === "Connect to view records.") resetRanking();
  $("nodes").textContent = `${nodes.filter(n => n.online).length}/${nodes.length}`;
  $("instances").textContent = instances; $("pools").textContent = telemetry ? `${healthy}/${total}` : "—";
  $("pending").textContent = jobs.filter(j => j.state === "pending").length;
  updateMetricTargets(nodes);
  renderLivePaths(nodes, tunnels);
  renderAttention(nodes, jobs, tunnels, groups, services, removals);
  renderOverview(nodes, jobs, tunnels, groups, true);
  decorateTables();
  restoreRowFocus(focus);
}
async function refresh(force = false) {
  if (!token) return;
  const current = generation, credential = token;
  if (refreshTask?.generation === current) {
    if (force !== true) return refreshTask.promise;
    await refreshTask.promise;
    if (generation !== current) return;
    return refresh();
  }
  const task = {generation: current};
  task.promise = (async () => {
    $("refresh").disabled = true;
    try {
      const [nodes, jobs,tunnels,groups,services,removals] = await Promise.all([api("/v1/nodes", credential), api("/v1/jobs", credential),api("/v1/tunnels",credential),api("/v1/entry-groups",credential),api("/v1/services",credential),api("/v1/removals",credential)]);
      if (generation !== current) return;
      if ($("feedback").dataset.source === "refresh") notice("");
      const wasConnected=connected;connected = true;
      setConnection("connected", "Connected", `Updated ${new Date().toLocaleTimeString()}${$("polling").value === "0" ? " · paused" : ""}`);
      const reports = trafficReports(nodes);
      updateLiveTraffic(reports);
      render(nodes, jobs,tunnels,groups,services,removals);
      await saveTrafficTotals(nodes, reports);
      if (generation !== current) return;
      if (activePage === "servers") refreshInstaller();
      if (activePage === "settings") refreshUpdates();
      if(!wasConnected)$("page-title").focus({preventScroll:true});
      if (activePage === "monitoring") await refreshMetrics();
    } catch (err) {
      if (generation !== current) return;
      if (err.status === 401 || err.status === 403) { disconnect(false); notice("Authentication failed. Check your controller admin token.", "error"); }
      else if (connected) { setConnection("stale", "Connection interrupted", "Showing last received data"); notice(err.message, "error", "refresh"); }
      else { token = ""; setConnection("error", "Connection failed", "Try connecting again"); notice(err.message, "error"); }
    } finally {
      if (refreshTask === task) refreshTask = null;
      if (generation === current) $("refresh").disabled = !connected;
    }
  })();
  refreshTask = task;
  return task.promise;
}
$("login").addEventListener("submit", async event => {
  event.preventDefault(); generation++; connected = false; token = $("token").value; $("token").value = "";
  notice(""); setConnection("connecting", "Connecting…", "Authenticating"); await refresh();
});
function disconnect(message = true) {
  generation++; rankingRevision++; token = ""; connected = false; refreshTask = null; tunnelInventory = []; availableNodes = []; removalPlans=[];
  pendingRequests.clear(); $("top-progress").removeAttribute("data-busy");
  trafficSamples.clear(); trafficLedger.clear();
  for (const dialog of document.querySelectorAll("dialog[open]")) dialog.close("cancel");
  $("server-edit").hidden = true;
  clearStandbyPreview();
  closeStandbyCutover();
  renderLivePaths([], []); renderAttention([], [], [], [], [], []);
  renderTrafficTotals([]);
  setConnection("disconnected", "Disconnected", "Connect to start");
  installerAvailable = false; installerRunning = false; installerPoll = null; installerJobsSignature = "";
  $("installer-jobs").replaceChildren();
  $("installer-availability").textContent = "Connect to check installer availability.";
  $("installer-fingerprints").textContent = "Compare the displayed fingerprint with your server provider or a previously trusted SSH host key.";
  $("installer-submit").disabled = true;
  $("installer-cleanup-credentials").disabled = true;
  updateAvailable = false; updateRunning = false; updateBusy = false; updatePoll = null; updateCandidate = "";
  $("update-availability").textContent = "Connect to check update availability.";
  for (const id of ["update-release", "update-job"]) { $(id).textContent = ""; $(id).hidden = true; }
  updateButtons();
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
  emptyRow(table, 7, "Select a measured path and run a comparison."); decorateTable(table);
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
    decorateTable(table);
  } catch (error) { if (current === generation && revision === rankingRevision) notice(error.message, "error"); }
  finally { if (current === generation && revision === rankingRevision) button.disabled = false; }
});
$("refresh").addEventListener("click", refresh);
const carriers={wildpaqet:["stealth","h2","direct","kcp"],wildguard:["tcp-tls","wss","ws-mux","tcp-mux"],wildspeed:["tcp","tls","ws","wss","quic","quicv2","kcp","native"],wildback:["wssmux","wss","tcpmux","tcp","wsmux","ws"]};
function carrierSecurity(engine, carrier) {
  if ((engine === "wildguard" && ["tcp-mux","ws-mux"].includes(carrier)) ||
      (engine === "wildback" && ["tcp","tcpmux","ws","wsmux"].includes(carrier)))
    return "This carrier authenticates peers. Payloads travel in plaintext on the native link.";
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
  const fleetTLS = engine === "wildpaqet" && certificates && !custom;
  const reverse = direction.value === "reverse";
  const peer = availableNodes.find(node => node.id === (reverse ? form.elements.entry.value : form.elements.exit.value));
  const certHost = peer?.certificate_host || peer?.tunnel_host || "";
  form.elements.server_name.readOnly = fleetTLS;
  if (fleetTLS) {
    form.elements.server_name.value = certHost;
    form.elements.server_name.disabled = true;
  }
  $("quick-custom-tls").hidden = !custom;
  for (const key of ["certificate","key_file","ca_file"]) form.elements[key].disabled = !custom;
  form.elements.certificate.required = custom;
  form.elements.key_file.required = custom;
  $("quick-tls-help").textContent = (reverse ? "Exit initiates the connection to Entry. User traffic still enters at Entry and reaches the destination on Exit. " : "Entry initiates the connection to Exit. ") + (certificates ? (custom ? "The TLS name must match the custom listening server certificate." : `The fleet certificate verifies ${certHost || "the installed server address"}. Choose a custom certificate to verify a different DNS name.`) : carrierSecurity(engine, carrier) || "This carrier uses its native authentication.");
}
$("quick-cert-mode").addEventListener("change", updateQuickTLS);
$("quick-direction").addEventListener("change", updateQuickTLS);
$("quick-entry").addEventListener("change", updateQuickTLS);
$("quick-exit").addEventListener("change", updateQuickTLS);
function updateQuickCarriers() {
  const engine = $("quick-engine").value;
  $("quick-direction").value = engine === "wildback" ? "reverse" : "direct";
  const choices = carriers[engine].filter(carrier => !(engine === "wildpaqet" && carrier === "kcp") && carrier !== "native");
  $("quick-carrier").replaceChildren(...choices.map(carrier => new Option(carrier, carrier)));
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
  const form = $("service-form"), engine = form.elements.engine.value, carrier = form.elements.carrier.value;
  const security = carrierSecurity(engine, carrier);
  $("service-security").textContent = security;
  $("service-security").hidden = !security;
  const certificates = (engine === "wildpaqet" && ["h2","direct"].includes(carrier)) || (engine === "wildback" && ["wss","wssmux"].includes(carrier));
  $("service-direction-label").hidden = false;
  form.elements.direction.disabled = false;
  $("service-tls").hidden = !certificates;
  form.elements.tls_mode.disabled = !certificates;
  const custom = certificates && form.elements.tls_mode.value === "custom";
  $("service-custom-tls").hidden = !custom;
  for (const field of ["certificate","key_file","ca_file"]) form.elements[field].disabled = !custom;
  form.elements.certificate.required = custom;
  form.elements.key_file.required = custom;
}
function updateServiceCarriers() {
  const engine = $("service-engine").value;
  $("service-direction").value = engine === "wildback" ? "reverse" : "direct";
  $("service-carrier").replaceChildren(...carriers[engine].filter(c => !(engine === "wildpaqet" && c === "kcp") && c !== "native").map(c => new Option(c,c)));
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
}
$("service-engine").addEventListener("change", updateServiceCarriers);
$("service-carrier").addEventListener("change", updateServiceProtocols);
$("service-cert-mode").addEventListener("change", updateServiceProtocols);
$("service-entry").addEventListener("change", updateServiceExits);
$("add-service-port").addEventListener("click", addServicePort);
resetServiceForm();
$("service-form").addEventListener("submit", async event => {
  event.preventDefault(); if (!token || !connected) return;
  const form = new FormData(event.target), payload = Object.fromEntries(form);
  payload.exits = form.getAll("exits");
  payload.mappings = [...$("service-mappings").children].map(row => ({port:Number(row.querySelector('[name="port"]').value),target:row.querySelector('[name="target"]').value,protocol:row.querySelector('[name="protocol"]').value}));
  for (const key of ["port","target","protocol"]) delete payload[key];
  payload.pool = Number(payload.pool); payload.tunnel_port = Number(payload.tunnel_port);
  payload.interval_seconds = Number(payload.interval_seconds); payload.optimize = form.has("optimize");
  if (payload.exits.includes(payload.entry)) { formFeedback(event.target, "Choose exit locations different from the entry server.", "error"); return; }
  if (new Set(payload.mappings.map(mapping => mapping.port)).size !== payload.mappings.length) { formFeedback(event.target, "Each public listener must use a different port.", "error"); return; }
  await submitMutation(event.target, "/v1/services", payload, "Service deployment queued. Verified paths will be published for each port.", resetServiceForm);
});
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
function publishedRouteStatus(row, node, route, pending) {
  if (!node.online) {
    cell(row, "Entry Agent offline", "muted");
  } else if (route.ready) {
    cell(row, `Ready · ${route.active}`, "online").title = route.reason || "";
  } else if (pending) {
    cell(row, "Checking route…", "muted");
  } else {
    cell(row, route.reason ? `Not ready · ${route.reason}` : "Route not ready", "failed");
  }
}
function routeCheckAction(controls, node, route, pending) {
  const button = actionButton(controls, "Retry route check", () =>
    perform(`/v1/routes/${encodeURIComponent(route.id)}/recheck`, {node: node.id},
      `Run fresh health checks for ${route.id} on ${node.id}?`));
  button.disabled = !node.online || !node.route_check || !!pending;
  button.title = !node.online ? "Entry Agent offline" : !node.route_check ? "Update the entry Agent to enable this check" :
    pending ? "A route operation is pending" : "Check this listener and its tunnel candidates";
}
function renderPublishedRoutes(nodes, jobs, tunnels, groups, services, removals) {
  const routes = $("routes"), health = $("route-health");
  routes.replaceChildren();
  health.replaceChildren();
  for (const node of nodes) for (const route of node.routes || []) {
    const row = routes.insertRow();
    for (const value of [node.id, route.id, route.spec?.listen, route.active, route.previous]) cell(row, value);
    const pending = pendingRouteOperation(jobs, node.id, route.id);
    publishedRouteStatus(row, node, route, pending);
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
      const sample = health.insertRow();
      const loss = measurement.sent ? `${(100 * (1 - measurement.received / measurement.sent)).toFixed(1)}%` : "—";
      const pathState = !route.health?.[measurement.candidate_id] ? "unhealthy" :
        measurement.verified ? "healthy" : "reachable · quality check unverified";
      for (const value of [route.id, measurement.candidate_id, measurement.destination,
        pathState, `${measurement.p95_rtt_ms.toFixed(1)} ms`,
        `${measurement.jitter_ms.toFixed(1)} ms`, loss, formatProbeSpeed(measurement.upload_mbps),
        formatProbeSpeed(measurement.download_mbps)]) cell(sample, value);
    }
  }
  if (!routes.rows.length) emptyRow(routes, 7, "No service routes.");
  if (!health.rows.length) emptyRow(health, 9, "No route measurements yet.");
}
function renderServices(services, nodes, jobs, tunnels) {
  const table = $("services"); table.replaceChildren();
  const byID = new Map(tunnels.map(tunnel => [tunnel.id, tunnel]));
  const byJob = new Map(jobs.map(job => [job.id, job]));
  for (const service of services) for (const mapping of service.ports) {
    const row = table.insertRow(); cell(row,service.id); cell(row,service.entry); cell(row,`${mapping.route.listen} · ${mapping.route.protocol}`); cell(row,mapping.target);
    const locations = row.insertCell();
    const candidates = mapping.route.candidates.map(candidate => byID.get(candidate.instance)).filter(Boolean);
    for (const tunnel of candidates) {
      const line = document.createElement("div"); line.textContent = `${tunnel.exit} · ${tunnel.engine} · ${tunnel.state}`;
      if (tunnel.state === "failed") line.className = "failed";
      locations.append(line);
    }
    const entry = nodes.find(n => n.id === service.entry);
    const route = entry?.routes?.find(r => r.id === mapping.route.id);
    const pending = pendingRouteOperation(jobs, service.entry, mapping.route.id);
    const job = byJob.get(mapping.route_job);
    if (route) publishedRouteStatus(row, entry, route, pending);
    else {
      const status = !entry?.online ? "Entry Agent offline" : mapping.error || job?.error ||
        (job?.state === "succeeded" ? "Waiting for route report" : job?.state || mapping.state);
      cell(row, status, mapping.error || job?.state === "failed" ? "failed" : "muted");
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
  if (!services.length) emptyRow(table,7,"No multi-location services yet.");
}
function renderRemovals(removals) {
  const body=$("removals");body.replaceChildren();
  for(const plan of removals){
    const row=body.insertRow();cell(row,`${plan.kind} · ${plan.target}${plan.port?` · port ${plan.port}`:""}`);cell(row,plan.routes.map(r=>`${r.node}: ${r.listen} (${r.replacement?"update":"delete"})`).join("\n")||"—");cell(row,plan.tunnels.map(t=>t.id).join("\n")||"—");cell(row,plan.error||"Waiting for Agent acknowledgement",plan.state==="failed"?"failed":"muted");const actions=row.insertCell();actions.className="actions";if(plan.state==="failed")actionButton(actions,"Retry deletion",()=>perform(`/v1/removals/${encodeURIComponent(plan.id)}/retry`,{},`Retry cleanup for ${plan.target}?`));
  }
  if(!removals.length)emptyRow(body,5,"No pending or failed deletions.");
}
function updateTunnelProtocol(){const form=$("tunnel-form"),protocol=form.elements.protocol, back=$("engine").value==="wildback";for(const option of protocol.options)option.disabled=back&&(option.value==="udp"||(option.value==="both"&&$("carrier").value!=="tcp"));if(protocol.selectedOptions[0]?.disabled)protocol.value="tcp";const privateCarrier=$("engine").value==="wildguard"&&form.elements.direction.value==="reverse";$("advanced-entry-transport").hidden=!privateCarrier;form.elements.entry_transport.disabled=!privateCarrier;}
function updateCarriers(){const select=$("carrier");const engine=$("engine").value;select.replaceChildren(...carriers[engine].map(c=>new Option(c,c)));$("advanced-direction").value=engine==="wildback"?"reverse":"direct";$("pool").max=engine==="wildguard"?16:256;updateTunnelProtocol();}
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
    id: fields.get("id"), primary: fields.get("primary"), standby: fields.get("standby"),
    routes: fields.getAll("routes"), first_native_port: Number(fields.get("first_native_port")),
    last_native_port: Number(fields.get("last_native_port"))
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
  replaceOptions($("standby-routes"), routes.map(route => [route.id,
    `${route.spec.listen} · ${route.spec.protocol || "tcp"} · ${route.id} · ${source.online && route.ready ? "ready" : "not ready"}`]));
  const readyEntries = nodeOptions.filter(node => node.online && node.entry_health);
  const advice = nodeOptions.length === 0 ? "No installed entries are reporting to this Controller." :
    readyEntries.length < 2 ? "Two online Agents with local entry health are required. The server selectors show the current status." :
    (source && !routes.some(route => route.ready)) ? "The selected primary does not have a ready public route yet." :
    "Select the primary's public routes. Only healthy routes can be prepared for failover.";
  if ($("standby-availability").textContent !== advice) $("standby-availability").textContent = advice;
  if (standbyDraft && standbyDraft.source !== JSON.stringify(standbyPayload())) clearStandbyPreview();
}
$("standby-primary").addEventListener("change", updateStandbyChoices);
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
    const rows = $("standby-preview-ports");
    for (const port of preview.ports) for (const path of port.paths) {
      const row = rows.insertRow();
      for (const value of [`${port.port} · ${port.protocol}`, path.exit, path.target,
        `${path.listener}:${path.native_port} · ${path.direction}`, `${path.engine} · ${path.carrier}`]) cell(row, value);
    }
    decorateTable(rows);
    $("standby-preview").hidden = false;
    formFeedback(form, "Verify the listed exits and allow their native ports before preparing the standby.");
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
function renderStandbyPlans(services, nodes, tunnels, jobs) {
  updateStandbyChoices();
  const plans = services.filter(service => service.primary);
  if (standbyCutoverID && !plans.some(plan => plan.id === standbyCutoverID &&
      standbyRouteSignature(plan) === standbyCutoverRoutes)) closeStandbyCutover();
  const table = $("standby-plans"), byID = new Map(tunnels.map(tunnel => [tunnel.id, tunnel]));
  const byJob = new Map(jobs.map(job => [job.id, job]));
  table.replaceChildren();
  const reportedReady = (node, id) => node?.online && node.entry_health && node.routes?.some(route => route.id === id && route.ready);
  for (const plan of plans) {
    const primary = nodes.find(node => node.id === plan.primary), standby = nodes.find(node => node.id === plan.entry);
    const ready = plan.ports.every(mapping => reportedReady(primary, mapping.source_route) && reportedReady(standby, mapping.route.id));
    for (const mapping of plan.ports) {
      const row = table.insertRow();
      cell(row, plan.id);
      cell(row, `${mapping.route.listen} · ${mapping.route.protocol}`);
      const primaryReady = reportedReady(primary, mapping.source_route), standbyReady = reportedReady(standby, mapping.route.id);
      cell(row, `${plan.primary} · ${primaryReady ? "ready" : "unready"}`, primaryReady ? "online" : "muted");
      const job = byJob.get(mapping.route_job);
      const error = mapping.error || (job?.state === "failed" && (job.error || "Publication failed"));
      const standbyState = standbyReady ? "ready" : error || (job?.state === "succeeded" || mapping.state === "published" ? "unready" : mapping.state);
      cell(row, `${plan.entry} · ${standbyState}`, standbyReady ? "online" : error ? "failed" : "muted");
      cell(row, mapping.route.candidates.map(candidate => byID.get(candidate.instance)?.exit).filter(Boolean).join(", ") || "—");
      const controls = row.insertCell(); controls.className = "actions";
      if (ready) actionButton(controls, "Configure cutover", () => openStandbyCutover(plan));
      if (error) actionButton(controls, "View service retry", () => navigate("services"));
    }
  }
  if (!plans.length) emptyRow(table, 6, "No standby entries prepared.");
}
$("entry-group-form").elements.protocol.addEventListener("change", updateEntryGroupCandidates);
function renderEntryGroups(nodes, groups) {
  updateEntryGroupCandidates();
  const table = $("entry-groups"); table.replaceChildren();
  for (const group of groups) {
    const row = table.insertRow(); cell(row, group.id); cell(row, `${group.listen} · ${group.protocol}`);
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
    const availability = installerAvailable
      ? (installerRunning ? "A server operation is in progress. Other installation and cleanup actions will become available when it finishes." : "Installer ready on this Controller.")
      : "Panel installer unavailable. Enable it on the original fleet management host.";
    if ($("installer-availability").textContent !== availability) $("installer-availability").textContent = availability;
    const list = $("installer-jobs");
    const jobs = [...result.jobs];
    for (const ticket of pending) {
      if (!jobs.some(job => job.id === ticket.id)) jobs.push({id: ticket.id, state: "unfinished", result: "Unused enrollment code."});
    }
    const signature = JSON.stringify([installerAvailable, installerRunning, jobs]);
    if (signature !== installerJobsSignature) {
      installerJobsSignature = signature;
      const focusedId = list.contains(document.activeElement) ? document.activeElement.dataset.installerAction : null;
      list.replaceChildren();
      for (const job of jobs) {
        const line = document.createElement("div"), title = document.createElement("strong"), detail = document.createElement("p");
        line.className = "installer-job";
        line.dataset.state = job.state;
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
          const button = actionButton(line, "Retry enrollment", () => retryEnrollment(job));
          button.dataset.installerAction = "enroll:" + job.id;
          button.disabled = installerRunning;
        }
        list.append(line);
      }
      if (focusedId) Array.from(list.querySelectorAll("button")).find(button => button.dataset.installerAction === focusedId && !button.disabled)?.focus({preventScroll: true});
    }
  } catch {
    if (generation !== current) return;
    installerAvailable = false;
    installerJobsSignature = "";
    for (const button of $("installer-jobs").querySelectorAll("button")) button.disabled = true;
    $("installer-availability").textContent = "Could not reach the panel installer.";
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
  updateRunning = ["queued", "downloading", "upgrading"].includes(job?.state);
  const message = $("update-job");
  message.hidden = !job || job.state === "idle";
  message.textContent = message.hidden ? "" : `${job.tag} · ${job.state}${job.result ? " · " + job.result : ""}`;
  if (job?.state === "succeeded" && updateCandidate === job.tag) {
    updateCandidate = "";
    $("update-release").textContent = "Fleet update completed. Check for the next release.";
  }
  updateButtons();
}
async function refreshUpdates() {
  if (!connected || updatePoll) return;
  const current = generation, request = {};
  updatePoll = request;
  try {
    const result = await api("/v1/updates", token);
    if (generation !== current) return;
    updateAvailable = result.available;
    $("update-availability").textContent = updateAvailable
      ? "Fleet updater ready on this Controller."
      : "Fleet updater unavailable. Enable it on the original fleet management host.";
    if (updateAvailable) displayUpdateJob(result.job);
  } catch {
    if (generation !== current) return;
    updateAvailable = false;
    $("update-availability").textContent = "Could not reach the fleet updater.";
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
    if (revision === metricRevision && current === generation) { drawMetrics([]); $("metric-caption").textContent = err.message; }
  }
}

function drawMetrics(samples) {
  metricSamples = samples;
  const last = samples.at(-1);
  const speed = value => Number.isFinite(value) ? `${(value / 1e6).toFixed(2)} MB/s` : "—";
  $("metric-tx").textContent = `TX ${speed(last?.tx_bytes_per_second)}`;
  $("metric-rx").textContent = `RX ${speed(last?.rx_bytes_per_second)}`;
  const selected = $("metric-target").value;
  const [node, id] = selected ? JSON.parse(selected) : [];
  const engine = availableNodes.find(n => n.id === node)?.instances?.find(i => i.id === id)?.engine;
  $("metric-caption").textContent = samples.length ? `${samples.length} recent samples · last seen ${new Date(last.at).toLocaleTimeString()} · ${hasPoolTelemetry(engine,last.telemetry)?`${last.telemetry.healthy_pool}/${last.telemetry.total_pool} ${poolLabel(engine)}`:"Native pool unavailable"} · ${last.telemetry.active_streams} streams` : selected ? "No recent telemetry for the selected instance." : "Select an instance to view its recent telemetry.";
  const canvas = $("traffic-chart"), width = canvas.clientWidth, height = canvas.clientHeight;
  if (!width || !height) return;
  const ratio = Math.min(window.devicePixelRatio || 1, 3);
  canvas.width = Math.round(width * ratio); canvas.height = Math.round(height * ratio);
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  ctx.scale(ratio, ratio);
  const points = samples.map(sample => ({time: Date.parse(sample.at), tx: sample.tx_bytes_per_second, rx: sample.rx_bytes_per_second}));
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
}

$("metric-target").addEventListener("change", () => { drawMetrics([]); refreshMetrics(); });
window.addEventListener("resize", () => { if (activePage === "monitoring") drawMetrics(metricSamples); });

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
