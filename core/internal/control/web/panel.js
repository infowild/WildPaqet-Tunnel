const $ = id => document.getElementById(id);
let token = "", generation = 0, busy = false;
let tunnelInventory = [];
let metricRevision = 0, metricSamples = [];
const notice = message => { $("notice").textContent = message; };
async function api(path, credential, payload) {
  const response = await fetch(path, {
    method: payload ? "POST" : "GET",
    headers: { "Authorization": "Bearer " + credential, "Content-Type": "application/json" },
    body: payload ? JSON.stringify(payload) : undefined,
    cache: "no-store", redirect: "error"
  });
  if (!response.ok) throw new Error((await response.text()).trim() || `HTTP ${response.status}`);
  return response.json();
}
function cell(row, value, style = "") {
  const td = row.insertCell(); td.textContent = value ?? "—"; td.className = style; return td;
}
function emptyRow(table, columns, message) {
  const td = cell(table.insertRow(), message, "muted"); td.colSpan = columns;
}
function actionButton(container,label,action,danger=false){const button=document.createElement("button");button.textContent=label;if(danger)button.className="danger";button.addEventListener("click",action);container.append(button);return button;}
async function perform(path,payload,message){if(!token||!confirm(message))return;try{await api(path,token,payload);await refresh();}catch(err){notice(err.message);}}
function render(nodes, jobs, tunnels, groups, services) {
  const inventory = $("inventory"), operations = $("jobs");
  const openInspections = new Set([...operations.querySelectorAll("details[open]")].map(details => details.dataset.job));
  inventory.replaceChildren(); operations.replaceChildren();
  let instances = 0, healthy = 0, total = 0, telemetry = 0;
  const pendingNodes = new Set(jobs.filter(j => j.state === "pending").map(j => j.node));
  const resources=$("resources");resources.replaceChildren();
  for (const node of nodes) {
    const resourceRow=resources.insertRow(),resource=node.online?node.resources:null;cell(resourceRow,node.id);cell(resourceRow,node.online?"online":"offline",node.online?"online":"muted");cell(resourceRow,resource?.cpu_percent!=null?`${resource.cpu_percent.toFixed(1)}%`:"—");cell(resourceRow,resource?.memory_total?`${(100*(1-resource.memory_available/resource.memory_total)).toFixed(1)}%`:"—");cell(resourceRow,resource?resource.load_1.toFixed(2):"—");cell(resourceRow,node.last_seen&&new Date(node.last_seen).getFullYear()>2000?new Date(node.last_seen).toLocaleTimeString():"—");const controls=resourceRow.insertCell();if(node.panel_enrolled)actionButton(controls,"Revoke",()=>perform(`/v1/nodes/${encodeURIComponent(node.id)}/revoke`,{},`Revoke ${node.id} management credentials? Existing engines may continue running.`),true);
    if (!node.instances?.length) {
      const row = inventory.insertRow(); cell(row, node.id, node.online ? "online" : "muted"); cell(row, node.online ? "No instances" : "Offline").colSpan = 8;
    }
    for (const instance of node.instances || []) {
      instances++; const live = node.online ? instance.telemetry : null;
      if (live) { telemetry++; healthy += live.healthy_pool; total += live.total_pool; }
      const row = inventory.insertRow(); cell(row, node.id, node.online ? "online" : "muted"); cell(row, instance.id); cell(row, instance.engine);
      cell(row, node.online ? (instance.error || instance.state) : "offline", instance.error ? "failed" : "");
      cell(row, instance.pool || "engine default"); cell(row, live ? `${live.healthy_pool}/${live.total_pool}` : "—"); cell(row, live?.carrier || "—");
      cell(row,live?`${live.active_streams} / ${live.tx_bytes.toLocaleString()} / ${live.rx_bytes.toLocaleString()}`:"—");
      const actions = row.insertCell(); actions.className = "actions";
      for (const action of ["start", "stop", "probe","inspect"]) {
        const button = document.createElement("button"); button.textContent = action === "inspect" ? "Inspect" : action === "probe" ? "Test" : action === "start" ? "Start" : "Stop";
        button.disabled = !node.online || !instance.installed || pendingNodes.has(node.id) || (action === "probe" ? !instance.probe_available : action!=="inspect"&&!instance.managed);
        button.className = action === "stop" ? "danger" : "";
        button.addEventListener("click", async () => {
          if (!confirm(`${action} ${instance.id} on ${node.id}?`)) return;
          button.disabled = true;
          try { await api("/v1/jobs", token, { node: node.id, instance: instance.id, action }); await refresh(); }
          catch (err) { notice(err.message); button.disabled = false; }
        }); actions.append(button);
      }
    }
  }
  if (!nodes.length) emptyRow(inventory, 9, "No nodes enrolled.");
  tunnelInventory=tunnels;
  const rows=$("tunnels");rows.replaceChildren();for(const t of tunnels){const row=rows.insertRow();for(const value of [t.id,t.entry,t.exit,t.engine,t.carrier,t.settings?.tunnel_port||"—",t.forward,t.state,t.error||"—"])cell(row,value);const actions=row.insertCell();actions.className="actions";
    if(t.settings)actionButton(actions,"New revision",()=>t.settings.auto_setup?editQuickTunnel(t):editTunnel(t));
    if(!t.current_job&&t.state==="active")actionButton(actions,"Publish service",()=>publishTunnel(t));
    if(!t.current_job&&t.state==="active")actionButton(actions,"Stop",()=>perform(`/v1/tunnels/${encodeURIComponent(t.id)}/action`,{action:"stop"},`Stop both ends of ${t.id}?`));
    if(!t.current_job&&t.state==="stopped")actionButton(actions,"Start",()=>perform(`/v1/tunnels/${encodeURIComponent(t.id)}/action`,{action:"start"},`Start and verify ${t.id}?`));
    if(!t.current_job&&["active","stopped","failed"].includes(t.state))actionButton(actions,"Remove",()=>perform(`/v1/tunnels/${encodeURIComponent(t.id)}/action`,{action:"remove"},`Remove both managed ends of ${t.id}?`),true);
  }
  if(!tunnels.length)emptyRow(rows,10,"No managed deployments.");
  const routeRows=$("routes"),healthRows=$("route-health");routeRows.replaceChildren();healthRows.replaceChildren();for(const node of nodes)for(const route of node.routes||[]){const row=routeRows.insertRow();for(const value of [node.id,route.id,route.spec?.listen||"—",route.active||"—",route.previous||"—",route.reason])cell(row,value);const actions=row.insertCell();actions.className="actions";if(route.spec)actionButton(actions,"Edit",()=>editRoute(route.spec));const baseline=tunnels.find(t=>t.id===route.active&&!t.advanced&&t.settings);if(route.spec?.optimize&&baseline)actionButton(actions,"Pool trial",()=>{if(baseline.settings.auto_setup){editQuickTunnel(baseline,route.id);return;}editTunnel(baseline);$("tunnel-form").elements.trial_route.value=route.id;$("tunnel-form").elements.trial_baseline.value=baseline.id;notice("Choose spare ports and probe credentials. The controller will select a candidate pool size from recent measurements.");});actionButton(actions,"Remove",()=>perform(`/v1/routes/${encodeURIComponent(route.id)}/remove`,{node:node.id},`Remove stable listener ${route.id}?`),true);
    for(const m of route.measurements||[]){const r=healthRows.insertRow();for(const value of [route.id,m.candidate_id,m.destination,route.health?.[m.candidate_id]?"healthy":"unhealthy",`${m.p95_rtt_ms.toFixed(1)} ms`,`${m.jitter_ms.toFixed(1)} ms`,m.sent?`${(100*(1-m.received/m.sent)).toFixed(1)}%`:"—",`${m.upload_mbps.toFixed(1)} Mbps`,`${m.download_mbps.toFixed(1)} Mbps`])cell(r,value);}}
  if(!routeRows.rows.length)emptyRow(routeRows,7,"No service routes.");if(!healthRows.rows.length)emptyRow(healthRows,9,"No route measurements yet.");
  for(const id of ["entry","exit","route-node"]){const select=$(id),old=select.value;select.replaceChildren(new Option("Select node",""));for(const n of nodes.filter(n=>n.online&&n.engines?.length))select.append(new Option(n.id,n.id));if([...select.options].some(o=>o.value===old))select.value=old;}
  for (const id of ["quick-entry", "quick-exit"]) {
    const select = $(id), old = select.value;
    select.replaceChildren(new Option("Select installed server", ""));
    for (const n of nodes.filter(n => n.online && n.engines?.length && n.tunnel_host && (id !== "quick-exit" || n.probe_configured))) {
      select.append(new Option(`${n.id} · ${n.tunnel_host}`, n.id));
    }
    if ([...select.options].some(o => o.value === old)) select.value = old;
  }
  for (const id of ["service-entry", "service-exits"]) {
    const select = $(id), selected = new Set([...select.selectedOptions].map(option => option.value));
    select.replaceChildren();
    if (id === "service-entry") select.append(new Option("Select entry server", ""));
    for (const n of nodes.filter(n => n.online && n.engines?.length && n.tunnel_host && (id !== "service-exits" || n.probe_configured))) {
      const option = new Option(`${n.id} · ${n.tunnel_host}`, n.id);
      option.selected = selected.has(n.id);
      select.append(option);
    }
  }
  updateRouteCandidates();
  renderEntryGroups(nodes, groups);
  renderServices(services, nodes, jobs, tunnels);
  for (const job of jobs) {
    const row = operations.insertRow(); cell(row, job.node); cell(row, job.instance); cell(row, job.action);
    cell(row, job.state, job.state === "failed" ? "failed" : "");
    const m = job.measurement;
    const resultCell=cell(row, job.error || (m ? `${m.received}/${m.sent} · RTT p95 ${m.p95_rtt_ms.toFixed(1)} ms · ↑ ${m.upload_mbps.toFixed(1)} ↓ ${m.download_mbps.toFixed(1)} Mbps` : "—"));
    if(job.inspection){resultCell.replaceChildren();const details=document.createElement("details"),summary=document.createElement("summary"),pre=document.createElement("pre");details.dataset.job=job.id;details.open=openInspections.has(job.id);summary.textContent="Redacted settings & logs";pre.textContent=job.inspection.config+(job.inspection.logs?"\n\n"+job.inspection.logs:"");details.append(summary,pre);resultCell.append(details);}
  }
  if (!jobs.length) emptyRow(operations, 5, "No operations yet.");
  const pathSelect = $("path"), selectedPath = pathSelect.value;
  pathSelect.replaceChildren(new Option("Select a measured path", ""));
  const paths = new Set(jobs.filter(j => j.measurement).map(j => JSON.stringify([j.measurement.source, j.measurement.destination])));
  for (const path of paths) { const [source, destination] = JSON.parse(path); pathSelect.append(new Option(`${source} → ${destination}`, path)); }
  if (paths.has(selectedPath)) pathSelect.value = selectedPath;
  $("nodes").textContent = `${nodes.filter(n => n.online).length}/${nodes.length}`;
  $("instances").textContent = instances; $("pools").textContent = telemetry ? `${healthy}/${total}` : "—";
  $("pending").textContent = jobs.filter(j => j.state === "pending").length;
  updateMetricTargets(nodes);
}
async function refresh() {
  if (!token || busy) return;
  busy = true; const current = generation, credential = token;
  try {
    const [nodes, jobs,tunnels,groups,services] = await Promise.all([api("/v1/nodes", credential), api("/v1/jobs", credential),api("/v1/tunnels",credential),api("/v1/entry-groups",credential),api("/v1/services",credential)]);
    if (generation !== current) return;
    render(nodes, jobs,tunnels,groups,services); notice(`Updated ${new Date().toLocaleTimeString()}`);
    await refreshMetrics();
  } catch (err) { if (generation === current) notice(err.message); }
  finally { busy = false; }
}
$("login").addEventListener("submit", e => { e.preventDefault(); generation++; token = $("token").value; $("token").value = ""; $("refresh").disabled = false; refresh(); });
$("logout").addEventListener("click", () => { generation++; token = ""; $("refresh").disabled = true; for(const id of ["inventory","jobs","ranking","resources","tunnels","services","routes","route-health","entry-groups","entry-group-candidates","enrollment","quick-entry","quick-exit","service-entry","service-exits"])$(id).replaceChildren(); resetQuickForm(); resetServiceForm(); $("tunnel-form").reset();$("route-form").reset();$("entry-group-form").reset();$("enroll-form").reset(); $("path").replaceChildren(new Option("Select a measured path", "")); for (const id of ["nodes","instances","pools","pending"]) $(id).textContent = "—"; updateMetricTargets([]);metricRevision++;drawMetrics([]);notice("Disconnected."); });
$("rank").addEventListener("submit", async event => {
  event.preventDefault(); if (!token || !$("path").value) return;
  const [source, destination] = JSON.parse($("path").value), current = generation;
  const query = new URLSearchParams({source, destination, policy: $("policy").value});
  try {
    const rankings = await api(`/v1/recommendations?${query}`, token);
    if (current !== generation) return;
    const table = $("ranking"); table.replaceChildren();
    for (const item of rankings) {
      const row = table.insertRow(); cell(row, item.candidate_id); cell(row, item.eligible ? "Yes" : "No", item.eligible ? "online" : "muted");
      cell(row, item.score.toFixed(1)); cell(row, `${(item.reliability * 100).toFixed(1)}%`); cell(row, `${(item.latency * 100).toFixed(1)}%`); cell(row, `${(item.throughput * 100).toFixed(1)}%`); cell(row, item.reason || "—");
    }
    if (!rankings.length) emptyRow(table, 7, "No measurements for this path.");
  } catch (error) { if (current === generation) notice(error.message); }
});
$("refresh").addEventListener("click", refresh); setInterval(refresh, 10000);
const carriers={wildpaqet:["stealth","h2","direct","kcp"],wildguard:["tcp-tls","wss","ws-mux","tcp-mux"],wildspeed:["tcp","tls","ws","wss","quic","quicv2","kcp","native"],wildback:["wssmux","wss","tcpmux","tcp","wsmux","ws"]};
function updateQuickProtocol() {
  const protocol = $("quick-tunnel-form").elements.protocol;
  for (const option of protocol.options) option.disabled = $("quick-engine").value === "wildback" && (option.value === "udp" || (option.value === "both" && $("quick-carrier").value !== "tcp"));
  if (protocol.selectedOptions[0]?.disabled) protocol.value = "tcp";
}
function updateQuickCarriers() {
  const engine = $("quick-engine").value;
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
  $("quick-tunnel-form").reset();
  updateQuickCarriers();
}
$("quick-reset").addEventListener("click", resetQuickForm);
function editQuickTunnel(tunnel, route = "") {
  const form = $("quick-tunnel-form");
  form.closest("details").open = true;
  form.elements.engine.value = tunnel.engine;
  updateQuickCarriers();
  for (const [key, value] of Object.entries(tunnel.settings)) if (form.elements[key] && key !== "engine") form.elements[key].value = value ?? "";
  form.elements.id.value = tunnel.id.slice(0, 60) + "-r";
  form.elements.tunnel_port.value = "";
  form.elements.trial_route.value = route;
  form.elements.trial_baseline.value = route ? tunnel.id : "";
  updateQuickProtocol();
  form.scrollIntoView({behavior:"smooth"});
  notice(route ? "Choose a spare tunnel port. The Controller proposes a pool trial and measures it against the active tunnel." : "Choose a spare tunnel port for the new revision.");
}
$("quick-tunnel-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (!token) return;
  const payload = Object.fromEntries(new FormData(event.target));
  payload.auto_setup = true;
  payload.pool = Number(payload.pool);
  payload.tunnel_port = Number(payload.tunnel_port);
  const submit = event.target.querySelector('button[type="submit"]');
  submit.disabled = true;
  try {
    await api("/v1/tunnels", token, payload);
    resetQuickForm();
    await refresh();
    notice("Tunnel deployment queued. Wait for verification before publishing the service.");
  } catch (error) { notice(error.message); }
  finally { submit.disabled = false; }
});
function publishTunnel(tunnel) {
  const form = $("route-form");
  form.closest("details").open = true;
  form.elements.id.value = tunnel.id.slice(0, 56) + "-service";
  form.elements.node.value = tunnel.entry;
  form.elements.listen.value = "";
  form.elements.protocol.value = tunnel.protocol;
  form.elements.optimize.checked = true;
  updateRouteCandidates();
  for (const option of $("route-candidates").options) option.selected = option.value === tunnel.id;
  form.scrollIntoView({behavior:"smooth"});
  form.elements.listen.focus();
  notice("Choose the public service listener, for example 0.0.0.0:8444.");
}
function updateServiceProtocols() {
  const back = $("service-engine").value === "wildback";
  for (const protocol of $("service-mappings").querySelectorAll("select")) {
    for (const option of protocol.options) option.disabled = back && (option.value === "udp" || (option.value === "both" && $("service-carrier").value !== "tcp"));
    if (protocol.selectedOptions[0]?.disabled) protocol.value = "tcp";
  }
}
function updateServiceCarriers() {
  const engine = $("service-engine").value;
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
  remove.addEventListener("click", () => { if ($("service-mappings").children.length > 1) row.remove(); });
  row.append(remove); $("service-mappings").append(row); updateServiceProtocols();
}
function resetServiceForm() {
  $("service-form").reset(); $("service-mappings").replaceChildren();
  addServicePort(); updateServiceCarriers();
}
$("service-engine").addEventListener("change", updateServiceCarriers);
$("service-carrier").addEventListener("change", updateServiceProtocols);
$("add-service-port").addEventListener("click", addServicePort);
resetServiceForm();
$("service-form").addEventListener("submit", async event => {
  event.preventDefault(); if (!token) return;
  const form = new FormData(event.target), payload = Object.fromEntries(form);
  payload.exits = form.getAll("exits");
  payload.mappings = [...$("service-mappings").children].map(row => ({port:Number(row.querySelector('[name="port"]').value),target:row.querySelector('[name="target"]').value,protocol:row.querySelector('[name="protocol"]').value}));
  for (const key of ["port","target","protocol"]) delete payload[key];
  payload.pool = Number(payload.pool); payload.tunnel_port = Number(payload.tunnel_port);
  payload.interval_seconds = Number(payload.interval_seconds); payload.optimize = form.has("optimize");
  if (payload.exits.includes(payload.entry)) { notice("Choose exit locations different from the entry server."); return; }
  const submit = event.target.querySelector('button[type="submit"]'); submit.disabled = true;
  try { await api("/v1/services",token,payload); resetServiceForm(); await refresh(); notice("Service deployment queued. Verified paths will be published for each port."); }
  catch (error) { notice(error.message); }
  finally { submit.disabled = false; }
});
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
    const route = nodes.find(n => n.id === service.entry)?.routes?.find(r => r.id === mapping.route.id);
    const job = byJob.get(mapping.route_job);
    const status = route?.ready ? `Ready · ${route.active}` : mapping.error || job?.error || job?.state || mapping.state;
    cell(row,status,route?.ready?"online":mapping.error||job?.state==="failed"?"failed":"muted");
    const controls = row.insertCell(); controls.className = "actions";
    if (route?.spec) actionButton(controls,"Manage route",()=>editRoute(route.spec));
    else if (candidates.some(t => t.state === "active") && job?.state !== "pending") {
      actionButton(controls,mapping.state === "provisioning" ? "Publish available" : "Publish verified",()=>editRoute({...mapping.route,candidates:candidates.filter(t => t.state === "active").map(t => ({instance:t.id}))}));
    }
  }
  if (!services.length) emptyRow(table,7,"No multi-location services yet.");
}
function updateTunnelProtocol(){const protocol=$("tunnel-form").elements.protocol, back=$("engine").value==="wildback";for(const option of protocol.options)option.disabled=back&&(option.value==="udp"||(option.value==="both"&&$("carrier").value!=="tcp"));if(protocol.selectedOptions[0]?.disabled)protocol.value="tcp";}
function updateCarriers(){const select=$("carrier");select.replaceChildren(...carriers[$("engine").value].map(c=>new Option(c,c)));$("pool").max=$("engine").value==="wildguard"?16:256;updateTunnelProtocol();}
$("carrier").addEventListener("change",updateTunnelProtocol);
$("engine").addEventListener("change",updateCarriers);updateCarriers();
function updateRouteCandidates(){const select=$("route-candidates"),old=new Set([...select.selectedOptions].map(o=>o.value));select.replaceChildren();for(const t of tunnelInventory.filter(t=>t.entry===$("route-node").value&&t.state==="active")){const option=new Option(`${t.id} · ${t.exit}`,t.id);option.selected=old.has(t.id);select.append(option);}}
function editTunnel(t){const form=$("tunnel-form");form.closest("details").open=true;form.elements.engine.value=t.settings.engine;updateCarriers();for(const [key,value] of Object.entries(t.settings)){if(form.elements[key]&&key!=="engine")form.elements[key].value=value??"";}form.elements.id.value=t.id+"-r";for(const key of ["tunnel_port","entry_forward","probe_forward","probe_url","entry_metrics","exit_metrics","probe_token"])form.elements[key].value="";form.scrollIntoView({behavior:"smooth"});notice("Choose unused tunnel and forwarding ports for the new revision.");}
function editRoute(spec){const form=$("route-form");form.closest("details").open=true;for(const key of ["id","node","listen","policy","interval_seconds"])form.elements[key].value=spec[key];form.elements.protocol.value=spec.protocol||"tcp";form.elements.optimize.checked=spec.optimize;updateRouteCandidates();const selected=new Set(spec.candidates.map(c=>c.instance));for(const option of $("route-candidates").options)option.selected=selected.has(option.value);form.scrollIntoView({behavior:"smooth"});}
$("route-node").addEventListener("change",updateRouteCandidates);
$("tunnel-form").addEventListener("submit",async e=>{e.preventDefault();if(!token)return;const form=new FormData(e.target),payload=Object.fromEntries(form);payload.pool=Number(payload.pool);payload.tunnel_port=Number(payload.tunnel_port);try{await api("/v1/tunnels",token,payload);e.target.elements.probe_token.value="";e.target.elements.entry_config.value="";e.target.elements.exit_config.value="";await refresh();}catch(err){notice(err.message);}});
$("route-form").addEventListener("submit",async e=>{e.preventDefault();if(!token)return;const form=new FormData(e.target),payload=Object.fromEntries(form);payload.candidates=form.getAll("candidates").map(instance=>({instance}));payload.interval_seconds=Number(payload.interval_seconds);payload.optimize=form.has("optimize");try{await api("/v1/routes",token,payload);await refresh();}catch(err){notice(err.message);}});
function renderEntryGroups(nodes, groups) {
  const selectable = new Set(nodes.filter(node => node.online && node.entry_health).map(node => node.id));
  const select = $("entry-group-candidates"), selected = new Set([...select.selectedOptions].map(option => option.value));
  select.replaceChildren();
  for (const tunnel of tunnelInventory.filter(t => t.state === "active" && selectable.has(t.entry))) {
    const option = new Option(`${tunnel.entry} → ${tunnel.exit} · ${tunnel.id}`, tunnel.id);
    option.selected = selected.has(tunnel.id); select.append(option);
  }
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
      actionButton(actions, group.removing ? "Retry removal" : "Remove listeners", () => perform(`/v1/entry-groups/${encodeURIComponent(group.id)}/remove`, {}, `Remove the listeners on all entries of ${group.id}?`), true);
    }
  }
  if (!groups.length) emptyRow(table, 5, "No redundant entry groups.");
}
$("entry-group-form").addEventListener("submit", async event => {
  event.preventDefault(); if (!token) return;
  const form = new FormData(event.target), payload = Object.fromEntries(form), members = new Map();
  for (const id of form.getAll("candidates")) {
    const tunnel = tunnelInventory.find(t => t.id === id);
    if (!tunnel) continue;
    if (!members.has(tunnel.entry)) members.set(tunnel.entry, []);
    members.get(tunnel.entry).push({instance: id});
  }
  if (members.size < 2 || [...members.values()].some(candidates => candidates.length < 2)) { notice("Choose at least two verified tunnels on each of two or more entry nodes."); return; }
  delete payload.candidates;
  payload.members = [...members].map(([node, candidates]) => ({node, candidates}));
  payload.interval_seconds = Number(payload.interval_seconds); payload.optimize = form.has("optimize");
  try { await api("/v1/entry-groups", token, payload); await refresh(); } catch (err) { notice(err.message); }
});
$("enroll-form").addEventListener("submit",async e=>{e.preventDefault();if(!token)return;const current=generation;try{const enrolled=await api("/v1/nodes/enroll",token,Object.fromEntries(new FormData(e.target)));if(current!==generation)return;$("enrollment").textContent=`Node ${enrolled.id} · use this token in its agent configuration: ${enrolled.token}`;await refresh();}catch(err){if(current===generation)notice(err.message);}});

function updateMetricTargets(nodes) {
  const target = $("metric-target"), selected = target.value;
  target.replaceChildren(new Option("Select a tunnel instance", ""));
  for (const node of nodes) for (const instance of node.instances || []) {
    target.append(new Option(`${node.id} · ${instance.id} (${instance.engine})`, JSON.stringify([node.id, instance.id])));
  }
  if ([...target.options].some(option => option.value === selected)) target.value = selected;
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
  const canvas = $("traffic-chart"), width = Math.max(1, canvas.clientWidth), height = Math.max(1, canvas.clientHeight);
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.round(width * ratio); canvas.height = Math.round(height * ratio);
  const ctx = canvas.getContext("2d");
  ctx.scale(ratio, ratio);
  const last = samples.at(-1);
  const mbps = value => Number.isFinite(value) ? `${(value * 8 / 1e6).toFixed(2)} Mbps` : "—";
  $("metric-tx").textContent = `TX ${mbps(last?.tx_bytes_per_second)}`;
  $("metric-rx").textContent = `RX ${mbps(last?.rx_bytes_per_second)}`;
  $("metric-caption").textContent = samples.length ? `${samples.length} recent samples · last seen ${new Date(last.at).toLocaleTimeString()} · ${last.telemetry.healthy_pool}/${last.telemetry.total_pool} healthy lanes · ${last.telemetry.active_streams} streams` : "No recent telemetry for the selected instance.";
  const points = samples.map(sample => ({time: Date.parse(sample.at), tx: sample.tx_bytes_per_second, rx: sample.rx_bytes_per_second}));
  if (points.length < 2) return;
  const left = 64, top = 14, right = width - 15, bottom = height - 30;
  if (right <= left || bottom <= top) return;
  const first = points[0].time, end = points.at(-1).time;
  const peak = Math.max(125000, ...points.flatMap(point => [point.tx, point.rx]).filter(Number.isFinite));
  const x = time => left + (time - first) / Math.max(1, end - first) * (right - left);
  const y = rate => bottom - rate / peak * (bottom - top);
  ctx.font = "11px system-ui"; ctx.fillStyle = "#9fabb9"; ctx.strokeStyle = "#293641";
  for (let tick = 0; tick <= 4; tick++) {
    const rate = peak * tick / 4, line = y(rate);
    ctx.beginPath(); ctx.moveTo(left, line); ctx.lineTo(right, line); ctx.stroke();
    ctx.fillText(`${(rate * 8 / 1e6).toFixed(2)}`, 6, line + 3);
  }
  ctx.fillText("Mbps", 6, bottom + 18);
  ctx.fillText(new Date(first).toLocaleTimeString(), left, height - 8);
  const endLabel = new Date(end).toLocaleTimeString(); ctx.fillText(endLabel, right - ctx.measureText(endLabel).width, height - 8);
  for (const [key, color] of [["tx", "#76d9b1"], ["rx", "#79b8ff"]]) {
    ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.beginPath(); let previous = null;
    for (const point of points) {
      if (!Number.isFinite(point[key])) { previous = null; continue; }
      if (previous === null || point.time - previous > 120000) ctx.moveTo(x(point.time), y(point[key]));
      else ctx.lineTo(x(point.time), y(point[key]));
      previous = point.time;
    }
    ctx.stroke();
  }
}

$("metric-target").addEventListener("change", () => { drawMetrics([]); refreshMetrics(); });
window.addEventListener("resize", () => drawMetrics(metricSamples));
