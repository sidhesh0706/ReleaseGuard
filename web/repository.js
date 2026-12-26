"use strict";

const $ = (selector) => document.querySelector(selector);
const root = $("#repo-results");
const busyControls = "#demo-insecure, #demo-secure, #repo-form input, #repo-form select, #repo-form button";
let currentReport;
let currentRequest;
let selectedTab = "Contracts";
let busy = false;
let generation = 0;
const tabs = ["Contracts", "Findings", "Evidence", "Risk graph", "Dependencies", "Remediation", "Passport"];
const suffixes = new Set(["py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "sql", "json", "html", "css", "md", "yaml", "yml", "toml", "tf", "txt", "lock"]);
const excluded = new Set([".git", "node_modules", ".next", ".venv", "venv", "dist", "build", "__pycache__"]);

function el(tag, content, className) {
  const node = document.createElement(tag);
  if (content !== undefined) node.textContent = content;
  if (className) node.className = className;
  return node;
}
function button(label, action, className = "example") {
  const node = el("button", label, className);
  node.type = "button";
  node.addEventListener("click", action);
  return node;
}
function status(text, error = false) {
  $("#repo-error").hidden = !error;
  $("#repo-error").textContent = error ? text : "";
  $("#repo-status").textContent = error ? "" : text;
}
function setBusy(value) {
  busy = value;
  for (const control of document.querySelectorAll(busyControls)) control.disabled = value;
  $("#repo-form").setAttribute("aria-busy", String(value));
}
function invalidate(message = "Inputs changed. Run a new assessment.") {
  generation++;
  currentReport = currentRequest = undefined;
  const empty = el("div", undefined, "repo-empty panel");
  empty.append(el("h2", "No current assessment"), el("p", message));
  root.replaceChildren(empty);
}
async function api(path, payload) {
  const response = await fetch("/api/repository/" + path, {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload),
  });
  const data = await response.json();
  if (!response.ok || data.error) throw new Error(data.error || "Review failed.");
  return data;
}
async function review(request, message = "") {
  if (busy) return;
  invalidate("Analyzing source and applicable evidence...");
  const token = generation;
  setBusy(true);
  status("Inspecting source and verifying applicable evidence...");
  try {
    const report = await api("assess", request);
    if (token !== generation) return;
    currentRequest = request;
    currentReport = report;
    selectedTab = "Contracts";
    render();
    status(message || "Assessment complete. Revision " + report.revision.slice(0, 12));
  } catch (error) {
    if (token === generation) {
      invalidate("Assessment failed. Correct the input and run it again.");
      status(error.message, true);
    }
  } finally {
    setBusy(false);
  }
}

function eligible(path) {
  const parts = path.split("/");
  const name = parts.at(-1).toLowerCase();
  return path.length <= 240 && !parts.some((part) => !part || part.startsWith(".") || excluded.has(part.toLowerCase()))
    && !["credentials", "private_key", "id_rsa", "secrets"].some((part) => name.includes(part))
    && (/^[A-Za-z0-9_./@()\[\] +\-]+$/.test(path))
    && (suffixes.has(name.split(".").at(-1)) || ["dockerfile", "makefile"].includes(name));
}
async function readFolder(fileList) {
  const files = Object.create(null);
  let count = 0, skipped = 0, total = 0;
  for (const file of fileList) {
    const relative = file.webkitRelativePath.split("/").slice(1).join("/");
    if (!relative || !eligible(relative)) { skipped++; continue; }
    if (file.size > 300000 || count + 1 > 180 || total + file.size > 2000000) {
      throw new Error("Folder exceeds review limits (180 files, 300 KB per file, 2 MB total). Select a smaller source folder.");
    }
    if (Object.hasOwn(files, relative)) throw new Error("Duplicate source path.");
    try {
      const content = new TextDecoder("utf-8", {fatal: true}).decode(await file.arrayBuffer());
      if (content.includes("\u0000")) { skipped++; continue; }
      files[relative] = content;
      total += file.size;
      count++;
    } catch { skipped++; }
  }
  return {files, count, skipped};
}
function selection(input, target) {
  const entries = [...input.files];
  const eligibleCount = entries.filter(file => eligible(file.webkitRelativePath.split("/").slice(1).join("/"))).length;
  const folder = entries[0]?.webkitRelativePath.split("/")[0];
  $(target).textContent = entries.length ? folder + " · " + eligibleCount + " candidate text files · " + (entries.length - eligibleCount) + " excluded" : "No folder selected";
}
$("#repo-files").addEventListener("change", () => selection($("#repo-files"), "#source-selection"));
$("#repo-baseline").addEventListener("change", () => selection($("#repo-baseline"), "#baseline-selection"));
$("#repo-form").addEventListener("input", () => {
  if (currentReport) invalidate();
  status("Inputs ready for assessment.");
});
$("#repo-form").addEventListener("change", () => {
  if (currentReport) invalidate();
});
$("#repo-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (busy) return;
  invalidate("Reading selected source folders...");
  setBusy(true);
  status("Reading selected source folders...");
  let request, message;
  try {
    const source = await readFolder($("#repo-files").files);
    const baseline = await readFolder($("#repo-baseline").files);
    if (!source.count) {
      $("#repo-files").setAttribute("aria-invalid", "true");
      throw new Error("Select a folder containing supported UTF-8 source files.");
    }
    $("#repo-files").removeAttribute("aria-invalid");
    request = {files: source.files, baseline: baseline.files, policy: $("#repo-policy").value,
      repository: $("#repo-label").value.trim() || "local-source-snapshot",
      commit: $("#repo-commit").value.trim() || null, reports: {},
      scope: {current_count: source.count, baseline_count: baseline.count,
        current_excluded: source.skipped, baseline_excluded: baseline.skipped}};
    const contractFile = $("#repo-contracts").files[0];
    if (contractFile) {
      if (contractFile.size > 100000) throw new Error("Security contract JSON exceeds 100 KB.");
      request.contracts = JSON.parse(await contractFile.text());
    }
    message = source.count + " current files assessed · " + (source.skipped + baseline.skipped) + " excluded";
  } catch (error) {
    status(error.message, true);
  } finally {
    setBusy(false);
  }
  if (!request || $("#repo-error").hidden === false) {
    invalidate("No assessment available. Correct the source selection or evidence and retry.");
    if ($("#repo-files").getAttribute("aria-invalid") === "true") $("#repo-files").focus();
    return;
  }
  if (request) await review(request, message);
});
$("#demo-insecure").addEventListener("click", () => review({demo: "insecure"}));
$("#demo-secure").addEventListener("click", () => review({demo: "secure"}));
$("#demo-request-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = event.currentTarget.querySelector("button");
  const result = $("#demo-response");
  const resource = $("#demo-resource").value;
  submit.disabled = true;
  try {
    const response = await api("demo-request", {demo: $("#demo-variant").value,
      actor: $("#demo-actor").value || null, path: resource === "admin" ? "/api/admin" : "/api/documents",
      document: resource === "admin" ? "doc-a" : resource});
    result.textContent = "HTTP " + response.status + " · " + JSON.stringify(response.payload);
  } catch (error) {
    result.textContent = error.message;
  } finally { submit.disabled = false; }
});

function tone(value) {
  return "tone-" + String(value).toLowerCase().replaceAll(" ", "-");
}
function metric(label, value, description, color = "", percent = null, meterClass = "") {
  const row = el("div", undefined, "repo-metric");
  row.append(el("p", label, "panel-kicker"), el("strong", value, color), el("small", description));
  if (percent !== null) {
    const meter = el("div", undefined, "metric-meter " + meterClass);
    meter.setAttribute("aria-hidden", "true");
    const fill = el("span"); fill.style.width = Math.max(0, Math.min(100, percent)) + "%";
    meter.append(fill); row.append(meter);
  }
  return row;
}
function item(title, mark, details, provenance, color = "") {
  const container = el("article", undefined, "repo-row");
  const heading = el("div", undefined, "repo-row-head");
  heading.append(el("strong", title), el("span", mark, "repo-tag " + color));
  container.append(heading);
  if (details) container.append(el("p", details));
  if (provenance) container.append(el("p", provenance, "location"));
  return container;
}
function list(view, rows, builder, empty) {
  const wrapper = el("div", undefined, "repo-list");
  if (!rows.length) wrapper.append(el("p", empty));
  for (const row of rows) wrapper.append(builder(row));
  view.append(wrapper);
}
function intro(view, title, text) {
  view.append(el("h2", title), el("p", text));
}
function render() {
  const r = currentReport;
  if (!r) return;
  const identity = el("div", undefined, "repo-report-identity");
  identity.append(el("span", r.repository, "report-name"), el("span", r.demo ? "Synthetic fixture / " + r.demo : "Imported snapshot · not independently verified", "report-mode"));
  const head = el("div", undefined, "repo-result-head");
  head.append(metric("Release recommendation", r.decision,
    r.blockers.length + " blocking findings · " + r.missing_mandatory.length + " mandatory checks unresolved", tone(r.decision)),
    metric("Observed risk", r.risk + " / 100", "Weighted observed findings · not probability", "", r.risk, "risk"),
    metric("Applicable evidence", r.completeness.percent == null ? "-" : r.completeness.percent + "%",
      r.completeness.satisfied + " of " + r.completeness.applicable + " checks passed or provided", "", r.completeness.percent));
  const meta = el("div", undefined, "repo-meta");
  meta.append(el("span", r.policy_name), el("span", "Source " + r.revision.slice(0, 16)),
    el("span", r.changes.added + " added · " + r.changes.changed + " changed · " + r.changes.removed + " removed"),
    el("span", r.demo ? "Controlled synthetic fixture" : "Imported source snapshot"));
  const nav = el("div", undefined, "repo-tabs");
  nav.setAttribute("aria-label", "Assessment views");
  const view = el("section", undefined, "repo-view panel");
  for (const name of tabs) {
    const tab = button(name, () => {
      selectedTab = name;
      render();
      const next = [...root.querySelectorAll(".repo-tab")].find((candidate) => candidate.textContent === name);
      if (next) next.focus();
    }, "repo-tab");
    tab.setAttribute("aria-pressed", String(name === selectedTab));
    nav.append(tab);
  }
  const views = {Contracts: contracts, Findings: findings, Evidence: evidence,
    "Risk graph": graph, Dependencies: dependencies, Remediation: remediation, Passport: passport};
  views[selectedTab](view, r);
  root.replaceChildren(identity, head, meta);
  if (!r.demo) {
    const scope = r.scope;
    root.append(el("p", scope.declared
      ? scope.current_excluded + " current / " + scope.baseline_excluded + " baseline entries excluded. Independent repository and runtime verification are not established."
      : "Source enumeration unknown. This is a bounded assessment, not proof of full repository coverage.", "scope-notice"));
  }
  root.append(nav, view);
}
function contracts(view, r) {
  intro(view, "Security contracts", "Each requirement is backed by executed synthetic assertions or marked unverified for imported code. Source hints alone cannot establish authorization.");
  const summary = el("div", undefined, "contract-summary");
  for (const state of ["Passed", "Failed", "Unverified", "Unsupported"]) {
    const count = r.contracts.filter(row => row.status === state).length;
    if (count) summary.append(el("span", count + " " + state, tone(state)));
  }
  if (r.contracts.length) view.append(summary);
  list(view, r.contracts, (row) => {
    const card = item(row.requirement + " · " + row.route, row.status,
      row.evidence, row.file + (row.line ? ":" + row.line : "") + " · " + row.origin, tone(row.status));
    for (const test of row.tests || []) {
      const probe = el("div", undefined, "repo-probe");
      probe.append(el("span", test.name), el("span", "Expected " + test.expected + " / observed " + test.actual,
        tone(test.passed ? "Passed" : "Failed")));
      card.append(probe);
    }
    return card;
  }, "No supported endpoint contracts were inferred. Check the evidence view for applicable verification gaps.");
  if (r.database.length) {
    view.append(el("h3", "Supabase database policy candidates"));
    list(view, r.database, (row) => item(row.table, "Unverified",
      row.rls + " · " + row.policies + " policy statements observed", row.file + ":" + row.line, "tone-unverified"), "");
  }
}
function findings(view, r) {
  intro(view, "Findings and evidence", "Observed risks are tied to a source location or imported evidence. Review candidate findings before claiming a confirmed vulnerability.");
  list(view, r.findings, (row) => item(row.title, row.severity.toUpperCase(),
    row.action, row.file + (row.line ? ":" + row.line : "") + " · " + row.provenance + " · source " + row.source_revision.slice(0, 12),
    row.blocker ? "tone-hold" : row.severity === "high" ? "tone-canary" : ""), "No observed findings within this review scope.");
}
function evidence(view, r) {
  intro(view, "Evidence completeness", "Applicable checks determine completeness. Mandatory missing, failed or unsupported evidence blocks promotion.");
  list(view, r.evidence, (row) => item(row.requirement, row.status, row.evidence,
    (row.mandatory ? "Mandatory" : "Optional") + " · " + row.provenance, tone(row.status)), "No evidence.");
  if (r.demo) return;
  view.append(el("h3", "Attach revision-bound evidence"));
  const form = el("form", undefined, "repo-evidence-form");
  form.noValidate = true;
  const kind = el("select");
  for (const [value, label] of [["npm_audit", "npm audit JSON"], ["network_flows", "Network metadata CSV"], ["coverage", "Coverage report"]]) {
    const option = el("option", label);
    option.value = value;
    kind.append(option);
  }
  const file = el("input"); file.type = "file"; file.required = true;
  const date = el("input"); date.type = "datetime-local"; date.required = true;
  for (const [label, control] of [["Evidence type", kind], ["Report file", file], ["Actual collection time", date]]) {
    const field = el("label", label, "repo-field");
    field.append(control); form.append(field);
  }
  const submit = el("button", "Attach and reassess", "primary repo-action"); submit.type = "submit";
  form.append(submit);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;
    const prior = currentRequest;
    try {
      if (!file.files[0] || file.files[0].size > 750000) throw new Error("Select a report smaller than 750 KB.");
      if (!date.value) throw new Error("Enter the actual report collection time.");
      submit.disabled = true;
      const source = await file.files[0].text();
      if (currentReport !== r) return;
      const request = {...prior, reports: {...prior.reports,
        [kind.value]: {text: source, collected_at: new Date(date.value).toISOString(), revision: r.revision}}};
      await review(request, "Evidence attached and source reassessed.");
    } catch (error) {
      if (currentReport === r) status(error.message, true);
    } finally { submit.disabled = false; }
  });
  view.append(form);
}
function graph(view, r) {
  intro(view, "Release risk graph", "Explore evidence, contracts, findings and deployment gates through their typed relationships.");
  const graph = r.graph;
  const byId = new Map(graph.nodes.map((node) => [node.id, node]));
  const picker = el("div", undefined, "graph-picker");
  const select = el("select", undefined, "graph-filter"); select.setAttribute("aria-label", "Focus entity");
  const filter = el("select", undefined, "graph-filter"); filter.setAttribute("aria-label", "Filter entity type");
  const all = el("option", "All entity types"); all.value = ""; filter.append(all);
  for (const kind of [...new Set(graph.nodes.map((node) => node.kind))].sort()) {
    const option = el("option", kind); option.value = kind; filter.append(option);
  }
  const lanes = el("div", undefined, "graph-layout");
  const canvas = el("div", undefined, "graph-canvas");
  canvas.append(lanes);
  const trace = el("div", undefined, "graph-trace");
  canvas.append(trace);
  function pathToGate(id) {
    const queue = [[id]], visited = new Set([id]);
    for (let i = 0; i < queue.length; i++) {
      const path = queue[i], last = path.at(-1);
      if (last === "release") return path;
      for (const edge of graph.edges.filter(edge => edge.source === last)) {
        if (!visited.has(edge.target)) { visited.add(edge.target); queue.push([...path, edge.target]); }
      }
    }
    return [];
  }
  function focus(id) {
    if (!byId.has(id)) return;
    if (![...select.options].some((option) => option.value === id)) {
      filter.value = ""; populate();
    }
    select.value = id;
    const node = byId.get(id);
    const incoming = el("div", undefined, "graph-lane"), outgoing = el("div", undefined, "graph-lane");
    const center = el("div", undefined, "graph-lane");
    incoming.append(el("small", "Incoming evidence"));
    outgoing.append(el("small", "Outgoing relationships"));
    center.append(el("small", "Selected entity"));
    const focal = el("div", undefined, "graph-focus");
    focal.append(el("span", node.kind.toUpperCase(), "graph-relation"), el("strong", node.label), el("p", node.detail));
    center.append(focal);
    for (const [direction, lane] of [["incoming", incoming], ["outgoing", outgoing]]) {
      const matches = graph.edges.filter((edge) => direction === "incoming" ? edge.target === id : edge.source === id);
      if (!matches.length) lane.append(el("p", "No relationships", "graph-relation"));
      for (const edge of matches.slice(0, 35)) {
        const related = byId.get(direction === "incoming" ? edge.source : edge.target);
        if (!related) continue;
        const card = button("", () => { focus(related.id); select.focus(); }, "graph-node");
        card.append(el("small", related.kind), el("strong", related.label));
        lane.append(card, el("span", edge.relation + " · " + edge.confidence + " · " + edge.evidence +
          (edge.source_revision !== r.revision ? " · baseline " + edge.source_revision.slice(0, 12) : ""), "graph-relation"));
      }
      if (matches.length > 35) lane.append(el("p", "Showing 35 of " + matches.length + " relationships.", "graph-relation"));
    }
    lanes.replaceChildren(incoming, center, outgoing);
    const route = pathToGate(id);
    trace.textContent = route.length > 1 ? "Directed path to release gate: " + route.map(key => byId.get(key).label).join(" → ")
      : id === "release" ? "Release gate receives the evidence and policy relationships shown above."
      : "No directed path to the release gate in the recorded graph.";
  }
  function populate() {
    select.replaceChildren();
    for (const node of graph.nodes.filter((node) => !filter.value || node.kind === filter.value)) {
      const option = el("option", node.label); option.value = node.id; select.append(option);
    }
  }
  filter.addEventListener("change", () => { populate(); focus(select.value); });
  select.addEventListener("change", () => focus(select.value));
  picker.append(filter, select);
  view.append(el("p", graph.nodes.length + " entities · " + graph.edges.length + " typed relationships · revision " + r.revision.slice(0, 12), "graph-summary"), picker, canvas);
  populate(); focus("release");
}
function dependencies(view, r) {
  intro(view, "Dependency intelligence", "Resolved npm lockfile instances, shared dependency paths and candidate privacy flows.");
  list(view, r.dependencies, (row) => {
    const card = item(row.file, row.reachable + " reachable", row.unresolved_edges + " unresolved edges · " + row.removed.length + " removed instances");
    for (const shared of row.shared_instances) {
      card.append(el("h3", shared.package + " " + (shared.version || "")));
      for (const path of shared.paths) card.append(el("p", path.join(" → "), "location"));
    }
    for (const change of row.changes?.changes || []) {
      card.append(el("p", change.kind + " · " + change.change + " · " + change.name + " " + (change.version || ""), "location"));
    }
    return card;
  }, "No supported npm lockfiles in this source snapshot.");
  view.append(el("h3", "Candidate privacy flows"));
  list(view, r.privacy_routes, (row) => item(row.chain.join(" → "), "Candidate",
    "Potential sensitive-data sink " + row.sink, row.file + ":" + row.line, "tone-unverified"), "No candidate dependency privacy route detected.");
}
function remediation(view, r) {
  intro(view, "Remediation simulator", "Select proposed corrective actions to explore a hypothetical release outcome. The actual recommendation above stays bound to verified evidence.");
  const checks = [];
  list(view, r.remediation, (action) => {
    const card = el("div", undefined, "repo-row");
    const label = el("label", undefined, "sim-select");
    const check = el("input"); check.type = "checkbox"; check.value = action.id; checks.push(check);
    label.append(check, el("strong", action.title)); card.append(label);
    card.append(el("p", action.findings.length + " finding(s) · " + action.requirements.length + " evidence requirement(s)"));
    return card;
  }, "No prioritized corrective actions in this review.");
  const outcome = el("div", undefined, "sim-result"); outcome.hidden = true;
  for (const check of checks) check.addEventListener("change", () => { outcome.hidden = true; });
  const run = button("Simulate selected actions", async () => {
    const request = currentRequest;
    run.disabled = true;
    checks.forEach(check => { check.disabled = true; });
    outcome.hidden = true;
    try {
      const result = await api("simulate", {review: request, actions: checks.filter((check) => check.checked).map((check) => check.value)});
      if (currentReport !== r || !outcome.isConnected) return;
      outcome.replaceChildren(el("strong", result.hypothetical_decision + " · hypothetical", tone(result.hypothetical_decision)),
        el("p", "Observed " + result.current_risk + " → hypothetical " + result.hypothetical_risk + " / 100. Actual recommendation remains " + result.current_decision + "."),
        el("p", result.remaining_blockers + " remaining mandatory failures or blockers."));
      outcome.hidden = false;
    } catch (error) { if (currentReport === r) status(error.message, true); }
    finally { run.disabled = false; checks.forEach(check => { check.disabled = false; }); }
  }, "primary repo-action");
  run.disabled = !checks.length;
  view.append(el("div", undefined, "repo-action-bar"), outcome);
  view.querySelector(".repo-action-bar").append(run);
}
function download(value, filename) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], {type: "application/json"}));
  const link = el("a"); link.href = url; link.download = filename;
  document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(url);
}
function passport(view, r) {
  intro(view, "Release Passport", "An unsigned, revision-bound advisory. Verify the digest, matching assessment and freshness against the currently supplied source.");
  const grid = el("div", undefined, "passport-grid");
  const banner = el("div", undefined, "passport-banner");
  const verdict = el("div");
  verdict.append(el("small", "Actual release recommendation"), el("strong", r.decision, tone(r.decision)));
  banner.append(verdict, el("span", "Unsigned · revision bound", "repo-tag"));
  const values = {"Source digest": r.revision, "Manifest digest": r.passport.payload.source_manifest_digest,
    "Passport digest": r.passport.digest, "Policy version": r.passport.payload.policy_version,
    "Scope digest": r.passport.payload.scope_digest,
    "Expires": r.passport.payload.expires_at, "Artifact scope": r.passport.payload.artifact_scope};
  if (r.passport.payload.build_manifest_digest) values["Build manifest"] = r.passport.payload.build_manifest_digest;
  for (const [label, value] of Object.entries(values)) {
    const cell = el("div"); cell.append(el("span", label), el("strong", value)); grid.append(cell);
  }
  const bar = el("div", undefined, "repo-action-bar");
  const outcome = el("div", undefined, "sim-result"); outcome.hidden = true;
  const file = el("input"); file.type = "file"; file.accept = ".json"; file.setAttribute("aria-label", "Optional previously exported passport");
  file.addEventListener("change", () => { outcome.hidden = true; });
  const verify = button("Verify passport", async () => {
    const request = currentRequest;
    verify.disabled = true;
    file.disabled = true;
    outcome.hidden = true;
    try {
      if (file.files[0]?.size > 1000000) throw new Error("Passport file exceeds size limit.");
      const supplied = file.files[0] ? JSON.parse(await file.files[0].text()) : r.passport;
      if (currentReport !== r) return;
      const result = await api("verify", {review: request, passport: supplied});
      if (currentReport !== r || !outcome.isConnected) return;
      outcome.replaceChildren(el("strong", result.valid ? "Passport matches" : "Passport invalid", tone(result.valid ? "Passed" : "Failed")),
        el("p", "Integrity " + (result.integrity ? "matches" : "failed") + " · revision and evidence " +
          (result.revision_and_assessment_match ? "match" : "mismatch") + " · freshness " + (result.fresh ? "valid" : "expired or invalid")));
      outcome.hidden = false;
    } catch (error) { if (currentReport === r) status(error.message, true); } finally { verify.disabled = false; file.disabled = false; }
  });
  bar.append(button("Download passport", () => download(r.passport, "release-passport.json"), "primary repo-action"), verify, file);
  view.append(banner, grid, bar, outcome);
}
