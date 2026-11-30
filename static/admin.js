// Administration page: servers, source branches, and output locations.
//
// Everything here is administrative and the server enforces that independently
// — this page only ever asks. It reloads the whole overview after each change
// rather than patching rows, because the relationships on show (which folder's
// locations cover which expressions, what a delete would take with it) are
// derived from each other and a partial update is how they drift apart.

let overview = null;

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("server-form").addEventListener("submit", addServer);
  document.getElementById("source-form").addEventListener("submit", addSourceBranch);
  document.getElementById("identity-form").addEventListener("submit", addIdentityBranch);
  document.getElementById("output-form").addEventListener("submit", addOutputBranch);
  document.getElementById("preview-btn").addEventListener("click", runPreview);
  loadOverview();
});

function status(message, kind) {
  const el = document.getElementById("admin-status");
  el.hidden = !message;
  el.textContent = message || "";
  el.className = `admin-status admin-status-${kind || "info"}`;
  if (message) el.scrollIntoView({ block: "nearest" });
}

async function api(method, url, body) {
  const init = { method, headers: { "Content-Type": "application/json" } };
  if (body !== undefined) init.body = JSON.stringify(body);
  const res = await fetch(url, init);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Failed (${res.status})`);
  return data;
}

async function loadOverview() {
  try {
    overview = await api("GET", "/api/admin/overview");
    renderServers();
    renderSources();
    renderIdentities();
    renderOutputs();
    fillServerSelects();
    fillFolderSelect();
  } catch (err) {
    status(err.message, "error");
  }
}

function el(tag, cls, html) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (html !== undefined) node.innerHTML = html;
  return node;
}

// Safe in text and in quoted attribute values alike — see escapeHtml in app.js,
// which this matches.
const HTML_ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

function esc(str) {
  return String(str ?? "").replace(/[&<>"']/g, ch => HTML_ESCAPES[ch]);
}

// --- servers ----------------------------------------------------------------

function renderServers() {
  const list = document.getElementById("server-list");
  list.innerHTML = "";
  if (!overview.servers.length) {
    list.appendChild(el("p", "muted", "No servers registered yet."));
    return;
  }
  overview.servers.forEach(s => {
    const row = el("div", "admin-row");
    const secret = s.bind_password_env
      ? `<span class="admin-tag ${s.bind_password_env_set ? "tag-ok" : "tag-warn"}">` +
        `${esc(s.bind_password_env)}${s.bind_password_env_set ? "" : " not set"}</span>`
      : '<span class="admin-tag">anonymous bind</span>';
    row.appendChild(el("div", "admin-row-main",
      `<span class="admin-name">${esc(s.name)}</span>` +
      `<span class="admin-detail">${esc(s.uri)}</span>` +
      `<span class="admin-detail">${s.bind_dn ? esc(s.bind_dn) : "no bind DN"}</span>`));
    row.appendChild(el("div", "admin-row-side",
      (s.start_tls ? '<span class="admin-tag">StartTLS</span>' : "") + secret));

    const remove = el("button", "admin-danger", "remove");
    remove.addEventListener("click", () => deleteServer(s));
    row.appendChild(remove);
    list.appendChild(row);
  });
}

// form.elements.namedItem(...) rather than form.foo: HTMLFormElement has its
// own `name`, `action` and `method` properties, so a field called "name" is
// reached through a shadowed lookup that is easy to break.
function field(form, name) {
  return form.elements.namedItem(name);
}

async function addServer(e) {
  e.preventDefault();
  const f = e.target;
  // Read everything before reset() empties the form — otherwise the success
  // message ends up quoting a blank name.
  const values = {
    name: field(f, "name").value.trim(),
    uri: field(f, "uri").value.trim(),
    bind_dn: field(f, "bind_dn").value.trim(),
    bind_password_env: field(f, "bind_password_env").value.trim(),
    start_tls: field(f, "start_tls").checked,
  };
  try {
    await api("POST", "/api/admin/servers", values);
    f.reset();
    f.closest("details").open = false;
    status(`Added server “${values.name}”.`, "ok");
    loadOverview();
  } catch (err) {
    status(err.message, "error");
  }
}

async function deleteServer(server) {
  try {
    await api("DELETE", `/api/admin/servers/${server.id}`);
    status(`Removed server “${server.name}”.`, "ok");
    loadOverview();
  } catch (err) {
    // The server refuses while branches remain; ask before forcing, and say
    // exactly what would go with it.
    if (!/still holds/.test(err.message)) return status(err.message, "error");
    if (!confirm(`${err.message}\n\nDelete the server and everything in it anyway?`)) return;
    try {
      await api("DELETE", `/api/admin/servers/${server.id}?force=1`);
      status(`Removed server “${server.name}” and its branches.`, "ok");
      loadOverview();
    } catch (err2) {
      status(err2.message, "error");
    }
  }
}

// --- source branches --------------------------------------------------------

function renderSources() {
  const list = document.getElementById("source-list");
  list.innerHTML = "";
  if (!overview.sources.length) {
    list.appendChild(el("p", "muted", "No source branches yet — expressions have nothing to read."));
    return;
  }
  overview.sources.forEach(b => {
    const block = el("div", "admin-block");
    const row = el("div", "admin-row");
    row.appendChild(el("div", "admin-row-main",
      `<span class="admin-name">${esc(b.label)}</span>` +
      `<span class="admin-detail">${esc(b.base_dn)}</span>` +
      `<span class="admin-detail">on ${esc(b.server_name)}</span>`));
    const remove = el("button", "admin-danger", "remove");
    remove.addEventListener("click", () => deleteSourceBranch(b));
    row.appendChild(remove);
    block.appendChild(row);

    const grants = el("div", "admin-grants");
    grants.appendChild(el("p", "admin-sub", "Groups that may read this branch"));
    if (!b.grants.length) {
      grants.appendChild(el("p", "admin-empty",
        "Nobody yet — only administrators can see these groups."));
    }
    b.grants.forEach(g => {
      const gr = el("div", "admin-grant-row",
        `<span title="${esc(g.group_dn)}">${esc(g.group_name)}</span>` +
        `<span class="admin-detail">${g.scope_dn ? esc(g.scope_dn) : "whole branch"}</span>`);
      const rm = el("button", "admin-danger", "✕");
      rm.title = `Revoke ${g.group_name}`;
      rm.addEventListener("click", () => revokeSourceGrant(g));
      gr.appendChild(rm);
      grants.appendChild(gr);
    });

    const form = el("form", "admin-grant-form",
      '<input name="group_dn" placeholder="cn=team,ou=groups,dc=example,dc=com" required>' +
      `<input name="scope_dn" placeholder="optional sub-DN, defaults to the whole branch">` +
      '<button class="btn btn-small" type="submit">Grant read</button>');
    form.addEventListener("submit", ev => grantSourceRead(ev, b.id));
    grants.appendChild(form);

    block.appendChild(grants);
    list.appendChild(block);
  });
}

async function grantSourceRead(e, branchId) {
  e.preventDefault();
  const f = e.target;
  try {
    await api("POST", "/api/permissions", {
      group_dn: field(f, "group_dn").value.trim(),
      source_branch_id: branchId,
      source_scope_dn: field(f, "scope_dn").value.trim() || null,
    });
    f.reset();
    status("Granted read access.", "ok");
    loadOverview();
  } catch (err) {
    status(err.message, "error");
  }
}

async function revokeSourceGrant(grant) {
  try {
    await api("DELETE", `/api/permissions/${grant.id}`);
    status(`Revoked ${grant.group_name}.`, "ok");
    loadOverview();
  } catch (err) {
    status(err.message, "error");
  }
}

// --- identity branches ------------------------------------------------------
//
// Where people are looked up when they sign in. The resolvers above the list
// are configuration, not data, so they are shown and not editable: how somebody
// becomes a DN is a deployment decision, and an application that could rewrite
// the rules about who may sign in to it would be a strange thing.

function renderIdentities() {
  renderResolvers();

  const list = document.getElementById("identity-list");
  list.innerHTML = "";

  const fallback = overview.identity_fallback;
  if (fallback) {
    list.appendChild(el("p", "admin-empty",
      "No identity branch is enabled, so sign-in falls back to the directory " +
      "configured in the environment" +
      (fallback.base_dn ? ` (${esc(fallback.base_dn)})` : "") +
      (fallback.mock ? " — the mock directory, in this case." : ".")));
  }

  overview.identities.forEach(b => {
    const row = el("div", "admin-row");
    row.appendChild(el("div", "admin-row-main",
      `<span class="admin-name">${esc(b.label)}</span>` +
      `<span class="admin-detail">${esc(b.base_dn)}</span>` +
      `<span class="admin-detail">on ${esc(b.server_name)}</span>` +
      `<span class="admin-detail">${esc(b.user_filter)}</span>`));

    const side = el("div", "admin-row-side",
      b.enabled ? '<span class="admin-tag tag-ok">consulted</span>'
                : '<span class="admin-tag tag-warn">not consulted</span>');
    row.appendChild(side);

    const check = el("button", "admin-link", "who does this find?");
    check.title = "Ask the directory how many people this branch matches";
    check.addEventListener("click", () => checkIdentityBranch(b));
    row.appendChild(check);

    const toggle = el("button", "admin-link", b.enabled ? "disable" : "enable");
    toggle.title = b.enabled
      ? "Stop consulting this branch, without forgetting it"
      : "Consult this branch again when somebody signs in";
    toggle.addEventListener("click", () => setIdentityEnabled(b, !b.enabled));
    row.appendChild(toggle);

    const remove = el("button", "admin-danger", "remove");
    remove.addEventListener("click", () => deleteIdentityBranch(b));
    row.appendChild(remove);

    list.appendChild(row);
  });
}

function renderResolvers() {
  const box = document.getElementById("identity-resolvers");
  box.innerHTML = "";
  const specs = overview.identity_resolvers || [];
  box.appendChild(el("p", "admin-sub",
    specs.length > 1
      ? "A provider identity is matched to a directory entry by these, in order"
      : "A provider identity is matched to a directory entry by"));
  specs.forEach((spec, i) => {
    const row = el("div", "admin-grant-row resolver-row",
      `<span class="resolver-order">${i + 1}</span>` +
      `<span class="admin-name">${esc(spec.strategy)}</span>` +
      `<span class="admin-detail">${esc(spec.detail)}</span>`);
    if (spec.strategy === "misconfigured") row.classList.add("resolver-bad");
    box.appendChild(row);
  });

  const remote = overview.remote_user;
  if (remote) {
    box.appendChild(el("p", "admin-sub",
      (remote.header
        ? "When a trusted proxy sends the signed-in user, it is matched by"
        : "When the web server in front sets REMOTE_USER, it is matched by") +
      (remote.resolvers.length > 1 ? " these, in order" : "")));
    if (remote.header) {
      box.appendChild(el("div", "admin-grant-row resolver-row",
        `<span class="resolver-order">⋯</span>` +
        `<span class="admin-name">header</span>` +
        `<span class="admin-detail">${esc(remote.header)}, believed only from ` +
        `${esc(remote.trusted_proxies.join(", "))}</span>`));
    }
    if (remote.pattern) {
      box.appendChild(el("div", "admin-grant-row resolver-row",
        `<span class="resolver-order">⋯</span>` +
        `<span class="admin-name">pattern</span>` +
        `<span class="admin-detail">${esc(remote.pattern)}</span>`));
    }
    remote.resolvers.forEach((spec, i) => {
      const row = el("div", "admin-grant-row resolver-row",
        `<span class="resolver-order">${i + 1}</span>` +
        `<span class="admin-name">${esc(spec.strategy)}</span>` +
        `<span class="admin-detail">${esc(spec.detail)}</span>`);
      if (spec.strategy === "misconfigured") row.classList.add("resolver-bad");
      box.appendChild(row);
    });
  }

  box.appendChild(el("p", "hint",
    "Set in this deployment's configuration, not here."));
}

async function addIdentityBranch(e) {
  e.preventDefault();
  const f = e.target;
  const values = {
    server_id: Number(field(f, "server_id").value),
    label: field(f, "label").value.trim(),
    base_dn: field(f, "base_dn").value.trim(),
    user_filter: field(f, "user_filter").value.trim() || null,
  };
  try {
    await api("POST", "/api/admin/identity-branches", values);
    f.reset();
    f.closest("details").open = false;
    status(`Added identity branch “${values.label}”.`, "ok");
    loadOverview();
  } catch (err) {
    status(err.message, "error");
  }
}

async function setIdentityEnabled(branch, enabled) {
  try {
    await api("PUT", `/api/admin/identity-branches/${branch.id}`, { enabled });
    status(`${enabled ? "Consulting" : "No longer consulting"} “${branch.label}”.`, "ok");
    loadOverview();
  } catch (err) {
    status(err.message, "error");
  }
}

async function deleteIdentityBranch(branch) {
  if (!confirm(`Stop looking users up in “${branch.label}”?\n\n` +
               "Anyone who can only be found there will no longer be able to sign in.")) return;
  try {
    await api("DELETE", `/api/admin/identity-branches/${branch.id}`);
    status(`Removed identity branch “${branch.label}”.`, "ok");
    loadOverview();
  } catch (err) {
    status(err.message, "error");
  }
}

async function checkIdentityBranch(branch) {
  try {
    const res = await api("GET", `/api/admin/identity-branches/${branch.id}/users`);
    const names = res.users.map(u => u.name || u.dn).slice(0, 5).join(", ");
    status(res.count
      ? `“${branch.label}” finds ${res.count} ${res.count === 1 ? "person" : "people"}` +
        (names ? `: ${names}${res.count > 5 ? ", …" : ""}` : "")
      : `“${branch.label}” finds nobody — check the base DN and the filter.`,
      res.count ? "ok" : "error");
  } catch (err) {
    status(err.message, "error");
  }
}

// --- output locations -------------------------------------------------------
//
// Shown as the publication plan: one block per folder that has locations,
// naming what it covers. That is the answer to "which published sets are stored
// where", which is the question this section exists for.

function renderOutputs() {
  const list = document.getElementById("output-list");
  list.innerHTML = "";

  if (!overview.publications.length) {
    list.appendChild(el("p", "muted",
      "Nothing is published yet — saved expressions exist only in this application " +
      "until a folder is given somewhere to write to."));
  }

  overview.publications.forEach(pub => {
    const block = el("div", "admin-block");
    const where = [setTreeLabel(), ...pub.path].join(" / ");
    const covers = `${pub.expression_count} expression${pub.expression_count === 1 ? "" : "s"}` +
                   (pub.folder_count ? ` in ${pub.folder_count} sub-folder${pub.folder_count === 1 ? "" : "s"}` : "");
    const row = el("div", "admin-row");
    row.appendChild(el("div", "admin-row-main",
      `<span class="admin-name">${esc(where)}</span>` +
      `<span class="admin-detail">publishes ${esc(covers)}</span>`));
    block.appendChild(row);

    const locs = el("div", "admin-mirrors");
    locs.appendChild(el("p", "admin-sub",
      `Written to ${pub.locations.length} location${pub.locations.length === 1 ? "" : "s"}`));
    pub.locations.forEach(loc => {
      const lr = el("div", "admin-grant-row",
        `<span>${esc(loc.label)}</span>` +
        `<span class="admin-detail">${esc(loc.base_dn)} on ${esc(loc.server_name)}</span>`);

      // Which identity writes here, and whether its password is available \u2014 a
      // missing one is a misconfiguration worth seeing now rather than when a
      // publish fails. An anonymous bind has no password to be missing, so it
      // gets a plain statement rather than a warning.
      const via = loc.writes_as_identity === "server" ? " (server)" : "";
      let tone = "", note = "", why = "";
      if (!loc.writes_as) {
        note = `writes anonymously${via}`;
        why = "No bind DN, so no password is needed";
      } else if (loc.bind_password_env_set) {
        tone = "tag-ok";
        note = `writes as ${loc.writes_as}${via}`;
        why = `Password from ${loc.bind_password_env}`;
      } else {
        tone = "tag-warn";
        note = `writes as ${loc.writes_as}${via} \u2014 ` +
               (loc.bind_password_env ? "password not set" : "no password named");
        why = loc.bind_password_env
          ? `${loc.bind_password_env} is not set in the server's environment`
          : "No password environment variable named for this identity";
      }
      const tag = el("span", `admin-tag ${tone}`, esc(note));
      tag.title = why;
      lr.appendChild(tag);

      if (loc.delegated_children.length) {
        const sub = el("span", "admin-tag",
          `${loc.delegated_children.length} sub-delegated`);
        sub.title = "Nested locations, reconciled by their own passes:\n" +
          loc.delegated_children.map(c => `${c.label} \u2014 ${c.base_dn}`).join("\n");
        lr.appendChild(sub);
      }

      const rm = el("button", "admin-danger", "\u2715");
      rm.title = `Stop publishing to ${loc.label}`;
      rm.addEventListener("click", () => deleteOutputLocation(loc));
      lr.appendChild(rm);
      locs.appendChild(lr);
      locs.appendChild(scheduleRow(loc));
      locs.appendChild(runStatusRow(loc));
    });
    block.appendChild(locs);
    list.appendChild(block);
  });

  renderUnpublished();
}

function setTreeLabel() {
  return "Published sets";
}

function renderUnpublished() {
  const box = document.getElementById("unpublished");
  const items = overview.unpublished || [];
  box.hidden = items.length === 0;
  if (!items.length) return;
  box.innerHTML =
    `<p class="admin-sub">Not published anywhere</p>` +
    `<p class="admin-empty">${items.length} saved expression${items.length === 1 ? "" : "s"} ` +
    `sit${items.length === 1 ? "s" : ""} outside every output location, so ` +
    `${items.length === 1 ? "it is" : "they are"} defined here but written nowhere.</p>` +
    items.map(i => `<div class="admin-grant-row"><span>${esc(i.path[i.path.length - 1])}</span>` +
                   `<span class="admin-detail">${esc(i.path.join(" / "))}</span></div>`).join("");
}

// --- schedules --------------------------------------------------------------
//
// How often a location is published is stored with the location, not in
// whatever fires the worker. Changing it here is enough — nobody has to touch a
// crontab, and the page can say when the next run is expected.

const INTERVALS = [
  ["", "By hand only"],
  ["300", "Every 5 minutes"],
  ["900", "Every 15 minutes"],
  ["3600", "Hourly"],
  ["21600", "Every 6 hours"],
  ["86400", "Daily"],
];

function scheduleRow(loc) {
  const row = el("div", "admin-grant-row schedule-row");
  const sched = loc.schedule || {};

  const select = document.createElement("select");
  select.className = "schedule-interval";
  select.title = "How often a scheduled run publishes this location";
  INTERVALS.forEach(([value, label]) => {
    const opt = document.createElement("option");
    opt.value = value;
    opt.textContent = label;
    opt.selected = String(sched.interval_seconds || "") === value;
    select.appendChild(opt);
  });
  // An interval the presets do not cover still has to be shown honestly.
  if (sched.interval_seconds && !INTERVALS.some(([v]) => v === String(sched.interval_seconds))) {
    const opt = document.createElement("option");
    opt.value = String(sched.interval_seconds);
    opt.textContent = `Every ${sched.interval_seconds}s`;
    opt.selected = true;
    select.appendChild(opt);
  }
  select.addEventListener("change", () => setSchedule(loc, { interval: select.value }));
  row.appendChild(select);

  const pause = el("button", "admin-link", sched.paused ? "resume" : "pause");
  pause.title = sched.paused
    ? "Let scheduled runs write this location again"
    : "Stop scheduled runs writing this location, without forgetting the interval";
  pause.addEventListener("click", () => setSchedule(loc, { paused: !sched.paused }));
  row.appendChild(pause);

  row.appendChild(el("span", "admin-detail", esc(scheduleSummary(sched))));
  return row;
}

function scheduleSummary(sched) {
  if (sched.paused) return "paused — scheduled runs skip it";
  if (!sched.interval_seconds) return "published only when you ask";
  if (sched.due) return `due now (${sched.reason})`;
  if (sched.next_due_at) {
    const failed = sched.failures
      ? ` · backing off after ${sched.failures} failed run${sched.failures === 1 ? "" : "s"}`
      : "";
    return `next due ${sched.next_due_at}${failed}`;
  }
  return sched.reason || "";
}

async function setSchedule(loc, { interval, paused }) {
  const body = {};
  if (interval !== undefined) body.publish_interval_seconds = interval ? Number(interval) : null;
  if (paused !== undefined) body.paused = paused;
  try {
    await api("PUT", `/api/admin/output-locations/${loc.id}`, body);
    status(`Schedule updated for “${loc.label}”.`, "ok");
    loadOverview();
  } catch (err) {
    status(err.message, "error");
  }
}

// --- publishing runs --------------------------------------------------------
//
// A location is held by at most one worker at a time. The lease expires on its
// own if that worker dies, so breaking one by hand is offered only while a run
// is genuinely live — and warned about, since breaking a lease a live worker
// still holds would put two writers on the same subtree.

function runStatusRow(loc) {
  const row = el("div", "admin-grant-row run-status");
  const active = loc.active_run;
  const last = loc.last_run;

  if (active) {
    row.appendChild(el("span", "admin-tag tag-running", "run in progress"));
    row.appendChild(el("span", "admin-detail",
      `${esc(active.worker_id)} since ${esc(active.started_at)} · lease until ${esc(active.lease_expires_at)}`));
    const brk = el("button", "admin-danger", "break lease");
    brk.title = "Only for a worker that is wedged rather than dead — a lease " +
                "expires on its own.";
    brk.addEventListener("click", () => breakLease(loc));
    row.appendChild(brk);
    return row;
  }

  if (!last) {
    row.appendChild(el("span", "admin-detail", "never published"));
    return row;
  }

  const tone = last.state === "succeeded" ? "tag-ok"
             : last.state === "failed" ? "tag-warn" : "";
  row.appendChild(el("span", `admin-tag ${tone}`, esc(last.state)));
  const counts = `+${last.created} ~${last.updated} −${last.deleted}`;
  row.appendChild(el("span", "admin-detail",
    `${esc(last.finished_at || last.started_at)} · ${counts}` +
    (last.error ? ` · ${esc(last.error)}` : "")));
  return row;
}

async function breakLease(loc) {
  if (!confirm(
      `Break the lease on “${loc.label}”?\n\n` +
      "A lease expires by itself if the worker died. Break it only if a worker " +
      "is stuck: if it is still alive, two writers would then be changing the " +
      "same subtree at once.")) return;
  try {
    const res = await api("DELETE", `/api/admin/output-locations/${loc.id}/lease`);
    status(res.broken ? `Released “${loc.label}”.` : "Nothing was holding it.", "ok");
    loadOverview();
  } catch (err) {
    status(err.message, "error");
  }
}

// --- dry run ----------------------------------------------------------------
//
// Shows what a publishing run would do without doing it. The report says so
// explicitly, because a page full of green ticks is a good way to believe
// something has been published when it has not.

async function runPreview() {
  const btn = document.getElementById("preview-btn");
  const box = document.getElementById("preview-result");
  btn.disabled = true;
  box.hidden = false;
  box.innerHTML = '<p class="muted">Evaluating…</p>';
  try {
    const data = await api("GET", "/api/admin/publish/preview");
    renderPreview(data);
  } catch (err) {
    box.innerHTML = `<p class="admin-status-error">${esc(err.message)}</p>`;
  } finally {
    btn.disabled = false;
  }
}

function renderPreview(data) {
  const box = document.getElementById("preview-result");
  box.innerHTML = "";

  const t = data.totals;
  box.appendChild(el("p", "preview-headline",
    `<strong>Nothing has been written.</strong> A run would create ${t.create}, ` +
    `update ${t.update} and delete ${t.delete} ${t.delete === 1 ? "entry" : "entries"}, ` +
    `leaving ${t.unchanged} unchanged — from ${data.expressions_evaluated} ` +
    `expression${data.expressions_evaluated === 1 ? "" : "s"} over ` +
    `${data.source_groups_read} source group${data.source_groups_read === 1 ? "" : "s"}.`));

  if (!data.locations.length) {
    box.appendChild(el("p", "admin-empty", "No output locations to publish to."));
    return;
  }

  // Publishing is reachable only from a preview, so what is about to happen has
  // been on screen before it happens.
  if (t.create || t.update || t.delete) {
    const bar = el("div", "admin-actions");
    const go = el("button", "btn btn-small publish-btn", "Apply these changes");
    go.addEventListener("click", () => applyPublish(data));
    bar.appendChild(go);
    bar.appendChild(el("span", "hint", "Writes to the directories listed below."));
    box.appendChild(bar);
  }

  data.locations.forEach(loc => {
    const block = el("div", "admin-block");
    block.appendChild(el("div", "admin-row",
      `<div class="admin-row-main">` +
      `<span class="admin-name">${esc(loc.label)}</span>` +
      `<span class="admin-detail">${esc(loc.base_dn)} on ${esc(loc.server_name || "?")}</span>` +
      `</div>`));

    const body = el("div", "admin-mirrors");
    if (loc.error) {
      body.appendChild(el("p", "admin-status-error", esc(loc.error)));
    }
    loc.warnings.forEach(w => body.appendChild(el("p", "preview-warning", esc(w))));

    [["create", "Create"], ["update", "Update"], ["delete", "Delete"]].forEach(([key, title]) => {
      const items = loc[key];
      if (!items.length) return;
      body.appendChild(el("p", "admin-sub", `${title} — ${items.length}`));
      items.forEach(item => body.appendChild(previewRow(key, item)));
    });

    if (!loc.error && !loc.create.length && !loc.update.length && !loc.delete.length) {
      body.appendChild(el("p", "admin-empty",
        `Already matches — ${loc.unchanged} ${loc.unchanged === 1 ? "entry" : "entries"} in place.`));
    }
    if (loc.skipped_subtrees.length) {
      body.appendChild(el("p", "admin-empty",
        `Skips ${loc.skipped_subtrees.length} sub-delegated subtree` +
        `${loc.skipped_subtrees.length === 1 ? "" : "s"}: ${esc(loc.skipped_subtrees.join(", "))}`));
    }
    block.appendChild(body);
    box.appendChild(block);
  });
}

async function applyPublish(preview, allowBulkDelete = false) {
  const t = preview.totals;
  if (!allowBulkDelete && !confirm(
      `Publish now?\n\n` +
      `${t.create} to create, ${t.update} to update, ${t.delete} to delete, ` +
      `across ${preview.locations.length} location(s).\n\n` +
      "This writes to the directories listed.")) return;

  const btn = document.querySelector(".publish-btn");
  if (btn) btn.disabled = true;
  try {
    const result = await api("POST", "/api/admin/publish",
                             { allow_bulk_delete: allowBulkDelete });
    renderApplied(result, preview);
    loadOverview();
  } catch (err) {
    status(err.message, "error");
  } finally {
    if (btn) btn.disabled = false;
  }
}

function renderApplied(result, preview) {
  const box = document.getElementById("preview-result");
  box.innerHTML = "";
  const t = result.totals;
  const tone = t.errors || t.refused ? "admin-status-error" : "";
  box.appendChild(el("p", `preview-headline ${tone}`,
    `<strong>Published.</strong> Created ${t.created}, updated ${t.updated}, ` +
    `deleted ${t.deleted}.` +
    (t.skipped ? ` ${t.skipped} location(s) were already being written elsewhere.` : "") +
    (t.errors ? ` ${t.errors} failed.` : "") +
    (t.refused ? ` ${t.refused} refused as too destructive.` : "")));

  result.locations.forEach(loc => {
    const block = el("div", "admin-block");
    block.appendChild(el("div", "admin-row",
      `<div class="admin-row-main">` +
      `<span class="admin-name">${esc(loc.label)}</span>` +
      `<span class="admin-detail">${esc(loc.base_dn)}</span></div>`));
    const body = el("div", "admin-mirrors");
    const c = loc.counts || {};
    if (loc.refused) {
      body.appendChild(el("p", "admin-status-error", esc(loc.refused)));
      const force = el("button", "btn btn-small", "Delete them anyway");
      force.addEventListener("click", () => {
        if (confirm(`${loc.refused}\n\nGo ahead and delete them?`)) {
          applyPublish(preview, true);
        }
      });
      body.appendChild(force);
    } else if (loc.skipped) {
      body.appendChild(el("p", "admin-empty", esc(loc.skipped)));
    } else if (loc.error) {
      body.appendChild(el("p", "admin-status-error", esc(loc.error)));
    } else {
      body.appendChild(el("p", "admin-empty",
        `Created ${c.created || 0}, updated ${c.updated || 0}, deleted ${c.deleted || 0}.`));
    }
    loc.warnings.forEach(w => body.appendChild(el("p", "preview-warning", esc(w))));
    block.appendChild(body);
    box.appendChild(block);
  });
}

function previewRow(kind, item) {
  const row = el("div", `admin-grant-row preview-${kind}`);
  let detail = item.kind === "group" ? "group" : "container";
  if (kind === "update" && item.add_count !== undefined) {
    detail = `+${item.add_count} −${item.remove_count} members`;
  } else if (item.member_count !== undefined) {
    detail = `group, ${item.member_count} member${item.member_count === 1 ? "" : "s"}`;
  } else if (item.replaces_kind) {
    detail = `replaces a ${item.replaces_kind}`;
  }
  row.innerHTML = `<span class="preview-dn">${esc(item.dn)}</span>` +
                  `<span class="admin-detail">${esc(detail)}</span>`;
  const sample = (item.members || item.add || []).concat(item.remove || []);
  if (sample.length) row.title = sample.join("\n");
  return row;
}

async function deleteOutputLocation(loc) {
  try {
    await api("DELETE", `/api/admin/output-locations/${loc.id}`);
    status(`Stopped publishing to \u201c${loc.label}\u201d.`, "ok");
    loadOverview();
  } catch (err) {
    status(err.message, "error");
  }
}

async function deleteSourceBranch(branch) {
  try {
    await api("DELETE", `/api/admin/source-branches/${branch.id}`);
    status(`Removed source branch \u201c${branch.label}\u201d.`, "ok");
    loadOverview();
  } catch (err) {
    status(err.message, "error");
  }
}

async function addSourceBranch(e) {
  e.preventDefault();
  const form = e.target;
  const values = {
    server_id: Number(field(form, "server_id").value),
    label: field(form, "label").value.trim(),
    base_dn: field(form, "base_dn").value.trim(),
  };
  try {
    await api("POST", "/api/admin/source-branches", values);
    form.reset();
    form.closest("details").open = false;
    status(`Added source branch \u201c${values.label}\u201d.`, "ok");
    loadOverview();
  } catch (err) {
    status(err.message, "error");
  }
}

async function addOutputBranch(e) {
  e.preventDefault();
  const form = e.target;
  const values = {
    node_id: Number(field(form, "node_id").value),
    server_id: Number(field(form, "server_id").value),
    label: field(form, "label").value.trim(),
    base_dn: field(form, "base_dn").value.trim(),
    bind_dn: field(form, "bind_dn").value.trim(),
    bind_password_env: field(form, "bind_password_env").value.trim(),
    publish_interval_seconds: Number(field(form, "publish_interval_seconds").value) || null,
  };
  try {
    await api("POST", "/api/admin/output-locations", values);
    form.reset();
    form.closest("details").open = false;
    status(`Added output location \u201c${values.label}\u201d.`, "ok");
    loadOverview();
  } catch (err) {
    status(err.message, "error");
  }
}

// --- form option lists ------------------------------------------------------

function fillServerSelects() {
  document.querySelectorAll('select[name="server_id"]').forEach(sel => {
    const chosen = sel.value;
    sel.innerHTML = "";
    overview.servers.forEach(s => {
      const opt = document.createElement("option");
      opt.value = String(s.id);
      opt.textContent = `${s.name} — ${s.uri}`;
      sel.appendChild(opt);
    });
    if (chosen) sel.value = chosen;
    sel.disabled = overview.servers.length === 0;
  });
}

function fillFolderSelect() {
  const sel = document.querySelector('#output-form select[name="node_id"]');
  const chosen = sel.value;
  sel.innerHTML = "";
  if (!overview.folders.length) {
    sel.innerHTML = '<option value="">No folders in the published set tree yet</option>';
    sel.disabled = true;
    return;
  }
  sel.disabled = false;
  overview.folders.forEach(f => {
    const opt = document.createElement("option");
    opt.value = String(f.id);
    opt.textContent = [setTreeLabel(), ...f.path].join(" / ");
    sel.appendChild(opt);
  });
  if (chosen) sel.value = chosen;
}
