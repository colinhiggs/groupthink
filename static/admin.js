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
  document.getElementById("output-form").addEventListener("submit", addOutputBranch);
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

function esc(str) {
  const d = document.createElement("div");
  d.textContent = str ?? "";
  return d.innerHTML;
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
      const rm = el("button", "admin-danger", "\u2715");
      rm.title = `Stop publishing to ${loc.label}`;
      rm.addEventListener("click", () => deleteOutputLocation(loc));
      lr.appendChild(rm);
      locs.appendChild(lr);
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
