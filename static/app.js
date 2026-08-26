// --- state -------------------------------------------------------------

let canvasNodes = [];      // top-level nodes currently on the canvas
let selectedTopIds = new Set();
let idCounter = 0;
const nextId = () => `n${++idCounter}`;
let textMode = "settheory"; // "settheory" | "filter"

// The saved expression currently being edited, or null when building a new one.
// It matters beyond the Save button: the server filters the referenceable list
// against it, which is what stops a circular reference being built at all.
let editingNodeId = null;

// Where a new expression will be saved: {branch_id, segments, label}. The
// segments are folder names from the branch root; any that do not exist are
// created by the server when the save happens.
let saveLocation = null;

// The name of the expression being edited, and a snapshot of it as last saved
// or loaded — the snapshot is what tells us whether abandoning would lose work.
let editingName = null;
let editingBaseline = null;

// Set by initImpersonation so the tap handler can fill the user list too.
let loadImpersonationUsers = null;

// stable colors per leaf, keyed by group DN (or referenced expression id)
const leafColorMap = {};
const PALETTE = [
  "#5ec9a6", "#e8b34d", "#e8635c", "#6fa8dc", "#c088e0",
  "#e08fc0", "#8fd1e0", "#c9d15e", "#e0a26f", "#83e08f",
];
let paletteIndex = 0;
let diagramGen = 0; // bumped each render so the clipPath id is unique

// --- boot ----------------------------------------------------------------

document.addEventListener("DOMContentLoaded", () => {
  initPicker();
  initSaveLocation();
  document.getElementById("clear-btn").addEventListener("click", clearCanvas);
  document.getElementById("copy-btn").addEventListener("click", copyFilter);
  document.getElementById("save-btn").addEventListener("click", saveExpression);
  document.getElementById("editing-badge").addEventListener("click", requestStopEditing);
  document.getElementById("discard-yes").addEventListener("click", startNewExpression);
  document.getElementById("discard-no").addEventListener("click", hideDiscardConfirm);
  document.getElementById("save-name").addEventListener("input", updateSaveButton);
  document.querySelectorAll(".op-btn").forEach(btn => {
    btn.addEventListener("click", () => combine(btn.dataset.op));
  });
  document.querySelectorAll(".toggle-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      textMode = btn.dataset.mode;
      document.querySelectorAll(".toggle-btn").forEach(b => {
        b.classList.toggle("active", b === btn);
        b.setAttribute("aria-selected", b === btn ? "true" : "false");
      });
      updateTextRepresentation();
    });
  });
  initDepthControl();
  initImpersonation();
  initPopoverTaps();
  initPermissions();
});

// --- popovers on a touch screen ---------------------------------------------
//
// Revealing these is CSS's job — :hover for a mouse, :focus-within for a
// keyboard. A touch screen has neither, so without this there is no way to open
// them at all. Tapping the trigger toggles an .is-open class that the same CSS
// rules honour; tapping outside, or Escape, closes it again.
//
// This is additive on a device that does have a pointer: hover still opens the
// panel on its own, and a click simply pins it open until dismissed.

function initTapPopover({ control, trigger, panel, onOpen }) {
  if (!control || !trigger || !panel) return;

  const isOpen = () => control.classList.contains("is-open");
  const setOpen = open => {
    control.classList.toggle("is-open", open);
    // Only meaningful where the trigger is a real button; the user chip is a
    // focusable container whose panel is a descendant, and claiming a state it
    // has no role for would be worse than saying nothing.
    if (trigger.tagName === "BUTTON") {
      trigger.setAttribute("aria-expanded", open ? "true" : "false");
    }
    if (open && onOpen) onOpen();
  };

  trigger.addEventListener("click", e => {
    // When the trigger *is* the container, clicks on the panel inside it bubble
    // up to here. Interacting with the contents must not close them.
    if (panel.contains(e.target)) return;
    setOpen(!isOpen());
  });

  document.addEventListener("click", e => {
    if (isOpen() && !control.contains(e.target)) setOpen(false);
  });

  control.addEventListener("keydown", e => {
    if (e.key === "Escape" && isOpen()) {
      setOpen(false);
      // Drop focus too, or :focus-within would hold the panel open anyway.
      if (document.activeElement && control.contains(document.activeElement)) {
        document.activeElement.blur();
      }
    }
  });

  setOpen(false);
}

function initPopoverTaps() {
  const chip = document.querySelector(".user-chip:not(.user-chip-anon)");
  if (chip) {
    initTapPopover({
      control: chip,
      trigger: chip,                 // the chip is its own trigger
      panel: chip.querySelector(".user-popover"),
    });
  }

  const toggle = document.getElementById("impersonate-toggle");
  if (toggle) {
    initTapPopover({
      control: toggle.closest(".impersonate-control"),
      trigger: toggle,
      panel: document.getElementById("impersonate-panel"),
      // Touch never fires mouseenter, and focus may not land where we expect,
      // so make sure opening by tap fills the list too.
      onOpen: () => loadImpersonationUsers && loadImpersonationUsers(),
    });
  }
}

// --- impersonation ----------------------------------------------------------
// Administrative, and decided entirely server-side from the real signed-in
// identity — these controls only exist to drive it.

function initImpersonation() {
  const toggle = document.getElementById("impersonate-toggle");
  const stop = document.getElementById("stop-impersonating-btn");

  if (stop) {
    stop.addEventListener("click", async () => {
      stop.disabled = true;
      await fetch("/api/impersonate", { method: "DELETE" });
      // Reload rather than patching the page: permissions changed, so every
      // list, tree and button on screen was computed for the wrong user.
      location.reload();
    });
  }

  if (!toggle) return;
  const control = toggle.closest(".impersonate-control");
  const select = document.getElementById("impersonate-user");
  const go = document.getElementById("impersonate-go");
  const error = document.getElementById("impersonate-error");
  let loaded = false;

  // Showing and hiding is CSS's job, so this only has to fill the list the
  // first time the panel is reached — by hover, focus, or tap.
  async function loadUsersOnce() {
    if (loaded) return;
    loaded = true;
    try {
      const res = await fetch("/api/users");
      const data = await res.json();
      if (data.error) throw new Error(data.error);
      select.innerHTML = "";
      data.users.forEach(u => {
        const opt = document.createElement("option");
        opt.value = u.dn;
        opt.textContent = u.email ? `${u.name} — ${u.email}` : u.name;
        select.appendChild(opt);
      });
    } catch (err) {
      loaded = false;
      select.innerHTML = '<option value="">Could not load users</option>';
      showImpersonateError(err.message);
    }
  }

  control.addEventListener("mouseenter", loadUsersOnce);
  control.addEventListener("focusin", loadUsersOnce);
  // Shared with the tap handler, which opens the panel by a route that fires
  // neither of the above.
  loadImpersonationUsers = loadUsersOnce;

  go.addEventListener("click", async () => {
    const dn = select.value;
    if (!dn) return;
    go.disabled = true;
    showImpersonateError("");
    try {
      const res = await fetch("/api/impersonate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user_dn: dn }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `Failed (${res.status})`);
      location.reload();
    } catch (err) {
      showImpersonateError(err.message);
      go.disabled = false;
    }
  });

  function showImpersonateError(message) {
    error.hidden = !message;
    error.textContent = message;
  }
}

// The depth limit only affects the picture, so changing it redraws the diagram
// rather than re-rendering the canvas or re-running the preview query.
function initDepthControl() {
  const slider = document.getElementById("depth-limit");
  const readout = document.getElementById("depth-limit-value");
  slider.min = DEPTH_LIMIT_MIN;
  slider.max = DEPTH_LIMIT_MAX;
  slider.value = maxDiagramDepth;
  readout.textContent = maxDiagramDepth;
  slider.addEventListener("input", () => {
    maxDiagramDepth = Number(slider.value);
    readout.textContent = maxDiagramDepth;
    updateVisualDiagram();
  });
}

// --- leaf picker -------------------------------------------------------------
//
// One control for both kinds of leaf, because from here the question is simply
// "what am I adding?" and the answer may be a source group or a saved
// expression.
//
// Searching is done by the server: it holds the permissions, and a directory
// large enough to need this control is far too large to send to the browser.
// Results come back as a flat ranked list rather than a filtered tree — the
// path travels with each row as a breadcrumb, which gives the context a tree
// would give without the scaffolding, and leaves the arrow keys free to mean
// "next result" instead of "expand".
//
// With the box empty the panel shows recently used leaves and then the browse
// tree, which is what serves the case where you do not yet know the name.

const RECENTS_KEY = "setbuilder.recentLeaves";
const RECENTS_MAX = 8;
const SEARCH_DEBOUNCE_MS = 180;

let pickerFacet = "all";
let pickerQuery = "";
let pickerRows = [];          // the selectable rows currently rendered
let pickerActive = -1;        // keyboard cursor into pickerRows
let searchTimer = null;
let searchSeq = 0;            // guards against out-of-order responses
const expandedNodes = new Set();

function initPicker() {
  const input = document.getElementById("picker-search");
  if (!input) return;

  input.addEventListener("input", () => {
    pickerQuery = input.value.trim();
    clearTimeout(searchTimer);
    searchTimer = setTimeout(refreshPicker, SEARCH_DEBOUNCE_MS);
  });

  input.addEventListener("keydown", e => {
    if (e.key === "ArrowDown") { e.preventDefault(); movePickerCursor(1); }
    else if (e.key === "ArrowUp") { e.preventDefault(); movePickerCursor(-1); }
    else if (e.key === "Enter") {
      e.preventDefault();
      const row = pickerRows[pickerActive] || pickerRows[0];
      if (row) activatePickerRow(row);
    } else if (e.key === "Escape") {
      input.value = "";
      pickerQuery = "";
      refreshPicker();
    }
  });

  document.querySelectorAll(".facet-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      pickerFacet = btn.dataset.facet;
      document.querySelectorAll(".facet-btn").forEach(b => {
        b.classList.toggle("active", b === btn);
        b.setAttribute("aria-selected", b === btn ? "true" : "false");
      });
      refreshPicker();
    });
  });

  // "/" focuses the search from anywhere, unless something else is being typed in.
  document.addEventListener("keydown", e => {
    if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
    const t = e.target;
    if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT")) return;
    e.preventDefault();
    input.focus();
    input.select();
  });

  refreshPicker();
}

// --- recently used ----------------------------------------------------------
// Kept per browser. Every entry is re-checked by the server before it is shown,
// because a remembered leaf can be deleted, have its permission revoked, or
// become circular with respect to whatever is being edited now.

function readRecents() {
  try {
    const raw = JSON.parse(localStorage.getItem(RECENTS_KEY) || "[]");
    return Array.isArray(raw) ? raw.slice(0, RECENTS_MAX) : [];
  } catch {
    return [];
  }
}

function rememberLeaf(item) {
  const key = it => (it.kind === "group" ? `g:${it.dn}` : `x:${it.node_id}`);
  const entry = item.kind === "group"
    ? { kind: "group", dn: item.dn }
    : { kind: "expression", node_id: item.node_id };
  try {
    const kept = readRecents().filter(it => key(it) !== key(entry));
    localStorage.setItem(RECENTS_KEY, JSON.stringify([entry, ...kept].slice(0, RECENTS_MAX)));
  } catch {
    // Private browsing, or storage disabled — recents are a convenience only.
  }
}

async function resolveRecents() {
  const items = readRecents();
  if (items.length === 0) return [];
  try {
    const res = await fetch("/api/leaves/resolve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ items, for_node: editingNodeId }),
    });
    const data = await res.json();
    return data.items || [];
  } catch {
    return [];
  }
}

// --- rendering --------------------------------------------------------------

function refreshPicker() {
  return pickerQuery ? renderSearch() : renderBrowse();
}

function setPickerNote(message) {
  const note = document.getElementById("picker-note");
  note.hidden = !message;
  note.textContent = message || "";
}

async function renderSearch() {
  const listEl = document.getElementById("picker-results");
  const seq = ++searchSeq;
  const params = new URLSearchParams({ q: pickerQuery, kind: pickerFacet });
  if (editingNodeId !== null) params.set("for_node", editingNodeId);

  try {
    const res = await fetch(`/api/search?${params}`);
    const data = await res.json();
    if (seq !== searchSeq) return;              // a later keystroke already won
    if (data.error) throw new Error(data.error);

    listEl.innerHTML = "";
    pickerRows = [];
    pickerActive = -1;

    if (data.results.length === 0) {
      listEl.innerHTML = `<p class="muted">Nothing matches “${escapeHtml(pickerQuery)}”.</p>`;
      setPickerNote("");
      return;
    }
    data.results.forEach(item => listEl.appendChild(buildResultRow(item)));
    setPickerCursor(0);
    setPickerNote(data.truncated
      ? "Showing the closest matches — keep typing to narrow it down."
      : "");
  } catch (err) {
    if (seq !== searchSeq) return;
    listEl.innerHTML = `<p class="muted">Search failed: ${escapeHtml(err.message)}</p>`;
  }
}

async function renderBrowse() {
  const listEl = document.getElementById("picker-results");
  const seq = ++searchSeq;
  setPickerNote("");

  try {
    const [recents, rootsRes] = await Promise.all([
      resolveRecents(),
      fetch("/api/browse").then(r => r.json()),
    ]);
    if (seq !== searchSeq) return;
    if (rootsRes.error) throw new Error(rootsRes.error);

    listEl.innerHTML = "";
    pickerRows = [];
    pickerActive = -1;

    const usable = recents.filter(r => pickerFacet === "all" || r.kind === pickerFacet);
    if (usable.length) {
      listEl.appendChild(sectionHeading("Recent"));
      usable.forEach(item => listEl.appendChild(buildResultRow(item)));
    }

    // The facet has to reach the tree too, not just the recents: choosing
    // "Expressions" should hide the source branches entirely rather than
    // leaving them there to be expanded fruitlessly.
    const roots = rootsRes.children.filter(c =>
      pickerFacet === "all" ||
      (pickerFacet === "group" && c.id.startsWith("src:")) ||
      (pickerFacet === "expression" && c.id.startsWith("exp:")));

    if (roots.length) {
      listEl.appendChild(sectionHeading("Browse"));
      const tree = document.createElement("div");
      tree.className = "browse-tree";
      listEl.appendChild(tree);
      roots.forEach(child => tree.appendChild(buildTreeNode(child, 0)));
    } else if (!usable.length) {
      listEl.innerHTML = '<p class="muted">Nothing here you can use as a leaf.</p>';
    }

    if (pickerRows.length) setPickerCursor(0);
  } catch (err) {
    if (seq !== searchSeq) return;
    listEl.innerHTML = `<p class="muted">Could not load: ${escapeHtml(err.message)}</p>`;
  }
}

function sectionHeading(text) {
  const h = document.createElement("p");
  h.className = "picker-section";
  h.textContent = text;
  return h;
}

// A search hit, or a leaf inside the browse tree.
function buildResultRow(item, depth = 0) {
  const row = document.createElement("div");
  row.className = `picker-row picker-row-${item.kind}`;
  row.setAttribute("role", "option");
  if (depth) row.style.paddingLeft = `${10 + depth * 14}px`;

  const meta = item.kind === "group"
    ? (item.member_count === undefined || item.member_count === null ? "" : String(item.member_count))
    : "expression";

  const crumb = [item.source, item.path].filter(Boolean).join(" / ");
  row.innerHTML =
    `<span class="row-main">` +
      `<span class="row-name">${escapeHtml(item.name)}</span>` +
      (crumb ? `<span class="row-path">${escapeHtml(crumb)}</span>` : "") +
    `</span>` +
    `<span class="row-meta">${escapeHtml(meta)}</span>`;
  row.title = item.kind === "group" ? item.dn : (item.description || `Saved expression #${item.node_id}`);

  if (item.kind === "expression") {
    // Only where the server would allow a change — access comes back on both
    // search results and browse rows.
    if (item.access === "write") row.appendChild(permsButton(item.node_id, item.name));

    const edit = document.createElement("button");
    edit.className = "edit-btn";
    edit.textContent = "edit";
    edit.title = "Open for editing";
    edit.addEventListener("click", e => {
      e.stopPropagation();
      loadForEditing(item.node_id);
    });
    row.appendChild(edit);
  }

  row.addEventListener("click", e => {
    if (e.target.classList.contains("edit-btn")) return;
    activatePickerRow(row);
  });

  row._item = item;
  pickerRows.push(row);
  return row;
}

function permsButton(nodeId, name) {
  const btn = document.createElement("button");
  btn.className = "perms-btn";
  btn.textContent = "access";
  btn.title = `Manage who can see and change “${name}”`;
  btn.addEventListener("click", e => {
    e.stopPropagation();
    openPermissions(nodeId);
  });
  return btn;
}

function buildTreeNode(node, depth) {
  if (!node.expandable) {
    const item = node.type === "group"
      ? { kind: "group", dn: node.dn, name: node.name, path: "",
          source: node.source, member_count: node.member_count }
      : { kind: "expression", node_id: node.node_id, name: node.name, path: "",
          source: node.source, access: node.access };
    return buildResultRow(item, depth);
  }

  const wrap = document.createElement("div");
  wrap.className = "tree-branch";

  const head = document.createElement("div");
  head.className = "tree-node";
  head.style.paddingLeft = `${10 + depth * 14}px`;
  head.setAttribute("role", "button");
  head.setAttribute("tabindex", "0");
  const open = expandedNodes.has(node.id);
  head.innerHTML =
    `<span class="tree-twisty">${open ? "▾" : "▸"}</span>` +
    `<span class="tree-name">${escapeHtml(node.name)}</span>`;
  // Folders in the saved-expression tree carry permissions too, and a grant on
  // a folder is the one that covers a whole area — so this is where it matters
  // most.
  if (node.node_id !== undefined && node.access === "write") {
    head.appendChild(permsButton(node.node_id, node.name));
  }
  wrap.appendChild(head);

  const kids = document.createElement("div");
  kids.className = "tree-children";
  kids.hidden = !open;
  wrap.appendChild(kids);

  let loaded = false;
  const toggle = async () => {
    const nowOpen = kids.hidden;
    kids.hidden = !nowOpen;
    head.querySelector(".tree-twisty").textContent = nowOpen ? "▾" : "▸";
    if (nowOpen) expandedNodes.add(node.id); else expandedNodes.delete(node.id);
    if (!nowOpen || loaded) return;
    loaded = true;
    // One level per expansion: the whole point is never to fetch the subtree.
    kids.innerHTML = '<p class="muted tree-loading">Loading…</p>';
    try {
      const params = new URLSearchParams({ node: node.id });
      if (editingNodeId !== null) params.set("for_node", editingNodeId);
      const res = await fetch(`/api/browse?${params}`);
      const data = await res.json();
      if (data.error) throw new Error(data.error);
      kids.innerHTML = "";
      if (data.children.length === 0) {
        kids.innerHTML = `<p class="muted tree-loading" style="padding-left:${10 + (depth + 1) * 14}px">Empty</p>`;
        return;
      }
      data.children.forEach(c => kids.appendChild(buildTreeNode(c, depth + 1)));
    } catch (err) {
      loaded = false;
      kids.innerHTML = `<p class="muted tree-loading">${escapeHtml(err.message)}</p>`;
    }
  };

  head.addEventListener("click", toggle);
  head.addEventListener("keydown", e => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); }
  });
  if (open) toggle();
  return wrap;
}

// --- selection --------------------------------------------------------------

function setPickerCursor(index) {
  if (pickerActive >= 0 && pickerRows[pickerActive]) {
    pickerRows[pickerActive].classList.remove("is-active");
  }
  pickerActive = Math.max(0, Math.min(index, pickerRows.length - 1));
  const row = pickerRows[pickerActive];
  if (row) {
    row.classList.add("is-active");
    row.scrollIntoView({ block: "nearest" });
  }
}

function movePickerCursor(delta) {
  if (pickerRows.length === 0) return;
  setPickerCursor(pickerActive < 0 ? 0 : pickerActive + delta);
}

function activatePickerRow(row) {
  const item = row._item;
  if (!item) return;
  if (item.kind === "group") {
    addGroupLeaf({ dn: item.dn, name: item.name });
  } else {
    addRefLeaf({ id: item.node_id, name: item.name });
  }
  rememberLeaf(item);

  // Building an expression needs at least two leaves, so the picker stays put
  // and keeps focus rather than making you reopen it for the next one.
  row.classList.add("just-added");
  setTimeout(() => row.classList.remove("just-added"), 400);
  const input = document.getElementById("picker-search");
  if (input) input.focus();
}
// --- save location ----------------------------------------------------------
//
// The mirror image of the leaf picker: type a canonical path or browse the
// writable parts of the output hierarchy. A path that does not exist yet is
// offered as something to create, so putting an expression in a new area is one
// action instead of "make the folder, come back, save".
//
// The chosen location travels as {branch_id, segments}. The server walks the
// segments and creates what is missing, which keeps the folder-creation
// permission checks in one place rather than duplicating them here.

function locationLabel(loc) {
  return loc.label || "Choose a location";
}

function setSaveLocation(loc) {
  saveLocation = loc;
  document.getElementById("save-location-label").textContent =
    loc ? locationLabel(loc) : "Choose a location";
  updateSaveButton();
}

function closeSaveLocationPanel() {
  const panel = document.getElementById("save-location-panel");
  const btn = document.getElementById("save-location-btn");
  if (!panel) return;
  panel.hidden = true;
  btn.setAttribute("aria-expanded", "false");
}

function initSaveLocation() {
  const btn = document.getElementById("save-location-btn");
  if (!btn) return;
  const panel = document.getElementById("save-location-panel");
  const input = document.getElementById("save-location-input");
  let timer = null;

  btn.addEventListener("click", e => {
    e.stopPropagation();
    const opening = panel.hidden;
    panel.hidden = !opening;
    btn.setAttribute("aria-expanded", opening ? "true" : "false");
    if (opening) {
      // Pre-fill with the current location so it can be edited into a
      // neighbouring path, but list everything: filtering by what is already
      // selected would show only the place you are trying to move away from.
      input.value = saveLocation ? locationLabel(saveLocation) : "";
      renderSaveLocations("");
      input.focus();
      input.select();
    }
  });

  input.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(renderSaveLocations, SEARCH_DEBOUNCE_MS);
  });

  input.addEventListener("keydown", e => {
    if (e.key === "Escape") { closeSaveLocationPanel(); btn.focus(); }
    if (e.key === "Enter") {
      e.preventDefault();
      const first = panel.querySelector(".save-location-row");
      if (first) first.click();
    }
  });

  document.addEventListener("click", e => {
    if (!panel.hidden && !e.target.closest(".save-location")) closeSaveLocationPanel();
  });

  loadDefaultSaveLocation();
}

async function loadDefaultSaveLocation() {
  try {
    const res = await fetch("/api/save-locations");
    const data = await res.json();
    const first = (data.locations || [])[0];
    setSaveLocation(first || null);
    if (!first) {
      document.getElementById("save-location-label").textContent = "Nowhere you can write";
    }
  } catch {
    setSaveLocation(null);
  }
}

// Turn what was typed into {branch_id, segments} against a known branch.
function parseTypedLocation(text, branches) {
  const parts = text.split("/").map(s => s.trim()).filter(Boolean);
  if (parts.length === 0) return null;
  // The first segment names the output branch when it matches one; otherwise
  // the whole path is taken as relative to the only branch available.
  const head = parts[0].toLowerCase();
  const named = branches.find(b => b.label.toLowerCase() === head);
  if (named) return { branch_id: named.branch_id, segments: parts.slice(1), branchLabel: named.label };
  if (branches.length === 1) {
    return { branch_id: branches[0].branch_id, segments: parts, branchLabel: branches[0].label };
  }
  return null;
}

async function renderSaveLocations(queryOverride) {
  const input = document.getElementById("save-location-input");
  const listEl = document.getElementById("save-location-results");
  const text = queryOverride !== undefined ? queryOverride : input.value.trim();

  try {
    const res = await fetch(`/api/save-locations?${new URLSearchParams({ q: text })}`);
    const data = await res.json();
    if (data.error) throw new Error(data.error);

    listEl.innerHTML = "";
    const existing = data.locations || [];
    existing.forEach(loc => listEl.appendChild(buildLocationRow(loc)));

    // Offer to create when what was typed is a path nobody already has.
    const branches = await knownOutputBranches();
    const typed = text ? parseTypedLocation(text, branches) : null;
    const alreadyThere = typed && existing.some(l =>
      l.branch_id === typed.branch_id &&
      l.segments.join("/").toLowerCase() === typed.segments.join("/").toLowerCase());

    if (typed && typed.segments.length && !alreadyThere) {
      const label = [typed.branchLabel, ...typed.segments].join(" / ");
      const row = buildLocationRow(
        { branch_id: typed.branch_id, segments: typed.segments, label },
        `Create ${typed.segments.join(" / ")}`);
      row.classList.add("save-location-create");
      listEl.prepend(row);
    }

    if (!listEl.children.length) {
      listEl.innerHTML = '<p class="muted tree-loading">Nowhere matching that you can write to.</p>';
    }
  } catch (err) {
    listEl.innerHTML = `<p class="muted tree-loading">${escapeHtml(err.message)}</p>`;
  }
}

let outputBranchesCache = null;
async function knownOutputBranches() {
  if (outputBranchesCache) return outputBranchesCache;
  const res = await fetch("/api/save-locations");
  const data = await res.json();
  const seen = new Map();
  (data.locations || []).forEach(l => {
    const label = l.label.split(" / ")[0];
    if (!seen.has(l.branch_id)) seen.set(l.branch_id, { branch_id: l.branch_id, label });
  });
  outputBranchesCache = [...seen.values()];
  return outputBranchesCache;
}

function buildLocationRow(loc, note) {
  const row = document.createElement("div");
  row.className = "save-location-row";
  row.setAttribute("role", "option");
  row.innerHTML =
    `<span class="row-name">${escapeHtml(loc.label)}</span>` +
    (note ? `<span class="row-note">${escapeHtml(note)}</span>` : "");
  row.addEventListener("click", () => {
    setSaveLocation(loc);
    closeSaveLocationPanel();
    document.getElementById("save-location-btn").focus();
  });
  return row;
}

async function loadForEditing(nodeId) {
  try {
    const res = await fetch(`/api/nodes/${nodeId}`);
    const data = await res.json();
    if (data.error) throw new Error(data.error);

    editingNodeId = nodeId;
    editingName = data.name;
    idCounter = 0;
    canvasNodes = [reviveNode(data.expression)];
    selectedTopIds.clear();
    document.getElementById("save-name").value = data.name;
    hideDiscardConfirm();
    renderCanvas();
    updateEditingUi();
    // What was just loaded is by definition unmodified.
    markEditingBaseline();
    // Re-fetch with the new for_node so cycle-forming targets disappear.
    refreshPicker();
    showSaveStatus(`Editing “${data.name}”. Click the editing badge to abandon it.`, "info");
  } catch (err) {
    showSaveStatus(err.message, "error");
  }
}

// Stored trees have no client-side ids; the canvas needs them for selection.
function reviveNode(node) {
  const revived = { ...node, id: nextId() };
  if (node.type === "op") revived.children = node.children.map(reviveNode);
  return revived;
}

// --- permissions panel ------------------------------------------------------
//
// Access is inherited down the tree and there are no deny rules, so a grant made
// on an ancestor cannot be narrowed here. The panel therefore keeps two lists
// apart: grants made on *this* node, which can be changed, and grants inherited
// from above, which are shown with a link to where they came from and no
// controls at all. Offering a remove button that silently did nothing would be
// worse than offering none.

let permsNodeId = null;
let permsGroupSeq = 0;

function openPermissions(nodeId) {
  permsNodeId = nodeId;
  document.getElementById("perms-overlay").hidden = false;
  document.getElementById("perms-body").innerHTML = '<p class="muted">Loading…</p>';
  showPermsStatus("", null);
  loadPermissions();
}

function closePermissions() {
  document.getElementById("perms-overlay").hidden = true;
  permsNodeId = null;
}

function showPermsStatus(message, kind) {
  const el = document.getElementById("perms-status");
  el.hidden = !message;
  el.textContent = message || "";
  el.className = `perms-status perms-status-${kind || "info"}`;
}

async function loadPermissions() {
  const body = document.getElementById("perms-body");
  try {
    const res = await fetch(`/api/nodes/${permsNodeId}/access`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `Failed (${res.status})`);

    document.getElementById("perms-subtitle").textContent =
      [data.node.branch, ...data.node.path].join(" / ");
    body.innerHTML = "";
    body.appendChild(renderOwnerSection(data));
    body.appendChild(renderGrantedHere(data));
    body.appendChild(renderInherited(data));
    if (data.can_manage) body.appendChild(renderAddGrant(data));
    else {
      const note = document.createElement("p");
      note.className = "perms-note";
      note.textContent = "You can see who has access here, but changing it needs write access.";
      body.appendChild(note);
    }
  } catch (err) {
    body.innerHTML = `<p class="muted">${escapeHtml(err.message)}</p>`;
  }
}

function permsSection(title) {
  const el = document.createElement("div");
  el.className = "perms-section";
  el.innerHTML = `<p class="perms-section-title">${escapeHtml(title)}</p>`;
  return el;
}

function renderOwnerSection(data) {
  const sec = permsSection("Owner");
  const row = document.createElement("div");
  row.className = "perms-row";
  row.innerHTML =
    `<span class="perms-who" title="${escapeHtml(data.owner.dn)}">${escapeHtml(data.owner.name)}</span>` +
    `<span class="perms-access">full control</span>`;
  sec.appendChild(row);
  // Whoever owns a folder above has full control here too.
  data.ancestor_owners.forEach(a => {
    const r = document.createElement("div");
    r.className = "perms-row perms-row-inherited";
    r.innerHTML =
      `<span class="perms-who" title="${escapeHtml(a.dn)}">${escapeHtml(a.name)}</span>` +
      `<span class="perms-from">owns “${escapeHtml(a.node_name)}” above</span>`;
    sec.appendChild(r);
  });
  return sec;
}

function renderGrantedHere(data) {
  const sec = permsSection("Granted here");
  if (!data.granted_here.length) {
    sec.insertAdjacentHTML("beforeend", '<p class="perms-empty">No groups have been granted access on this node.</p>');
    return sec;
  }
  data.granted_here.forEach(g => {
    const row = document.createElement("div");
    row.className = "perms-row";
    row.innerHTML = `<span class="perms-who" title="${escapeHtml(g.dn)}">${escapeHtml(g.name)}</span>`;

    if (data.can_manage) {
      const select = document.createElement("select");
      select.className = "perms-access-select";
      ["read", "write"].forEach(a => {
        const opt = document.createElement("option");
        opt.value = a; opt.textContent = a;
        opt.selected = g.access === a;
        select.appendChild(opt);
      });
      select.addEventListener("change", () => setGrant(g.dn, select.value));
      row.appendChild(select);

      const remove = document.createElement("button");
      remove.className = "perms-remove";
      remove.textContent = "✕";
      remove.title = `Remove ${g.name}`;
      remove.addEventListener("click", () => removeGrant(g.dn));
      row.appendChild(remove);
    } else {
      row.insertAdjacentHTML("beforeend", `<span class="perms-access">${escapeHtml(g.access)}</span>`);
    }
    sec.appendChild(row);
  });
  return sec;
}

function renderInherited(data) {
  const sec = permsSection("Inherited");
  if (!data.inherited.length) {
    sec.insertAdjacentHTML("beforeend", '<p class="perms-empty">Nothing is inherited from above.</p>');
    return sec;
  }
  data.inherited.forEach(g => {
    const row = document.createElement("div");
    row.className = "perms-row perms-row-inherited";
    row.innerHTML =
      `<span class="perms-who" title="${escapeHtml(g.dn)}">${escapeHtml(g.name)}</span>` +
      `<span class="perms-access">${escapeHtml(g.access)}</span>`;
    const link = document.createElement("button");
    link.className = "perms-from-link";
    link.textContent = `from “${g.from_name}” ↗`;
    link.title = "Open the node this was granted on";
    link.addEventListener("click", () => openPermissions(g.from_node_id));
    row.appendChild(link);
    sec.appendChild(row);
  });
  sec.insertAdjacentHTML("beforeend",
    '<p class="perms-note">Inherited access cannot be removed here — open the node it ' +
    'was granted on. There are no deny rules, so access only ever widens going down.</p>');
  return sec;
}

function renderAddGrant(data) {
  const sec = permsSection("Grant to a group");
  const wrap = document.createElement("div");
  wrap.className = "perms-add";
  wrap.innerHTML =
    '<input id="perms-group-search" type="text" autocomplete="off" placeholder="Search directory groups…">' +
    '<select id="perms-new-access"><option value="read">read</option><option value="write">write</option></select>';
  sec.appendChild(wrap);

  const results = document.createElement("div");
  results.className = "perms-group-results";
  sec.appendChild(results);

  const input = wrap.querySelector("#perms-group-search");
  let timer = null;
  const search = async () => {
    const seq = ++permsGroupSeq;
    const params = new URLSearchParams({ q: input.value.trim(), for_node: permsNodeId });
    try {
      const res = await fetch(`/api/directory/groups?${params}`);
      const body = await res.json();
      if (seq !== permsGroupSeq) return;
      if (!res.ok) throw new Error(body.error || `Failed (${res.status})`);
      results.innerHTML = "";
      if (!body.groups.length) {
        results.innerHTML = '<p class="perms-empty">No matching groups.</p>';
        return;
      }
      body.groups.forEach(g => {
        const row = document.createElement("div");
        row.className = "perms-group-option";
        row.innerHTML = `<span>${escapeHtml(g.name)}</span><span class="perms-group-dn">${escapeHtml(g.dn)}</span>`;
        row.addEventListener("click", () =>
          setGrant(g.dn, document.getElementById("perms-new-access").value));
        results.appendChild(row);
      });
    } catch (err) {
      if (seq === permsGroupSeq) results.innerHTML = `<p class="perms-empty">${escapeHtml(err.message)}</p>`;
    }
  };
  input.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(search, SEARCH_DEBOUNCE_MS); });
  input.addEventListener("focus", search);
  search();
  return sec;
}

async function setGrant(groupDn, access) {
  try {
    const res = await fetch("/api/permissions", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ group_dn: groupDn, expression_node_id: permsNodeId, access }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `Failed (${res.status})`);
    showPermsStatus(`${rdnOf(groupDn)} now has ${access} access here.`, "ok");
    loadPermissions();
  } catch (err) {
    showPermsStatus(err.message, "error");
  }
}

async function removeGrant(groupDn) {
  try {
    const res = await fetch("/api/permissions", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ group_dn: groupDn, expression_node_id: permsNodeId }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `Failed (${res.status})`);
    showPermsStatus(`Removed ${rdnOf(groupDn)}'s grant on this node.`, "ok");
    loadPermissions();
  } catch (err) {
    showPermsStatus(err.message, "error");
  }
}

function rdnOf(dn) {
  const head = String(dn).split(",")[0];
  const eq = head.indexOf("=");
  return eq === -1 ? head : head.slice(eq + 1);
}

function initPermissions() {
  document.getElementById("perms-close").addEventListener("click", closePermissions);
  document.getElementById("perms-overlay").addEventListener("click", e => {
    if (e.target.id === "perms-overlay") closePermissions();
  });
  document.addEventListener("keydown", e => {
    if (e.key === "Escape" && !document.getElementById("perms-overlay").hidden) closePermissions();
  });
}

// --- leaving an edit --------------------------------------------------------
//
// The "editing" badge is the way out: clicking it abandons the edit and returns
// to a blank canvas. Anything unsaved is worth one question first — a mis-click
// on a small chip should not silently throw away work.

function currentSerialisedState() {
  const name = document.getElementById("save-name").value.trim();
  const expr = canvasNodes.length === 1 ? toStoredTree(canvasNodes[0]) : null;
  return JSON.stringify({ name, expr });
}

// Called whenever the canvas matches what is stored: on load, and after a save.
function markEditingBaseline() {
  editingBaseline = currentSerialisedState();
}

function hasUnsavedChanges() {
  return editingNodeId !== null
    && editingBaseline !== null
    && currentSerialisedState() !== editingBaseline;
}

function requestStopEditing() {
  if (hasUnsavedChanges()) {
    const el = document.getElementById("discard-confirm");
    document.getElementById("discard-message").textContent =
      `Discard unsaved changes to “${editingName || "this expression"}”?`;
    el.hidden = false;
    document.getElementById("discard-yes").focus();
    return;
  }
  startNewExpression();
}

function hideDiscardConfirm() {
  document.getElementById("discard-confirm").hidden = true;
}

function startNewExpression() {
  editingNodeId = null;
  editingName = null;
  editingBaseline = null;
  hideDiscardConfirm();
  document.getElementById("save-name").value = "";
  clearCanvas();
  updateEditingUi();
  // The referenceable set widens once nothing is being edited, since the
  // cycle exclusion no longer applies.
  refreshPicker();
  showSaveStatus("", null);
}

function updateEditingUi() {
  const badge = document.getElementById("editing-badge");
  const locationBtn = document.getElementById("save-location-btn");
  const editing = editingNodeId !== null;
  badge.hidden = !editing;
  document.getElementById("editing-badge-label").textContent =
    editing ? `editing ${editingName || ""}`.trim() : "";
  if (!editing) hideDiscardConfirm();
  // Editing saves in place, so the location is not a choice being made.
  if (locationBtn) locationBtn.disabled = editing;
  updateSaveButton();
}

function updateSaveButton() {
  const name = document.getElementById("save-name").value.trim();
  const haveRoot = canvasNodes.length === 1;
  const havePlace = editingNodeId !== null || saveLocation !== null;
  document.getElementById("save-btn").disabled = !(name && haveRoot && havePlace);
}

function showSaveStatus(message, kind) {
  const el = document.getElementById("save-status");
  if (!message) {
    el.hidden = true;
    el.textContent = "";
    return;
  }
  el.hidden = false;
  el.textContent = message;
  el.className = `save-status save-status-${kind || "info"}`;
}

// Strip the canvas-only bookkeeping before sending a tree to the server.
function toStoredTree(node) {
  if (node.type === "op") {
    return { type: "op", op: node.op, children: node.children.map(toStoredTree) };
  }
  if (node.type === "ref") {
    return { type: "ref", node_id: node.node_id, name: node.name };
  }
  return { type: "group", dn: node.dn, name: node.name };
}

async function saveExpression() {
  const name = document.getElementById("save-name").value.trim();
  if (canvasNodes.length !== 1 || !name) return;
  const expression = toStoredTree(canvasNodes[0]);
  const btn = document.getElementById("save-btn");
  btn.disabled = true;

  try {
    let res;
    if (editingNodeId !== null) {
      res = await fetch(`/api/nodes/${editingNodeId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ expression, name }),
      });
    } else {
      if (!saveLocation) throw new Error("Choose somewhere to save this expression");
      res = await fetch(`/api/branches/${saveLocation.branch_id}/nodes`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          kind: "expression", name, expression,
          // Folder names rather than a parent id, so a location that does not
          // exist yet is created as part of the same save.
          folder_path: saveLocation.segments || [],
        }),
      });
    }

    const data = await res.json();
    if (!res.ok) {
      // The server's refusals — circular references, name clashes, permission
      // failures — arrive as a sentence meant to be read, so show it as-is.
      throw new Error(data.error || `Save failed (${res.status})`);
    }
    if (editingNodeId === null) editingNodeId = data.id;
    editingName = name;
    updateEditingUi();
    // Saved state is the new baseline, so leaving now loses nothing.
    markEditingBaseline();
    showSaveStatus(`Saved “${name}”.`, "ok");
    refreshPicker();
    // A save may have created folders, so the location list is now stale.
    outputBranchesCache = null;
  } catch (err) {
    showSaveStatus(err.message, "error");
  } finally {
    updateSaveButton();
  }
}

// --- canvas mutation --------------------------------------------------------

function addGroupLeaf(g) {
  canvasNodes.push({ id: nextId(), type: "group", dn: g.dn, name: g.name });
  renderCanvas();
}

function addRefLeaf(expr) {
  canvasNodes.push({ id: nextId(), type: "ref", node_id: expr.id, name: expr.name });
  renderCanvas();
}

function removeTopNode(id) {
  canvasNodes = canvasNodes.filter(n => n.id !== id);
  selectedTopIds.delete(id);
  renderCanvas();
}

function clearCanvas() {
  canvasNodes = [];
  selectedTopIds.clear();
  renderCanvas();
}

function toggleSelect(id, checked) {
  if (checked) selectedTopIds.add(id); else selectedTopIds.delete(id);
  updateOpButtons();
}

function combine(op) {
  if (selectedTopIds.size < 2) return;
  // preserve canvas order among the selected nodes
  const chosen = canvasNodes.filter(n => selectedTopIds.has(n.id));
  const firstIndex = canvasNodes.findIndex(n => selectedTopIds.has(n.id));
  const newNode = { id: nextId(), type: "op", op, children: chosen };

  const remaining = canvasNodes.filter(n => !selectedTopIds.has(n.id));
  // reinsert the combined node at the position of the first selected node
  const before = canvasNodes.slice(0, firstIndex).filter(n => !selectedTopIds.has(n.id));
  const after = canvasNodes.slice(firstIndex).filter(n => !selectedTopIds.has(n.id));
  canvasNodes = [...before, newNode, ...after];

  selectedTopIds.clear();
  renderCanvas();
}

// --- rendering --------------------------------------------------------------

function renderCanvas() {
  const canvas = document.getElementById("canvas");
  canvas.innerHTML = "";
  if (canvasNodes.length === 0) {
    canvas.innerHTML = '<p class="muted empty-hint">Add groups from the left to start building an expression.</p>';
  } else {
    canvasNodes.forEach(node => canvas.appendChild(renderNode(node, true)));
  }
  updateOpButtons();
  updatePreview();
  updateTextRepresentation();
  updateVisualDiagram();
  updateSaveButton();
}

function renderNode(node, isTop) {
  const el = document.createElement("div");
  el.className = "node";

  if (node.type === "group" || node.type === "ref") {
    el.classList.add("node-leaf");
    if (node.type === "ref") el.classList.add("node-ref");
    const checkboxHtml = isTop ? `<input type="checkbox" data-id="${node.id}">` : "";
    const removeHtml = isTop ? `<button class="remove-btn" data-id="${node.id}" title="Remove">✕</button>` : "";
    const label = nodeLabel(node);
    const typeTag = node.type === "group" ? "group" : "expression";
    el.innerHTML = `
      ${checkboxHtml}
      <span class="leaf-label">${escapeHtml(label)}</span>
      <span class="leaf-type">${typeTag}</span>
      ${removeHtml}
    `;
    if (isTop) {
      el.querySelector("input[type=checkbox]").addEventListener("change", e => {
        toggleSelect(node.id, e.target.checked);
      });
      el.querySelector(".remove-btn").addEventListener("click", () => removeTopNode(node.id));
    }
  } else if (node.type === "op") {
    el.classList.add("node-op", `op-${node.op}`);
    const header = document.createElement("div");
    header.className = "node-op-header";
    const checkboxHtml = isTop ? `<input type="checkbox" data-id="${node.id}">` : "";
    const removeHtml = isTop ? `<button class="remove-btn" data-id="${node.id}" title="Remove">✕</button>` : "";
    header.innerHTML = `${checkboxHtml}<span class="node-op-label">${opLabel(node.op)}</span>${removeHtml}`;
    if (isTop) {
      header.querySelector("input[type=checkbox]").addEventListener("change", e => {
        toggleSelect(node.id, e.target.checked);
      });
      header.querySelector(".remove-btn").addEventListener("click", () => removeTopNode(node.id));
    }
    el.appendChild(header);

    const childrenEl = document.createElement("div");
    childrenEl.className = "node-op-children";
    node.children.forEach(child => childrenEl.appendChild(renderNode(child, false)));
    el.appendChild(childrenEl);
  }

  return el;
}

function opLabel(op) {
  return { union: "Union", intersect: "Intersect", minus: "Minus (first − rest)" }[op] || op;
}

function updateOpButtons() {
  const enabled = selectedTopIds.size >= 2;
  document.querySelectorAll(".op-btn").forEach(btn => { btn.disabled = !enabled; });
}

// --- plain-language description --------------------------------------------------------

const JOIN_WORDS = {
  settheory: { union: "plus", intersect: "in common with", minus: "minus" },
  filter: { union: "or", intersect: "and", minus: "but not" },
};

function nodeLabel(node) {
  if (node.type === "group") return node.name;
  if (node.type === "ref") return node.name || `expression #${node.node_id}`;
  return String(node.type);
}

function describeNode(node, mode) {
  if (node.type !== "op") return nodeLabel(node);
  const word = JOIN_WORDS[mode][node.op];
  const parts = node.children.map(child => {
    const s = describeNode(child, mode);
    return child.type === "op" ? `(${s})` : s;
  });
  return parts.join(` ${word} `);
}

function updateTextRepresentation() {
  const out = document.getElementById("text-rep-output");

  if (canvasNodes.length === 0) {
    out.textContent = "—";
    return;
  }
  if (canvasNodes.length > 1) {
    out.textContent = "Combine all nodes into a single root to see a description.";
    return;
  }

  const root = canvasNodes[0];
  const body = describeNode(root, textMode);
  out.textContent = textMode === "filter" ? `member is in ${body}` : body;
}


// --- visual diagram (treemap: nested, tiled rounded rectangles) --------------
//
// Sets no longer overlap. Every branch of the expression is a rounded rectangle
// captioned top-left with its own set-theory text, and its operands tile the
// space inside it — so nesting and structure carry the meaning that overlapping
// geometry used to. The operations are stated three ways instead of being
// implied by the shapes: in the caption, by the operator glyph drawn in the
// gutter between operands, and by the branch's border colour.
//
// Two passes:
//
//   1. measureTree()  bottom-up. Each node reports the natural size it needs.
//                     A branch stacks its operands along one axis — alternating
//                     row/column by depth, which keeps deep trees from growing
//                     into a long thin strip — and widens itself if its caption
//                     is longer than the operands it describes.
//
//   2. placeTree()    top-down. Each branch hands its operands the space it
//                     actually got, split along the tiling axis in proportion to
//                     their natural sizes and stretched to fill across it. Tiles
//                     therefore abut exactly, with no gaps and no overlap.
//
// What a tiling cannot show is the *result*: with overlap, the filled region was
// literally the answer. Here the operands of a subtraction are instead hatched
// and dimmed to mark them as removed, and everything else reads as contributing.

// Op-nesting levels to draw. Past its limit the tiles get too small to caption,
// but where that point falls depends on the expression and the screen, so it is
// a control on the page rather than a fixed constant.
const DEPTH_LIMIT_MIN = 1, DEPTH_LIMIT_MAX = 10, DEPTH_LIMIT_DEFAULT = 5;
let maxDiagramDepth = DEPTH_LIMIT_DEFAULT;

const LEAF_H = 48;            // natural height of a leaf tile
const LEAF_MIN_W = 104;
const LEAF_FS = 12.5;
const LEAF_PAD_X = 11;
const MAX_LEAF_CHARS = 24;

const TILE_PAD = 12;          // padding inside a branch rectangle
const TILE_GAP = 26;          // gutter between siblings, sized to hold an operator glyph
const CAPTION_H = 21;
const OP_GLYPH_FS = 14;
const CORNER_R = 8, FRAME_R = 13;
const FRAME_LABEL_FS = 10.5, FRAME_LABEL_PAD_X = 12;
const MAX_OPERAND_CHARS = 16; // leaf names in a branch caption are shortened to this

// --- branch captions --------------------------------------------------------
// Every branch (op node) is captioned with a short text form of its own
// expression. Nested branches are referred to by a one-letter name rather than
// being inlined, so a caption never restates the whole tree — the named branch
// is drawn as its own rectangle right there in the picture.

const OP_SYMBOL = { union: "∪", intersect: "∩", minus: "∖" };
const OP_COLOR_VAR = { union: "var(--union)", intersect: "var(--intersect)", minus: "var(--minus)" };
const BRANCH_NAMES = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const ROOT_NAME = "Result";

// Depth-first, so names run A, B, C… in reading order down the diagram.
function nameBranches(root) {
  const names = {};
  let i = 0;
  const visit = node => {
    if (node.type !== "op") return;
    if (node !== root) names[node.id] = BRANCH_NAMES[i++ % BRANCH_NAMES.length];
    node.children.forEach(visit);
  };
  visit(root);
  if (root.type === "op") names[root.id] = ROOT_NAME;
  return names;
}

function operandText(node, names) {
  return node.type === "op" ? names[node.id] : truncate(nodeLabel(node), MAX_OPERAND_CHARS);
}

function branchCaption(node, names) {
  const joiner = ` ${OP_SYMBOL[node.op]} `;
  return `${names[node.id]} = ${node.children.map(c => operandText(c, names)).join(joiner)}`;
}

function monoTextWidth(text, fontSize) {
  return text.length * fontSize * 0.6;
}

function sansTextWidth(text, fontSize) {
  return text.length * fontSize * 0.55;
}

function leafKey(node) {
  return node.type === "group" ? `g:${node.dn}` : `x:${node.node_id}`;
}

function leafColor(key) {
  if (!leafColorMap[key]) {
    leafColorMap[key] = PALETTE[paletteIndex % PALETTE.length];
    paletteIndex++;
  }
  return leafColorMap[key];
}

function opDepth(node) {
  if (node.type !== "op") return 0;
  return 1 + Math.max(...node.children.map(opDepth));
}

// --- pass 1: measure --------------------------------------------------------
// Bottom-up. Returns the natural size of each subtree plus the tiling axis its
// operands will use, which pass 2 needs.

function measureTree(node, names, depth = 0) {
  if (node.type !== "op") {
    const text = truncate(nodeLabel(node), MAX_LEAF_CHARS);
    return {
      node, text, isLeaf: true,
      w: Math.max(LEAF_MIN_W, sansTextWidth(text, LEAF_FS) + LEAF_PAD_X * 2),
      h: LEAF_H,
    };
  }

  // Alternate the tiling axis by depth: a tree that always split the same way
  // would grow into an unreadable strip.
  const horizontal = depth % 2 === 0;
  const kids = node.children.map(c => measureTree(c, names, depth + 1));
  const gaps = TILE_GAP * (kids.length - 1);

  const sumW = kids.reduce((s, k) => s + k.w, 0);
  const sumH = kids.reduce((s, k) => s + k.h, 0);
  const innerW = horizontal ? sumW + gaps : Math.max(...kids.map(k => k.w));
  const innerH = horizontal ? Math.max(...kids.map(k => k.h)) : sumH + gaps;

  const caption = branchCaption(node, names);
  const captionW = monoTextWidth(caption, FRAME_LABEL_FS) + FRAME_LABEL_PAD_X * 2;

  return {
    node, kids, horizontal, caption, op: node.op,
    w: Math.max(innerW + TILE_PAD * 2, captionW),
    h: innerH + TILE_PAD * 2 + CAPTION_H,
  };
}

// --- pass 2: place ----------------------------------------------------------
// Top-down. Each node is handed the rectangle it actually occupies — which may
// be larger than its natural size, because a parent stretches its operands to
// fill. Collects flat draw lists rather than building another tree.

function placeTree(m, x, y, w, h, excluded, out) {
  if (m.isLeaf) {
    out.leaves.push({ node: m.node, text: m.text, rect: { x, y, w, h }, excluded });
    return;
  }

  out.frames.push({ rect: { x, y, w, h }, op: m.op, caption: m.caption, excluded });

  const innerX = x + TILE_PAD;
  const innerY = y + TILE_PAD + CAPTION_H;
  const innerW = w - TILE_PAD * 2;
  const innerH = h - TILE_PAD * 2 - CAPTION_H;

  const n = m.kids.length;
  const avail = (m.horizontal ? innerW : innerH) - TILE_GAP * (n - 1);
  const natural = m.kids.map(k => (m.horizontal ? k.w : k.h));
  const total = natural.reduce((s, v) => s + v, 0) || 1;

  let cursor = m.horizontal ? innerX : innerY;
  m.kids.forEach((k, i) => {
    const span = avail * (natural[i] / total);
    // In a subtraction every operand after the first is being removed, and so
    // is everything nested inside it.
    const kidExcluded = excluded || (m.op === "minus" && i > 0);

    placeTree(
      k,
      m.horizontal ? cursor : innerX,
      m.horizontal ? innerY : cursor,
      m.horizontal ? span : innerW,
      m.horizontal ? innerH : span,
      kidExcluded, out,
    );
    cursor += span;

    if (i < n - 1) {
      out.glyphs.push({
        op: m.op,
        x: m.horizontal ? cursor + TILE_GAP / 2 : innerX + innerW / 2,
        y: m.horizontal ? innerY + innerH / 2 : cursor + TILE_GAP / 2,
      });
      cursor += TILE_GAP;
    }
  });
}

// --- rendering --------------------------------------------------------------

function roundedRectSvg(r, radius, extra = "") {
  const rx = Math.min(radius, r.w / 3, r.h / 3);
  return `<rect x="${r.x.toFixed(1)}" y="${r.y.toFixed(1)}" width="${r.w.toFixed(1)}" ` +
    `height="${r.h.toFixed(1)}" rx="${rx.toFixed(1)}" ry="${rx.toFixed(1)}" ${extra}/>`;
}

function truncate(text, maxChars) {
  return text.length > maxChars ? text.slice(0, maxChars - 1) + "…" : text;
}

// Shrink a caption to fit its box before resorting to an ellipsis: a tile that
// got squeezed still deserves a readable label if one will fit at all.
function fitCaption(text, boxW, maxFs, charRatio) {
  const fs = Math.max(8, Math.min(maxFs, boxW / (text.length * charRatio)));
  return { fs, text: truncate(text, Math.max(3, Math.floor(boxW / (fs * charRatio)))) };
}

function updateVisualDiagram() {
  const container = document.getElementById("set-diagram");

  if (canvasNodes.length === 0) {
    container.innerHTML = '<p class="muted empty-hint">—</p>';
    return;
  }
  if (canvasNodes.length > 1) {
    container.innerHTML = '<p class="muted empty-hint">Combine all nodes into a single root to see a diagram.</p>';
    return;
  }

  const root = canvasNodes[0];
  const depth = opDepth(root);
  if (depth > maxDiagramDepth) {
    container.innerHTML =
      `<p class="muted empty-hint">This expression nests ${depth} levels deep, past the ` +
      `current limit of ${maxDiagramDepth}. Raise <em>max depth</em> above to draw it — ` +
      `the filter and description are exact either way.</p>`;
    return;
  }

  const names = nameBranches(root);
  const measured = measureTree(root, names);
  if (!(measured.w > 0) || !(measured.h > 0)) {
    container.innerHTML = '<p class="muted empty-hint">—</p>';
    return;
  }

  const out = { frames: [], leaves: [], glyphs: [] };
  placeTree(measured, 0, 0, measured.w, measured.h, false, out);

  diagramGen++;
  const hatchId = `vzhatch_${diagramGen}`;

  // Branch rectangles, outermost first so nested ones draw over their parent.
  const frameSvg = out.frames.map(f => {
    const color = OP_COLOR_VAR[f.op] || "var(--border)";
    const dash = f.excluded ? ` stroke-dasharray="5 4"` : "";
    const cap = fitCaption(f.caption, f.rect.w - FRAME_LABEL_PAD_X * 2, FRAME_LABEL_FS, 0.6);
    return roundedRectSvg(f.rect, FRAME_R,
        `fill="none" stroke="${color}" stroke-opacity="${f.excluded ? 0.4 : 0.55}" stroke-width="1.5"${dash}`) +
      `<text class="frame-label" x="${(f.rect.x + FRAME_LABEL_PAD_X).toFixed(1)}" ` +
      `y="${(f.rect.y + cap.fs + 6).toFixed(1)}" font-size="${cap.fs.toFixed(1)}" ` +
      `fill="${color}" fill-opacity="${f.excluded ? 0.6 : 1}">${escapeHtml(cap.text)}</text>`;
  }).join("");

  // Leaf tiles. A tile being subtracted is hatched and dimmed rather than
  // filled, since a tiling has no way to show it being cut out.
  const leafSvg = out.leaves.map(l => {
    const color = leafColor(leafKey(l.node));
    const body = l.excluded
      ? roundedRectSvg(l.rect, CORNER_R, `fill="${color}" fill-opacity="0.10" stroke="${color}" stroke-opacity="0.5" stroke-width="1.5" stroke-dasharray="5 4"`) +
        roundedRectSvg(l.rect, CORNER_R, `fill="url(#${hatchId})" stroke="none"`)
      : roundedRectSvg(l.rect, CORNER_R, `fill="${color}" fill-opacity="0.5" stroke="${color}" stroke-width="1.5"`);

    const cap = fitCaption(l.text, l.rect.w - LEAF_PAD_X * 2, LEAF_FS, 0.55);
    const label = `<text class="lozenge-label" x="${(l.rect.x + LEAF_PAD_X).toFixed(1)}" ` +
      `y="${(l.rect.y + cap.fs + 9).toFixed(1)}" font-size="${cap.fs.toFixed(1)}" ` +
      `fill-opacity="${l.excluded ? 0.55 : 1}">${escapeHtml(cap.text)}</text>`;
    return body + label;
  }).join("");

  // Operator glyphs, one per gutter between adjacent operands.
  const glyphSvg = out.glyphs.map(g =>
    `<text class="op-glyph" x="${g.x.toFixed(1)}" y="${g.y.toFixed(1)}" ` +
    `font-size="${OP_GLYPH_FS}" fill="${OP_COLOR_VAR[g.op] || "var(--muted)"}">${OP_SYMBOL[g.op] || "?"}</text>`
  ).join("");

  const pad = 14;
  const vw = measured.w + pad * 2, vh = measured.h + pad * 2;
  const svg = `
    <svg viewBox="${-pad} ${-pad} ${vw.toFixed(1)} ${vh.toFixed(1)}" width="${vw.toFixed(1)}" height="${vh.toFixed(1)}">
      <defs>
        <pattern id="${hatchId}" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <line x1="0" y1="0" x2="0" y2="7" stroke="var(--muted)" stroke-width="1.3" stroke-opacity="0.5"/>
        </pattern>
      </defs>
      <g>${frameSvg}</g>
      <g>${leafSvg}</g>
      <g>${glyphSvg}</g>
    </svg>`;

  container.innerHTML = svg;
}

// --- preview / compile --------------------------------------------------------

let lastFilter = "";

async function updatePreview() {
  const filterOut = document.getElementById("filter-output");
  const memberList = document.getElementById("member-list");
  const memberCount = document.getElementById("member-count");
  const copyBtn = document.getElementById("copy-btn");

  if (canvasNodes.length !== 1) {
    filterOut.textContent = canvasNodes.length === 0 ? "—" : "Combine all nodes into a single root to compile a filter.";
    memberList.innerHTML = '<p class="muted">Build an expression with a single root node to see a preview.</p>';
    memberCount.textContent = "";
    copyBtn.disabled = true;
    lastFilter = "";
    return;
  }

  // References are expanded server-side, so send the tree in its stored shape.
  const root = toStoredTree(canvasNodes[0]);

  try {
    const res = await fetch("/api/preview", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tree: root }),
    });
    const data = await res.json();
    if (data.error) throw new Error(data.error);

    filterOut.textContent = data.filter;
    lastFilter = data.filter;
    copyBtn.disabled = false;
    memberCount.textContent = `(${data.member_count})`;

    if (data.members.length === 0) {
      memberList.innerHTML = '<p class="muted">No members match this expression.</p>';
    } else {
      memberList.innerHTML = "";
      data.members.forEach(m => {
        const row = document.createElement("div");
        row.className = "member-row";
        row.innerHTML = `<span>${escapeHtml(m.name)}</span><span class="m-email">${escapeHtml(m.email)}</span>`;
        memberList.appendChild(row);
      });
    }
  } catch (err) {
    filterOut.textContent = `Error: ${err.message}`;
    memberList.innerHTML = "";
    memberCount.textContent = "";
    copyBtn.disabled = true;
    lastFilter = "";
  }
}

function copyFilter() {
  if (!lastFilter) return;
  navigator.clipboard.writeText(lastFilter);
  const btn = document.getElementById("copy-btn");
  const original = btn.textContent;
  btn.textContent = "Copied";
  setTimeout(() => { btn.textContent = original; }, 1200);
}

// --- utils --------------------------------------------------------------

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str ?? "";
  return div.innerHTML;
}
