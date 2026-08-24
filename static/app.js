// --- state -------------------------------------------------------------

let canvasNodes = [];      // top-level nodes currently on the canvas
let selectedTopIds = new Set();
let idCounter = 0;
const nextId = () => `n${++idCounter}`;
let textMode = "settheory"; // "settheory" | "filter"

// stable colors per leaf, keyed by group DN (or the raw filter text)
const leafColorMap = {};
const PALETTE = [
  "#5ec9a6", "#e8b34d", "#e8635c", "#6fa8dc", "#c088e0",
  "#e08fc0", "#8fd1e0", "#c9d15e", "#e0a26f", "#83e08f",
];
let paletteIndex = 0;
let diagramGen = 0; // bumped each render so the clipPath id is unique

// --- boot ----------------------------------------------------------------

document.addEventListener("DOMContentLoaded", () => {
  loadGroups();
  document.getElementById("clear-btn").addEventListener("click", clearCanvas);
  document.getElementById("add-raw-btn").addEventListener("click", addRawLeaf);
  document.getElementById("copy-btn").addEventListener("click", copyFilter);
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
});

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

// --- loading groups --------------------------------------------------------

async function loadGroups() {
  const listEl = document.getElementById("group-list");
  try {
    const res = await fetch("/api/groups");
    const data = await res.json();
    if (data.error) throw new Error(data.error);
    listEl.innerHTML = "";
    data.groups.forEach(g => {
      const item = document.createElement("div");
      item.className = "group-item";
      item.innerHTML = `<span class="g-name">${escapeHtml(g.name)}</span><span class="g-count">${g.member_count}</span>`;
      item.title = g.dn;
      item.addEventListener("click", () => addGroupLeaf(g));
      listEl.appendChild(item);
    });
    if (data.groups.length === 0) {
      listEl.innerHTML = '<p class="muted">No groups found.</p>';
    }
  } catch (err) {
    listEl.innerHTML = `<p class="muted">Could not load groups: ${escapeHtml(err.message)}</p>`;
  }
}

// --- canvas mutation --------------------------------------------------------

function addGroupLeaf(g) {
  canvasNodes.push({ id: nextId(), type: "group", dn: g.dn, name: g.name });
  renderCanvas();
}

function addRawLeaf() {
  const input = document.getElementById("raw-filter-input");
  const value = input.value.trim();
  if (!value) return;
  canvasNodes.push({ id: nextId(), type: "raw", filter: value });
  input.value = "";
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
}

function renderNode(node, isTop) {
  const el = document.createElement("div");
  el.className = "node";

  if (node.type === "group" || node.type === "raw") {
    el.classList.add("node-leaf");
    const checkboxHtml = isTop ? `<input type="checkbox" data-id="${node.id}">` : "";
    const removeHtml = isTop ? `<button class="remove-btn" data-id="${node.id}" title="Remove">✕</button>` : "";
    const label = node.type === "group" ? node.name : node.filter;
    const typeTag = node.type === "group" ? "group" : "raw";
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
  return node.type === "group" ? node.name : node.filter;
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
  return node.type === "group" ? `g:${node.dn}` : `r:${node.filter}`;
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
  const warning = document.getElementById("preview-warning");
  const copyBtn = document.getElementById("copy-btn");

  if (canvasNodes.length !== 1) {
    filterOut.textContent = canvasNodes.length === 0 ? "—" : "Combine all nodes into a single root to compile a filter.";
    memberList.innerHTML = '<p class="muted">Build an expression with a single root node to see a preview.</p>';
    memberCount.textContent = "";
    warning.hidden = true;
    copyBtn.disabled = true;
    lastFilter = "";
    return;
  }

  const root = canvasNodes[0];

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
    warning.hidden = !data.incomplete;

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
