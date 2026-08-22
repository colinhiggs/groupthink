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
});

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


// --- visual diagram (nested, overlapping rounded rectangles) -----------------
//
// Geometry is exact axis-aligned rectangle math, done up front in JS — no SVG
// mask tricks. Three passes:
//
//   1. layoutTree()     turns the expression tree into a "positioned tree":
//                       every leaf gets an {x,y,w,h} rect in a shared frame,
//                       and every *nested* op node additionally gets a `frame`
//                       rect — the larger containing rectangle that denotes
//                       bracketing, drawn around that sub-expression's own
//                       diagram exactly where the text form would show parens.
//
//   2. computeRegions() walks the positioned tree and returns the exact
//                       rectangle fragments of the resulting set: real
//                       intersection rects for "intersect", and the standard
//                       rectangle-subtraction decomposition (up to 4 pieces)
//                       for "minus", so a subtraction leaves a genuine gap.
//
//   3. render           fragments are drawn as *sharp* rects inside a clipPath
//                       built from the source rectangles' rounded outlines.
//                       Outer edges therefore follow the rounded corners while
//                       internal cut edges stay crisp — which is what makes a
//                       bite read as a bite. A single opacity is applied to the
//                       whole group, so overlapping union pieces never stack
//                       into a darker patch.

const MAX_DIAGRAM_DEPTH = 3; // op-nesting levels; beyond this the picture stops being legible

// Sizes are derived from position in the expression tree, and the horizontal
// and vertical factors differ deliberately so rectangles vary on both axes.
const BASE_W = 158, BASE_H = 74;
const DEPTH_SCALE_X = 0.90, DEPTH_SCALE_Y = 0.84; // deeper in the tree => smaller
const SUBTRACT_SCALE_X = 0.62, SUBTRACT_SCALE_Y = 0.58; // operands being subtracted are drawn smaller
const FRAME_PAD = 15, FRAME_LABEL_H = 17;
const CORNER_R = 9, FRAME_R = 14;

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

// Width and height use different cycles of the sibling index, so a rectangle's
// aspect ratio changes with its place in the tree rather than just its scale.
function leafSize(depth, index) {
  const wVar = 1 + 0.18 * ((index % 3) - 1);
  const hVar = 1 + 0.15 * (((index + 1) % 3) - 1);
  return {
    w: BASE_W * Math.pow(DEPTH_SCALE_X, depth) * wVar,
    h: BASE_H * Math.pow(DEPTH_SCALE_Y, depth) * hVar,
  };
}

// --- rectangle math ---------------------------------------------------------

function rectIntersect(a, b) {
  const x = Math.max(a.x, b.x), y = Math.max(a.y, b.y);
  const x2 = Math.min(a.x + a.w, b.x + b.w), y2 = Math.min(a.y + a.h, b.y + b.h);
  if (x2 <= x || y2 <= y) return null;
  return { x, y, w: x2 - x, h: y2 - y };
}

// a minus b, as up to 4 rectangles exactly tiling the remainder of a.
function subtractRectFromRect(a, b) {
  const i = rectIntersect(a, b);
  if (!i) return [a];
  const pieces = [];
  if (i.y > a.y) pieces.push({ x: a.x, y: a.y, w: a.w, h: i.y - a.y });
  if (i.y + i.h < a.y + a.h) pieces.push({ x: a.x, y: i.y + i.h, w: a.w, h: (a.y + a.h) - (i.y + i.h) });
  if (i.x > a.x) pieces.push({ x: a.x, y: i.y, w: i.x - a.x, h: i.h });
  if (i.x + i.w < a.x + a.w) pieces.push({ x: i.x + i.w, y: i.y, w: (a.x + a.w) - (i.x + i.w), h: i.h });
  return pieces.filter(p => p.w > 0.01 && p.h > 0.01);
}

// --- positioned-tree helpers ------------------------------------------------

function translateTree(node, dx, dy) {
  if (node.type === "op") {
    const t = { ...node, children: node.children.map(c => translateTree(c, dx, dy)) };
    if (node.frame) t.frame = { x: node.frame.x + dx, y: node.frame.y + dy, w: node.frame.w, h: node.frame.h };
    return t;
  }
  return { ...node, rect: { x: node.rect.x + dx, y: node.rect.y + dy, w: node.rect.w, h: node.rect.h } };
}

function scaleTreeXY(node, fx, fy) {
  const s = r => ({ x: r.x * fx, y: r.y * fy, w: r.w * fx, h: r.h * fy });
  if (node.type === "op") {
    const t = { ...node, children: node.children.map(c => scaleTreeXY(c, fx, fy)) };
    if (node.frame) t.frame = s(node.frame);
    return t;
  }
  return { ...node, rect: s(node.rect) };
}

function boundsOfForest(nodes) {
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  const take = r => {
    minX = Math.min(minX, r.x); minY = Math.min(minY, r.y);
    maxX = Math.max(maxX, r.x + r.w); maxY = Math.max(maxY, r.y + r.h);
  };
  const visit = n => {
    if (n.type === "op") {
      if (n.frame) take(n.frame);
      n.children.forEach(visit);
      return;
    }
    take(n.rect);
  };
  nodes.forEach(visit);
  return { minX, minY, maxX, maxY };
}

// Wrap a laid-out sub-expression in its bracketing frame: a larger rectangle
// containing that sub-expression's whole diagram.
function frameWrap(cl) {
  const w = cl.w + FRAME_PAD * 2;
  const h = cl.h + FRAME_PAD * 2 + FRAME_LABEL_H;
  const inner = translateTree(cl.node, FRAME_PAD, FRAME_PAD + FRAME_LABEL_H);
  return { w, h, node: { ...inner, frame: { x: 0, y: 0, w, h } } };
}

// --- layout -----------------------------------------------------------------
// Returns { w, h, node } with every rect resolved into this subtree's own
// local 0..w / 0..h frame.

function layoutTree(node, depth = 0, index = 0) {
  if (node.type !== "op") {
    const { w, h } = leafSize(depth, index);
    return { w, h, node: { ...node, rect: { x: 0, y: 0, w, h } } };
  }

  // Lay out each child, bracketing any child that is itself an expression.
  let childLayouts = node.children.map((c, i) => {
    const cl = layoutTree(c, depth + 1, i);
    return c.type === "op" ? frameWrap(cl) : cl;
  });

  // Operands after the first in a subtraction are drawn smaller, so they read
  // as taking a bite out of the left-hand set rather than engulfing it.
  if (node.op === "minus") {
    childLayouts = childLayouts.map((cl, i) => {
      if (i === 0) return cl;
      return {
        w: cl.w * SUBTRACT_SCALE_X,
        h: cl.h * SUBTRACT_SCALE_Y,
        node: scaleTreeXY(cl.node, SUBTRACT_SCALE_X, SUBTRACT_SCALE_Y),
      };
    });
  }

  let placed;
  if (node.op === "minus") {
    const anchor = childLayouts[0];
    const rest = childLayouts.slice(1);
    placed = [anchor.node];
    // Bite from an edge, not the middle: a subtracted rect straddling the
    // anchor's boundary cuts a notch out of it, which reads as "minus".
    // Centring it inside would leave a donut, which reads as a hole in a set
    // rather than a chunk taken off it.
    const INSIDE = 0.55; // fraction of the subtracted rect that sits inside the anchor
    const SIDES = ["right", "bottom", "top", "left"];
    rest.forEach((r, i) => {
      const side = SIDES[i % SIDES.length];
      let dx, dy;
      if (side === "right") {
        dx = anchor.w - r.w * INSIDE;
        dy = (anchor.h - r.h) / 2;
      } else if (side === "bottom") {
        dx = (anchor.w - r.w) / 2;
        dy = anchor.h - r.h * INSIDE;
      } else if (side === "top") {
        dx = (anchor.w - r.w) / 2;
        dy = -r.h * (1 - INSIDE);
      } else {
        dx = -r.w * (1 - INSIDE);
        dy = (anchor.h - r.h) / 2;
      }
      placed.push(translateTree(r.node, dx, dy));
    });
  } else {
    // union / intersect: a row where each child overlaps the previous one.
    // intersect overlaps harder and centre-aligns, so the shared band is
    // always non-empty and reads clearly as "in common with".
    const overlapFrac = node.op === "union" ? 0.28 : 0.50;
    const maxH = Math.max(...childLayouts.map(c => c.h));
    let cursorX = 0;
    placed = childLayouts.map((c, i) => {
      const centred = (maxH - c.h) / 2;
      const dy = node.op === "intersect" ? centred : centred + (i % 2 === 0 ? -1 : 1) * maxH * 0.10;
      const t = translateTree(c.node, cursorX, dy);
      cursorX += c.w * (1 - overlapFrac);
      return t;
    });
  }

  const { minX, minY, maxX, maxY } = boundsOfForest(placed);
  const normalized = placed.map(t => translateTree(t, -minX, -minY));
  return { w: maxX - minX, h: maxY - minY, node: { type: "op", op: node.op, children: normalized } };
}

// --- resulting region -------------------------------------------------------
// Exact rectangle fragments, each tagged with the leaves that contributed.

function computeRegions(node) {
  if (node.type !== "op") {
    return [{ rect: node.rect, sources: [leafKey(node)] }];
  }
  if (node.op === "union") {
    return node.children.flatMap(computeRegions);
  }
  if (node.op === "intersect") {
    let acc = computeRegions(node.children[0]);
    for (let i = 1; i < node.children.length; i++) {
      const next = computeRegions(node.children[i]);
      const merged = [];
      acc.forEach(a => next.forEach(b => {
        const ix = rectIntersect(a.rect, b.rect);
        if (ix) merged.push({ rect: ix, sources: [...a.sources, ...b.sources] });
      }));
      acc = merged;
    }
    return acc;
  }
  if (node.op === "minus") {
    let acc = computeRegions(node.children[0]);
    for (let i = 1; i < node.children.length; i++) {
      const sub = computeRegions(node.children[i]);
      const next = [];
      acc.forEach(a => {
        let pieces = [a.rect];
        sub.forEach(s => { pieces = pieces.flatMap(p => subtractRectFromRect(p, s.rect)); });
        pieces.forEach(p => next.push({ rect: p, sources: a.sources }));
      });
      acc = next;
    }
    return acc;
  }
  throw new Error(`Unknown op: ${node.op}`);
}

// --- colour -----------------------------------------------------------------

function hexToRgb(hex) {
  const n = parseInt(hex.slice(1), 16);
  return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255 };
}

function blendColor(sources) {
  const colors = [...new Set(sources)].map(k => hexToRgb(leafColor(k)));
  const avg = c => Math.round(colors.reduce((s, rgb) => s + rgb[c], 0) / colors.length);
  return `rgb(${avg("r")}, ${avg("g")}, ${avg("b")})`;
}

// --- collection -------------------------------------------------------------

function collectLeafOccurrences(node, out) {
  if (node.type === "op") { node.children.forEach(c => collectLeafOccurrences(c, out)); return; }
  out.push(node);
}

function collectFrames(node, out) {
  if (node.type !== "op") return;
  if (node.frame) out.push({ frame: node.frame, op: node.op });
  node.children.forEach(c => collectFrames(c, out));
}

// --- rendering --------------------------------------------------------------

function roundedRectSvg(r, radius, extra = "") {
  const rx = Math.min(radius, r.w / 3, r.h / 3);
  return `<rect x="${r.x}" y="${r.y}" width="${r.w}" height="${r.h}" rx="${rx}" ry="${rx}" ${extra}/>`;
}

function sharpRectSvg(r, extra = "") {
  return `<rect x="${r.x}" y="${r.y}" width="${r.w}" height="${r.h}" ${extra}/>`;
}

function fitLabel(text, boxW, fontSize) {
  const maxChars = Math.max(3, Math.floor(boxW / (fontSize * 0.58)));
  return text.length > maxChars ? text.slice(0, maxChars - 1) + "…" : text;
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
  if (depth > MAX_DIAGRAM_DEPTH) {
    container.innerHTML =
      `<p class="muted empty-hint">This expression nests ${depth} levels deep. Past ${MAX_DIAGRAM_DEPTH}, ` +
      `the nested rectangles get too small to label and the picture stops being useful — ` +
      `the filter and description above are still exact.</p>`;
    return;
  }

  const { w, h, node: positioned } = layoutTree(root);
  if (!(w > 0) || !(h > 0)) {
    container.innerHTML = '<p class="muted empty-hint">—</p>';
    return;
  }

  diagramGen++;
  const clipId = `vzclip_${diagramGen}`;
  const pad = 18;

  const occurrences = [];
  collectLeafOccurrences(positioned, occurrences);
  const frames = [];
  collectFrames(positioned, frames);

  // bracketing frames: the containing rectangle for each nested sub-expression
  const frameSvg = frames.map(f =>
    roundedRectSvg(f.frame, FRAME_R,
      `fill="none" stroke="var(--border)" stroke-width="1.5"`) +
    `<text class="frame-label" x="${f.frame.x + 12}" y="${f.frame.y + 13}">${opLabel(f.op)}</text>`
  ).join("");

  // faint outline of every source rectangle, for context
  const backgrounds = occurrences.map(node => {
    const color = leafColor(leafKey(node));
    return roundedRectSvg(node.rect, CORNER_R,
      `fill="${color}" fill-opacity="0.08" stroke="${color}" stroke-width="1.5" stroke-dasharray="4 3"`);
  }).join("");

  // clip to the union of the rounded source rectangles, so outer edges stay
  // rounded while the internal cuts from a subtraction stay sharp
  const clipShapes = occurrences.map(node => roundedRectSvg(node.rect, CORNER_R)).join("");

  const fragments = computeRegions(positioned);
  const fragmentSvg = fragments.map(f =>
    sharpRectSvg(f.rect, `fill="${blendColor(f.sources)}" fill-opacity="1"`)
  ).join("");

  // Labels sit at each rectangle's top-left rather than its centre, and
  // alternate top/bottom between siblings: heavily overlapping rects would
  // otherwise stack their labels on top of one another.
  const labels = occurrences.map((node, i) => {
    const label = node.type === "group" ? node.name : node.filter;
    const fs = Math.max(9, Math.min(12.5, node.rect.h * 0.24));
    const x = node.rect.x + 11;
    const y = i % 2 === 0 ? node.rect.y + fs + 7 : node.rect.y + node.rect.h - 8;
    return `<text class="lozenge-label" x="${x.toFixed(1)}" y="${y.toFixed(1)}" font-size="${fs.toFixed(1)}" ` +
      `text-anchor="start">${escapeHtml(fitLabel(label, node.rect.w - 18, fs))}</text>`;
  }).join("");

  const vw = w + pad * 2, vh = h + pad * 2;
  const svg = `
    <svg viewBox="${-pad} ${-pad} ${vw} ${vh}" width="${vw}" height="${vh}">
      <defs><clipPath id="${clipId}">${clipShapes}</clipPath></defs>
      <g>${frameSvg}</g>
      <g>${backgrounds}</g>
      <g clip-path="url(#${clipId})" style="opacity:0.62">${fragmentSvg}</g>
      <g>${labels}</g>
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
