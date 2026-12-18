// Builds the GitHub Pages site into site/_out from README.md, docs/*.md and CHANGELOG.md.
// Run: cd site && npm ci && npm run build. Pages use relative links, so the site works under
// any base path (a project site lives at /<repo>/).
import { readFileSync, writeFileSync, mkdirSync, cpSync, rmSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { Marked } from "marked";

const here = dirname(fileURLToPath(import.meta.url));
const repoDir = join(here, "..");
const out = join(here, "_out");
const REPO = "https://github.com/blam23/DoubleAgent";
const read = (p) => readFileSync(join(repoDir, p), "utf8").replace(/\r\n/g, "\n");
const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const version = /^version\s*=\s*"([^"]+)"/m.exec(read("Cargo.toml"))?.[1] ?? "";

// Docs that are part of the site, in sidebar order. Other files under docs/ (design plans,
// release notes drafts) stay in the repository; links to them go to GitHub.
const DOCS = [
  "cli", "config-and-policy", "detection", "rules", "outputs", "desktop-app", "vscode-extension",
  "architecture", "self-defense", "atlas-mapping", "building",
];

const slug = (text) =>
  text.toLowerCase().replace(/&[a-z]+;/g, "").replace(/[^\p{L}\p{N}\s_-]/gu, "").trim().replace(/\s+/g, "-");

// Where a repository-relative link from `fromFile` (e.g. "docs/cli.md") ends up. `root` is the
// prefix back to the site root from the page being rendered ("" or "../").
function mapLink(href, fromFile, root) {
  if (/^([a-z][a-z0-9+.-]*:|#|\/\/)/i.test(href)) return href;
  const [pathPart, hash = ""] = href.split("#");
  const frag = hash ? "#" + hash : "";
  if (!pathPart) return href;
  const target = posix.normalize(posix.join(posix.dirname(fromFile), pathPart));
  if (target === "README.md") return root + "index.html" + frag;
  if (target === "CHANGELOG.md") return root + "releases/" + frag;
  const m = /^docs\/([^/]+)\.md$/.exec(target);
  if (m && DOCS.includes(m[1])) return `${root}docs/${m[1]}.html${frag}`;
  if (target.startsWith("assets/")) return root + target;
  if (target.startsWith(".github/screens/")) return root + "screens/" + target.slice(".github/screens/".length);
  // A line anchor like #L425-L446 means a source file on GitHub.
  return `${REPO}/blob/main/${target}${frag}`;
}

// The text of inline tokens without their markup (already HTML-escaped by marked).
const plainText = (tokens) => tokens.map((t) => (t.tokens ? plainText(t.tokens) : t.text ?? "")).join("");
// The h2s of the page rendered last, for the "On this page" list.
let lastH2 = [];

function render(markdown, fromFile, root) {
  lastH2 = [];
  const marked = new Marked({ gfm: true });
  marked.use({
    renderer: {
      heading({ tokens, depth }) {
        const inner = this.parser.parseInline(tokens);
        const id = slug(plainText(tokens));
        if (depth === 2) lastH2.push({ id, text: plainText(tokens) });
        return `<h${depth} id="${id}"><a class="anchor" href="#${id}" aria-label="Link to this section">#</a>${inner}</h${depth}>\n`;
      },
      link({ href, title, tokens }) {
        const text = this.parser.parseInline(tokens);
        const to = mapLink(href, fromFile, root);
        return `<a href="${esc(to)}"${title ? ` title="${esc(title)}"` : ""}${/^https?:/.test(to) ? ' rel="noopener"' : ""}>${text}</a>`;
      },
      image({ href, title, text }) {
        return `<img src="${esc(mapLink(href, fromFile, root))}" alt="${esc(text)}"${title ? ` title="${esc(title)}"` : ""}>`;
      },
      html({ text }) {
        // Raw HTML in the README: point local src/href at the site.
        return text.replace(/(src|href)="([^"]+)"/g, (_, a, v) => `${a}="${esc(mapLink(v, fromFile, root))}"`);
      },
    },
  });
  return marked.parse(markdown);
}

// Release date: the commit date of the version's tag (older extension-only releases were tagged vscode-vX.Y.Z).
// Needs the tags, so CI checks out with fetch-depth: 0. No tag, no date.
function releaseDate(tag) {
  for (const name of [tag, "vscode-" + tag]) {
    try {
      const day = execFileSync("git", ["log", "-1", "--format=%cs", name], { cwd: repoDir, stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
      if (/^\d{4}-\d{2}-\d{2}$/.test(day)) return day;
    } catch { /* try the next name */ }
  }
  return null;
}
const prettyDate = (day) => new Date(day + "T00:00:00Z").toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

const titleOf = (md, fallback) => /^#\s+(.+)$/m.exec(md)?.[1].replace(/`/g, "") ?? fallback;

const NAV = [["index.html", "Home"], ["docs/", "Docs"], ["releases/", "Releases"]];

// "On this page": the h2s of the page rendered last.
const tocOf = () => {
  const items = lastH2.map(({ id, text }) => `<li><a href="#${id}">${text}</a></li>`);
  return items.length > 2 ? `<aside class="toc"><h2>On this page</h2><ul>${items.join("")}</ul></aside>` : "";
};

const COPY_JS = `document.querySelectorAll("pre").forEach(function (pre) {
  var b = document.createElement("button");
  b.className = "copy"; b.type = "button"; b.textContent = "Copy";
  b.onclick = function () {
    navigator.clipboard.writeText(pre.innerText.trim()).then(function () {
      b.textContent = "Copied"; setTimeout(function () { b.textContent = "Copy"; }, 1500);
    });
  };
  pre.appendChild(b);
});
(function () {
  // phones: a hamburger button opens the nav as a dropdown (the CSS only hides the nav once this has run)
  var top = document.querySelector(".top"), nav = top && top.querySelector("nav");
  if (!nav) return;
  var btn = document.createElement("button");
  btn.type = "button"; btn.className = "nav-toggle"; btn.setAttribute("aria-label", "Menu"); btn.setAttribute("aria-expanded", "false");
  btn.innerHTML = "<span></span><span></span><span></span>";
  function set(open) { top.classList.toggle("open", open); btn.setAttribute("aria-expanded", String(open)); }
  btn.onclick = function () { set(!top.classList.contains("open")); };
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") set(false); });
  document.addEventListener("click", function (e) { if (!top.contains(e.target)) set(false); });
  matchMedia("(min-width: 721px)").addEventListener("change", function () { set(false); });
  top.appendChild(btn);
  top.classList.add("has-menu");
})();
(function () {
  var nav = document.querySelector(".top nav");
  if (!nav) return;
  var root = document.documentElement;
  var ICONS = {
    auto: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>',
    light: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
    dark: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>'
  };
  var LABELS = { auto: "Auto (follow system)", light: "Light", dark: "Dark" };
  var group = document.createElement("div");
  group.className = "theme-switch"; group.setAttribute("role", "group"); group.setAttribute("aria-label", "Theme");
  var buttons = {};
  function current() { return root.dataset.theme === "light" || root.dataset.theme === "dark" ? root.dataset.theme : "auto"; }
  function paint() { Object.keys(buttons).forEach(function (k) { buttons[k].setAttribute("aria-pressed", String(k === current())); }); }
  function choose(k) {
    if (k === "auto") { delete root.dataset.theme; } else { root.dataset.theme = k; }
    try { if (k === "auto") localStorage.removeItem("theme"); else localStorage.setItem("theme", k); } catch (e) {}
    paint();
  }
  ["auto", "light", "dark"].forEach(function (k) {
    var b = document.createElement("button");
    b.type = "button"; b.innerHTML = ICONS[k]; b.title = LABELS[k]; b.setAttribute("aria-label", LABELS[k]);
    b.onclick = function () { choose(k); };
    buttons[k] = b; group.appendChild(b);
  });
  nav.appendChild(group);
  paint();
})();
`;

function page({ root, title, body, active, side = "", description = "", hero = "", toc = "" }) {
  const nav = NAV.map(([href, label]) => `<a href="${root}${href}"${label === active ? ' aria-current="page"' : ""}>${label}</a>`).join("");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
${description ? `<meta name="description" content="${esc(description)}">` : ""}
<script>try{var t=localStorage.getItem("theme");if(t==="light"||t==="dark")document.documentElement.dataset.theme=t}catch(e){}</script>
<link rel="icon" type="image/svg+xml" href="${root}assets/icons/doubleagent-jade.svg">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Funnel+Display:wght@300..800&family=Atkinson+Hyperlegible+Next:ital,wght@0,200..800;1,200..800&display=swap" rel="stylesheet">
<link rel="stylesheet" href="${root}style.css">
</head>
<body>
<div class="bgfx" aria-hidden="true"></div>
<header class="top">
  <a class="brand" href="${root}index.html"><img src="${root}assets/icons/doubleagent-jade.svg" alt="" width="28" height="28">DoubleAgent</a>
  <nav>${nav}<a href="${REPO}" rel="noopener">GitHub</a></nav>
</header>
${hero}
<div class="layout${side ? " has-side" : ""}${toc ? " has-toc" : ""}">
${side ? `<aside class="side">${side}</aside>` : ""}
<main class="content">
${body}
</main>
${toc}
</div>
<footer>DoubleAgent ${esc(version)} · <a href="${REPO}/blob/main/LICENSE" rel="noopener">License</a> · <a href="${REPO}" rel="noopener">Source</a></footer>
<script>${COPY_JS}</script>
</body>
</html>
`;
}

const write = (rel, text) => {
  mkdirSync(dirname(join(out, rel)), { recursive: true });
  writeFileSync(join(out, rel), text);
};

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
cpSync(join(repoDir, "assets"), join(out, "assets"), { recursive: true });
cpSync(join(repoDir, ".github/screens"), join(out, "screens"), { recursive: true });
cpSync(join(here, "style.css"), join(out, "style.css"));
cpSync(join(here, "hero-fx.js"), join(out, "hero-fx.js"));
// Low-poly mesh: a jittered grid, each cell split into two triangles, shaded dark to light from the top left.
function lowPoly(dark) {
  let seed = 20260115;
  const rnd = () => (seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 4294967296;
  const W = 1600, H = 1000, cols = 8, rows = 5, cw = W / cols, ch = H / rows;
  const pts = [];
  for (let r = 0; r <= rows; r++) {
    pts.push([]);
    for (let c = 0; c <= cols; c++) {
      const jx = c === 0 || c === cols ? 0 : (rnd() - 0.5) * cw * 0.8, jy = r === 0 || r === rows ? 0 : (rnd() - 0.5) * ch * 0.8;
      pts[r].push([c * cw + jx, r * ch + jy]);
    }
  }
  const tris = [];
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) {
      const tl = pts[r][c], tr = pts[r][c + 1], bl = pts[r + 1][c], br = pts[r + 1][c + 1];
      if (rnd() < 0.5) tris.push([tl, tr, br], [tl, br, bl]); else tris.push([tl, tr, bl], [tr, br, bl]);
    }
  }
  const polys = tris.map((t) => {
    const x = (t[0][0] + t[1][0] + t[2][0]) / 3, y = (t[0][1] + t[1][1] + t[2][1]) / 3;
    const light = 1 - (x / W * 0.6 + y / H * 0.4);
    const l = dark ? 6 + light * 8 + (rnd() - 0.5) * 5 : 88 + light * 5 + (rnd() - 0.5) * 4;
    const fill = "hsl(152 " + (dark ? 32 : 28) + "% " + l.toFixed(1) + "%)";
    const d = t.map((p) => p[0].toFixed(1) + "," + p[1].toFixed(1)).join(" ");
    return '<polygon points="' + d + '" fill="' + fill + '" stroke="' + fill + '" stroke-width="0.8" stroke-linejoin="round"/>';
  });
  return '<svg xmlns="http://www.w3.org/2000/svg" width="' + W + '" height="' + H + '" viewBox="0 0 ' + W + " " + H + '" preserveAspectRatio="xMidYMid slice">' + polys.join("") + "</svg>";
}
writeFileSync(join(out, "lowpoly-dark.svg"), lowPoly(true));
writeFileSync(join(out, "lowpoly-light.svg"), lowPoly(false));
write(".nojekyll", "");

// Home: the README.
{
  const md = read("README.md");
  const desc = /^DoubleAgent finds[^\n]*/m.exec(md)?.[0].replace(/[*`]/g, "") ?? "";
  const latest = parseChangelog().find((r) => r.released);
  const rest = md.replace(/^<p align="center">[\s\S]*?<\/p>\s*/, "").replace(/^# .*\n+/, "").replace(/^DoubleAgent finds[^\n]*\n+/m, "");
  // The README's opening sentence, reworded for the page: the specifics become hover tooltips.
  const ico = (d, size = 18, dy = 0) => `<svg class="bi" viewBox="0 0 24 24" width="${size}" height="${size}" style="${dy ? `transform:translateY(${dy}px)` : ""}" fill="currentColor" aria-hidden="true">${d}</svg>`;
  const hero = `<section class="hero"><canvas class="hero-fx" aria-hidden="true"></canvas><div class="hero-in">
  <img class="hero-logo" src="assets/icons/doubleagent-jade.svg" alt="" width="132" height="132">
  <h1>DoubleAgent</h1>
  <p class="tag">The rogue <code>AGENTS.md</code> sentinel</p>
  <p class="sub">Finds the files that steer your AI coding agents, and tells you which ones you shouldn't trust.</p>
  <p class="cta"><a class="btn primary" href="${REPO}/releases/latest" rel="noopener">Download${latest ? " " + esc(latest.name) : ""}</a><a class="btn" href="docs/">Read the docs</a><a class="btn" href="releases/">Change log</a></p>
  <p class="cta links"><a class="btn" href="${REPO}" rel="noopener">${ico('<path transform="scale(1.5)" d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/>')}GitHub</a><a class="btn" href="https://marketplace.visualstudio.com/items?itemName=doubleagent.doubleagent" rel="noopener">${ico('<path stroke="currentColor" stroke-width="1.1" stroke-linejoin="round" fill-rule="evenodd" d="M16 3l4 2v14l-4 2-8-7.2-3 2.2-1.5-.8V9.3L5 8.5l3 2.2zM16 7.5 10.5 12l5.5 4.5zM4.7 10.6 7.4 12.4 4.7 14.2z"/>')}VS Code</a><a class="btn" href="https://open-vsx.org/extension/DoubleAgent/doubleagent" rel="noopener">${ico('<path stroke="currentColor" stroke-width="1.1" stroke-linejoin="round" d="M5 3h6l4 6H9zM10 12h5l-4 7H6zM18.5 13l3 5-3 5-3-5z"/>')}Open VSX</a></p>
</div></section><script src="hero-fx.js" defer></script>`;
  // The three risks, as cards.
  const icon = (d) => `<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
  const cards = `<ul class="risks">
  <li><span class="ico">${icon('<path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>')}</span><b>Content</b><span>What the file says: static rules and a local ML classifier.</span></li>
  <li><span class="ico">${icon('<circle cx="6" cy="6" r="2.5"/><circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="9" r="2.5"/><path d="M6 8.5v7M18 11.5c0 4-6 2-11 5"/>')}</span><b>Provenance</b><span>Where it came from: git state, downloads, vendor folders, change history.</span></li>
  <li><span class="ico">${icon('<path d="M12 3 3 8l9 5 9-5z"/><path d="m3 13 9 5 9-5M3 17.5l9 5 9-5" opacity=".55"/>')}</span><b>Shadow</b><span>What it overrides: nested files that take over trusted parent instructions.</span></li>
</ul>`;
  const body = `<p class="lead">Every file is scored on three independent risks.</p>${cards}
` + render(rest, "README.md", "");
  write("index.html", page({ root: "", title: "DoubleAgent: rogue AGENTS.md sentinel", active: "Home", description: desc, hero, body }));
}

// Docs.
const docMeta = DOCS.map((name) => {
  const md = read(`docs/${name}.md`);
  return { name, md, title: titleOf(md, name), blurb: /^(?!#|```|\||-|\*|>|\d+\.)(\S[^\n]*)$/m.exec(md)?.[1].replace(/[*`_]|\[([^\]]+)\]\([^)]*\)/g, "$1") ?? "" };
});
const docSide = (cur) =>
  `<h2>Docs</h2><ul>${docMeta.map((d) => `<li><a href="${d.name}.html"${d.name === cur ? ' aria-current="page"' : ""}>${esc(d.title)}</a></li>`).join("")}</ul>`;
for (const [i, d] of docMeta.entries()) {
  const prev = docMeta[i - 1], next = docMeta[i + 1];
  const pn = `<nav class="pn">${prev ? `<a href="${prev.name}.html"><small>Previous</small>${esc(prev.title)}</a>` : "<span></span>"}${next ? `<a class="next" href="${next.name}.html"><small>Next</small>${esc(next.title)}</a>` : ""}</nav>`;
  const html = render(d.md, `docs/${d.name}.md`, "../");
  write(`docs/${d.name}.html`, page({
    root: "../", title: `${d.title} · DoubleAgent`, active: "Docs", description: d.blurb, side: docSide(d.name), toc: tocOf(),
    body: html + pn + `<p class="edit"><a href="${REPO}/edit/main/docs/${d.name}.md" rel="noopener">Edit this page on GitHub</a></p>`,
  }));
}
write("docs/index.html", page({
  root: "../", title: "Documentation · DoubleAgent", active: "Docs", side: docSide(""),
  body: `<h1>Documentation</h1>\n<p class="lead">How to run, configure and extend DoubleAgent.</p>\n<ul class="cards">${docMeta.map((d) => `<li><a href="${d.name}.html"><b>${esc(d.title)}</b><span>${esc(d.blurb)}</span></a></li>`).join("")}</ul>`,
}));

// Releases: one section per version in CHANGELOG.md.
function parseChangelog() {
  const text = read("CHANGELOG.md");
  const parts = text.split(/^## (.+)$/m);
  const intro = parts[0].replace(/^# .*\n/, "").trim();
  const releases = [];
  for (let i = 1; i < parts.length; i += 2) {
    const name = parts[i].trim();
    releases.push({ name, id: name.replace(/\s+/g, "-"), body: parts[i + 1].trim(), released: /^v?\d/.test(name) });
  }
  releases.intro = intro;
  return releases;
}
{
  const releases = parseChangelog();
  const latestReleased = releases.find((r) => r.released);
  const side = `<h2>Versions</h2><ul>${releases.map((r) => `<li><a href="#${r.id}">${esc(r.name)}</a></li>`).join("")}</ul>`;
  const sections = releases.map((r) => {
    const tag = r.name.split(/\s/)[0];
    const isLatest = r === latestReleased;
    const links = r.released
      ? `<p class="rel-links"><a href="${REPO}/releases/tag/${esc(tag)}" rel="noopener">Download ${esc(tag)}</a>${isLatest ? '<span class="badge">Latest</span>' : ""}</p>`
      : `<p class="rel-links"><span class="badge">Unreleased</span></p>`;
    const inner = render(r.body, "CHANGELOG.md", "../").replace(/<(\/?)h([1-5])\b/g, (_, s, n) => `<${s}h${Math.min(6, +n + 1)}`);
    const date = r.released ? releaseDate(tag) : null;
    return `<section class="release${isLatest ? " newest" : ""}" id="${r.id}"><header><div class="rel-title"><h2><a class="anchor" href="#${r.id}" aria-label="Link to this release">#</a>${esc(r.name)}</h2>${date ? `<time datetime="${date}">${prettyDate(date)}</time>` : ""}</div>${links}</header>\n${inner}</section>`;
  });
  write("releases/index.html", page({
    root: "../", title: "Releases · DoubleAgent", active: "Releases", side,
    description: "DoubleAgent release notes and change logs",
    body: `<h1>Releases</h1>\n${render(releases.intro, "CHANGELOG.md", "../")}<p>Archives, the desktop app and the VS Code extension packages are attached to each <a href="${REPO}/releases" rel="noopener">GitHub Release</a>.</p>\n${sections.join("\n")}`,
  }));
}

console.log(`site built in ${out}`);
