// Builds the GitHub Pages site into site/_out from README.md, docs/*.md and CHANGELOG.md.
// Run: cd site && npm ci && npm run build. Pages use relative links, so the site works under
// any base path (a project site lives at /<repo>/).
import { readFileSync, writeFileSync, mkdirSync, cpSync, rmSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import { Marked } from "marked";

const here = dirname(fileURLToPath(import.meta.url));
const repoDir = join(here, "..");
const out = join(here, "_out");
const REPO = "https://github.com/blam23/DoubleAgent";
const read = (p) => readFileSync(join(repoDir, p), "utf8");
const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const version = /^version\s*=\s*"([^"]+)"/m.exec(read("Cargo.toml"))?.[1] ?? "";

// Docs that are part of the site, in sidebar order. Other files under docs/ (design plans,
// release notes drafts) stay in the repository; links to them go to GitHub.
const DOCS = [
  "cli", "config-and-policy", "detection", "rules", "outputs", "desktop-app", "vscode-extension",
  "architecture", "self-defense", "atlas-mapping", "building",
];

const slug = (text) =>
  text.toLowerCase().replace(/<[^>]*>/g, "").replace(/&[a-z]+;/g, "").replace(/[^\p{L}\p{N}\s_-]/gu, "").trim().replace(/\s+/g, "-");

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

function render(markdown, fromFile, root) {
  const marked = new Marked({ gfm: true });
  marked.use({
    renderer: {
      heading({ tokens, depth }) {
        const inner = this.parser.parseInline(tokens);
        const id = slug(inner);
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

const titleOf = (md, fallback) => /^#\s+(.+)$/m.exec(md)?.[1].replace(/`/g, "") ?? fallback;

const NAV = [["index.html", "Home"], ["docs/", "Docs"], ["releases/", "Releases"]];

function page({ root, title, body, active, side = "", description = "" }) {
  const nav = NAV.map(([href, label]) => `<a href="${root}${href}"${label === active ? ' aria-current="page"' : ""}>${label}</a>`).join("");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
${description ? `<meta name="description" content="${esc(description)}">` : ""}
<link rel="icon" type="image/svg+xml" href="${root}assets/icons/doubleagent-jade.svg">
<link rel="stylesheet" href="${root}style.css">
</head>
<body>
<header class="top">
  <a class="brand" href="${root}index.html"><img src="${root}assets/icons/doubleagent-jade.svg" alt="" width="28" height="28">DoubleAgent</a>
  <nav>${nav}<a href="${REPO}" rel="noopener">GitHub</a></nav>
</header>
<div class="layout${side ? " has-side" : ""}">
${side ? `<aside class="side">${side}</aside>` : ""}
<main class="content">
${body}
</main>
</div>
<footer>DoubleAgent ${esc(version)} · <a href="${REPO}/blob/main/LICENSE" rel="noopener">License</a> · <a href="${REPO}" rel="noopener">Source</a></footer>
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
write(".nojekyll", "");

// Home: the README.
{
  const md = read("README.md");
  const desc = /^DoubleAgent finds[^\n]*/m.exec(md)?.[0].replace(/[*`]/g, "") ?? "";
  const latest = parseChangelog()[0];
  const banner = latest
    ? `<p class="latest">Latest: <a href="releases/#${latest.id}"><b>${esc(latest.name)}</b></a> · <a href="releases/">all releases and change logs</a> · <a href="${REPO}/releases/latest" rel="noopener">download</a></p>\n`
    : "";
  write("index.html", page({ root: "", title: "DoubleAgent: rogue AGENTS.md sentinel", active: "Home", description: desc, body: banner + render(md, "README.md", "") }));
}

// Docs.
const docMeta = DOCS.map((name) => {
  const md = read(`docs/${name}.md`);
  return { name, md, title: titleOf(md, name), blurb: /^(?!#|```|\||-|\*|>|\d+\.)(\S[^\n]*)$/m.exec(md)?.[1].replace(/[*`_]|\[([^\]]+)\]\([^)]*\)/g, "$1") ?? "" };
});
const docSide = (cur) =>
  `<h2>Docs</h2><ul>${docMeta.map((d) => `<li><a href="${d.name}.html"${d.name === cur ? ' aria-current="page"' : ""}>${esc(d.title)}</a></li>`).join("")}</ul>`;
for (const d of docMeta) {
  write(`docs/${d.name}.html`, page({
    root: "../", title: `${d.title} · DoubleAgent`, active: "Docs", description: d.blurb, side: docSide(d.name),
    body: render(d.md, `docs/${d.name}.md`, "../") + `<p class="edit"><a href="${REPO}/edit/main/docs/${d.name}.md" rel="noopener">Edit this page on GitHub</a></p>`,
  }));
}
write("docs/index.html", page({
  root: "../", title: "Documentation · DoubleAgent", active: "Docs", side: docSide(""),
  body: `<h1>Documentation</h1>\n<ul class="cards">${docMeta.map((d) => `<li><a href="${d.name}.html"><b>${esc(d.title)}</b><span>${esc(d.blurb)}</span></a></li>`).join("")}</ul>`,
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
  const side = `<h2>Versions</h2><ul>${releases.map((r) => `<li><a href="#${r.id}">${esc(r.name)}</a></li>`).join("")}</ul>`;
  const sections = releases.map((r, i) => {
    const tag = r.name.split(/\s/)[0];
    const links = r.released
      ? `<p class="rel-links"><a href="${REPO}/releases/tag/${esc(tag)}" rel="noopener">Download ${esc(tag)}</a>${i === 0 ? '<span class="badge">Latest</span>' : ""}</p>`
      : `<p class="rel-links"><span class="badge">Unreleased</span></p>`;
    const inner = render(r.body, "CHANGELOG.md", "../").replace(/<(\/?)h([1-5])\b/g, (_, s, n) => `<${s}h${Math.min(6, +n + 1)}`);
    return `<section class="release" id="${r.id}"><h2><a class="anchor" href="#${r.id}" aria-label="Link to this release">#</a>${esc(r.name)}</h2>\n${links}\n${inner}</section>`;
  });
  write("releases/index.html", page({
    root: "../", title: "Releases · DoubleAgent", active: "Releases", side,
    description: "DoubleAgent release notes and change logs",
    body: `<h1>Releases</h1>\n${render(releases.intro, "CHANGELOG.md", "../")}<p>Archives, the desktop app and the VS Code extension packages are attached to each <a href="${REPO}/releases" rel="noopener">GitHub Release</a>.</p>\n${sections.join("\n")}`,
  }));
}

console.log(`site built in ${out}`);
