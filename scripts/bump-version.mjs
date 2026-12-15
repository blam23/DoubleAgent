// Sets one version everywhere and turns `## Unreleased` into its release notes.
//   node scripts/bump-version.mjs 1.4.0
// Changes Cargo.toml, Cargo.lock, vscode-extension/package.json and package-lock.json, and
// renames `## Unreleased` in CHANGELOG.md to `## v1.4.0`. Commit the result as one commit.
import { readFileSync, writeFileSync } from 'node:fs';

const version = process.argv[2];
if (!/^\d+\.\d+\.\d+$/.test(version ?? '')) {
  console.error('Usage: node scripts/bump-version.mjs X.Y.Z');
  process.exit(1);
}

// Keep each file's line endings.
const edit = (path, change) => {
  const raw = readFileSync(path, 'utf8');
  const crlf = raw.includes('\r\n');
  const next = change(raw.replace(/\r\n/g, '\n'));
  writeFileSync(path, crlf ? next.replace(/\n/g, '\r\n') : next);
};
const replaceOnce = (text, pattern, replacement, what) => {
  if (!pattern.test(text)) {
    console.error(`Could not find ${what}.`);
    process.exit(1);
  }
  return text.replace(pattern, replacement);
};

edit('Cargo.toml', (t) => replaceOnce(t, /(\[package\][^[]*?\nversion\s*=\s*")[^"]+(")/, `$1${version}$2`, 'the [package] version in Cargo.toml'));
edit('Cargo.lock', (t) =>
  replaceOnce(t, /(\[\[package\]\]\nname = "doubleagent"\nversion = ")[^"]+(")/, `$1${version}$2`, 'doubleagent in Cargo.lock'),
);
for (const path of ['vscode-extension/package.json', 'vscode-extension/package-lock.json']) {
  edit(path, (t) => {
    const json = JSON.parse(t);
    json.version = version;
    if (json.packages?.['']) json.packages[''].version = version;
    return `${JSON.stringify(json, null, 2)}\n`;
  });
}
edit('CHANGELOG.md', (t) => {
  if (new RegExp(`^## v${version.replace(/\./g, '\\.')}$`, 'm').test(t)) {
    console.log(`CHANGELOG.md already has ## v${version}; left as is.`);
    return t;
  }
  return replaceOnce(t, /^## Unreleased$/m, `## v${version}`, "a '## Unreleased' section in CHANGELOG.md");
});
console.log(`Version set to ${version}. Check with: node scripts/release-check.mjs`);
