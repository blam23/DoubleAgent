// Checks that a commit can be released: one version everywhere and release notes for it.
//   node scripts/release-check.mjs                 CI dry run (pull requests and main)
//   node scripts/release-check.mjs --tag v1.2.3    release guard; also writes release-notes.md
//
// Versions: Cargo.toml, Cargo.lock (this package), vscode-extension/package.json and its
// package-lock.json must all agree.
// CHANGELOG.md: with --tag, or when the version has no release tag yet, a non-empty
// `## vX.Y.Z` section must exist. Otherwise (the version is already released) a
// `## Unreleased` section or the version's own section is enough.
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';

const read = (path) => readFileSync(path, 'utf8').replace(/\r\n/g, '\n');
const errors = [];

const cargoToml = read('Cargo.toml');
const pkgSection = cargoToml.split(/^\[/m).find((s) => s.startsWith('package]')) ?? '';
const version = pkgSection.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
if (!version) {
  console.error('::error::No version in the [package] section of Cargo.toml.');
  process.exit(1);
}

const lockVersion = read('Cargo.lock').match(/\[\[package\]\]\nname = "doubleagent"\nversion = "([^"]+)"/)?.[1];
const pkg = JSON.parse(read('vscode-extension/package.json'));
const pkgLock = JSON.parse(read('vscode-extension/package-lock.json'));
for (const [file, v] of [
  ['Cargo.lock', lockVersion],
  ['vscode-extension/package.json', pkg.version],
  ['vscode-extension/package-lock.json', pkgLock.version],
  ['vscode-extension/package-lock.json (packages."")', pkgLock.packages?.['']?.version],
]) {
  if (v !== version) errors.push(`${file} has version ${v ?? '(none)'}, Cargo.toml has ${version}. Run node scripts/bump-version.mjs ${version}.`);
}

const tagArg = process.argv.indexOf('--tag');
const tag = tagArg >= 0 ? process.argv[tagArg + 1] : undefined;
if (tagArg >= 0) {
  if (tag?.startsWith('vscode-v')) {
    errors.push(`${tag}: vscode-v* tags are no longer used. The extension releases with the CLI: tag v${version}.`);
  } else if (tag !== `v${version}`) {
    errors.push(`Tag ${tag ?? '(none)'} does not match version ${version} (expected v${version}).`);
  }
}

const changelog = read('CHANGELOG.md');
const section = (heading) => {
  const lines = changelog.split('\n');
  const start = lines.indexOf(heading);
  if (start < 0) return undefined;
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((l) => /^## /.test(l));
  return (end < 0 ? rest : rest.slice(0, end)).join('\n').trim();
};
const notes = section(`## v${version}`);
let released = false;
if (tagArg < 0) {
  // Is there already a release tag for this version? Ask the remote, so a shallow checkout works.
  try {
    released = execFileSync('git', ['ls-remote', '--tags', 'origin', `refs/tags/v${version}`], { encoding: 'utf8' }).trim() !== '';
  } catch (e) {
    errors.push(`Could not list the remote's tags: ${e.message}`);
  }
}
if (tagArg >= 0 || !released) {
  if (!notes) {
    errors.push(`CHANGELOG.md has no '## v${version}' section (or it is empty). Version ${version} is not released yet, so it needs its release notes.`);
  }
} else if (notes === undefined && section('## Unreleased') === undefined) {
  errors.push(`CHANGELOG.md needs a '## Unreleased' section (or '## v${version}').`);
}

if (errors.length) {
  for (const e of errors) console.error(`::error::${e}`);
  process.exit(1);
}
if (tagArg >= 0) writeFileSync('release-notes.md', `${notes}\n`);
console.log(`Version ${version}: Cargo.toml, Cargo.lock and the extension agree; CHANGELOG.md is ready${released ? ' (already released)' : ''}.`);
