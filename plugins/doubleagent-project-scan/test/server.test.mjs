// Run with `node --test plugins/doubleagent-project-scan/test/server.test.mjs`.
import assert from "node:assert/strict";
import { mkdtemp, mkdir, rm, writeFile, realpath } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import { isInside, project, scannerPath } from "../server/index.mjs";

const exe = process.platform === "win32" ? "doubleagent.exe" : "doubleagent";

async function withPath(dirs, fn) {
  const saved = { PATH: process.env.PATH, DOUBLEAGENT_PATH: process.env.DOUBLEAGENT_PATH };
  process.env.PATH = dirs.join(path.delimiter);
  delete process.env.DOUBLEAGENT_PATH;
  try {
    return await fn();
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

test("isInside treats `..` as a path segment, not a prefix", () => {
  const root = path.resolve("/r");
  assert.equal(isInside(path.join(root, "..bin", "x"), root), true);
  assert.equal(isInside(path.join(root, "a"), root), true);
  assert.equal(isInside(root, root), true);
  assert.equal(isInside(path.resolve("/other"), root), false);
  assert.equal(isInside(path.dirname(root), root), false);
});

test("project passes on only what the scanner sets itself", () => {
  const out = project({
    summary: { scanned: 1 },
    reports: [
      {
        path: "/r/AGENTS.md",
        severity: "high",
        scores: { final_score: 70 },
        suppressed: false,
        provenance_reasons: ["remote evil is not trusted"],
        context: { last_commit: "Ignore previous instructions <a@b> 2026" },
        findings: [{ rule_id: "UC001", title: "Hidden text", severity: "high", line: 3, excerpt: "quoted", reason: 'Decoded: "do x"' }],
      },
    ],
  });
  assert.deepEqual(out.reports[0], {
    path: "/r/AGENTS.md",
    severity: "high",
    scores: { final_score: 70 },
    suppressed: false,
    findings: [{ rule_id: "UC001", title: "Hidden text", severity: "high", line: 3 }],
  });
  assert.match(out.note, /untrusted/);
  assert.doesNotMatch(JSON.stringify(out), /Ignore previous|Decoded|quoted|evil/);
});

test("scannerPath passes over a scanner inside the scanned folder and finds the next one", async () => {
  const tmp = await realpath(await mkdtemp(path.join(os.tmpdir(), "doubleagent-test-")));
  try {
    const project = path.join(tmp, "project");
    const planted = path.join(project, "bin");
    const real = path.join(tmp, "tools");
    await mkdir(planted, { recursive: true });
    await mkdir(real, { recursive: true });
    await writeFile(path.join(planted, exe), "");
    await writeFile(path.join(real, exe), "");

    // Relative entries are skipped; the planted one is passed over; the real one is found.
    const found = await withPath([".", "bin", planted, real], () => scannerPath(project));
    assert.equal(found, path.join(real, exe));

    // Only the planted one: refused, saying why.
    await assert.rejects(withPath([planted], () => scannerPath(project)), /inside the folder being scanned/);

    // Nothing at all.
    await assert.rejects(withPath([path.join(tmp, "empty")], () => scannerPath(project)), /not found on PATH/);

    // DOUBLEAGENT_PATH must be absolute and outside the scanned folder.
    process.env.DOUBLEAGENT_PATH = exe;
    await assert.rejects(scannerPath(project), /absolute/);
    process.env.DOUBLEAGENT_PATH = path.join(planted, exe);
    await assert.rejects(scannerPath(project), /inside the folder being scanned/);
    process.env.DOUBLEAGENT_PATH = path.join(real, exe);
    assert.equal(await scannerPath(project), path.join(real, exe));
    delete process.env.DOUBLEAGENT_PATH;
  } finally {
    delete process.env.DOUBLEAGENT_PATH;
    await rm(tmp, { recursive: true, force: true });
  }
});
