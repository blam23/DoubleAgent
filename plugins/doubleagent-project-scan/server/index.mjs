import { spawn } from "node:child_process";
import { realpath, stat } from "node:fs/promises";
import readline from "node:readline";

const MAX_OUTPUT = 32 * 1024 * 1024;
const MAX_RUNTIME_MS = 10 * 60 * 1000;

// Finding excerpts quote the scanned files, which may be written to steer the model reading
// this tool's result. Report rule IDs, lines and reasons only.
function withoutExcerpts(scan) {
  for (const report of scan?.reports ?? []) {
    for (const finding of report.findings ?? []) delete finding.excerpt;
  }
  return scan;
}

function send(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

function result(id, text, isError = false) {
  send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], ...(isError ? { isError: true } : {}) } });
}

async function scanDirectory(directory) {
  if (typeof directory !== "string" || directory.trim() === "") {
    throw new Error("directory must be an absolute local folder path");
  }
  const absolute = await realpath(directory);
  if (!(await stat(absolute)).isDirectory()) {
    throw new Error("the selected path is not a directory");
  }

  const executable = process.env.DOUBLEAGENT_PATH || "doubleagent";
  const child = spawn(executable, ["scan", absolute, "--format", "json", "--min-severity", "info", "--no-actions"], {
    cwd: absolute,
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    child.kill();
  }, MAX_RUNTIME_MS);
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", chunk => {
    stdout += chunk;
    if (stdout.length > MAX_OUTPUT) child.kill();
  });
  child.stderr.on("data", chunk => {
    stderr = (stderr + chunk).slice(-16_000);
  });
  const code = await new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("close", resolve);
  }).finally(() => clearTimeout(timer));

  if (timedOut) throw new Error("DoubleAgent scan exceeded the 10 minute limit");
  if (stdout.length > MAX_OUTPUT) throw new Error("DoubleAgent output exceeded the 32 MiB safety limit");
  if (code !== 0) throw new Error(stderr.trim() || `DoubleAgent exited with code ${code}`);
  try {
    return JSON.stringify(withoutExcerpts(JSON.parse(stdout)), null, 2);
  } catch {
    throw new Error(`DoubleAgent returned invalid JSON. ${stderr.trim()}`.trim());
  }
}

async function handle(message) {
  if (message.method === "notifications/initialized" || message.method === "notifications/cancelled") return;
  if (message.method === "initialize") {
    send({
      jsonrpc: "2.0",
      id: message.id,
      result: {
        protocolVersion: message.params?.protocolVersion || "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "doubleagent-local", version: "0.1.0" },
      },
    });
    return;
  }
  if (message.method === "ping") {
    send({ jsonrpc: "2.0", id: message.id, result: {} });
    return;
  }
  if (message.method === "tools/list") {
    send({
      jsonrpc: "2.0",
      id: message.id,
      result: {
        tools: [{
          name: "scan_project_directory",
          description: "Recursively scan one explicitly selected local project directory with DoubleAgent. Reads only configured agent instruction files, records reports in the local DoubleAgent database, and performs no actions. Pass the exact directory selected by the user; this cannot access ChatGPT cloud Project storage.",
          inputSchema: {
            type: "object",
            properties: { directory: { type: "string", description: "Absolute path to the local project directory to scan." } },
            required: ["directory"],
            additionalProperties: false,
          },
        }],
      },
    });
    return;
  }
  if (message.method === "tools/call") {
    if (message.params?.name !== "scan_project_directory") {
      result(message.id, `Unknown tool: ${message.params?.name}`, true);
      return;
    }
    try {
      result(message.id, await scanDirectory(message.params.arguments?.directory));
    } catch (error) {
      result(message.id, error instanceof Error ? error.message : String(error), true);
    }
    return;
  }
  if (message.id !== undefined) {
    send({ jsonrpc: "2.0", id: message.id, error: { code: -32601, message: `Method not found: ${message.method}` } });
  }
}

const lines = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
lines.on("line", line => {
  if (line.trim() === "") return;
  try {
    const message = JSON.parse(line);
    void handle(message).catch(error => {
      if (message.id !== undefined) send({ jsonrpc: "2.0", id: message.id, error: { code: -32603, message: String(error) } });
    });
  } catch {
    send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
  }
});
