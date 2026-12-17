/**
 * Cross-runtime interop: Node 24 and workerd seal and open each other's
 * envelopes and version 2 bundles through the built package.
 *
 *   WORKERD_BIN=/path/to/workerd node interop/run.mjs
 *
 * Both runtimes use their native MLKEM768-X25519, so this proves two Web Crypto
 * implementations agree with each other; the official vectors and the noble
 * reference in the unit tests prove they agree with the draft. Refuses to run
 * where the native algorithm is missing, because a pass there would prove
 * nothing, and prints the workerd compatibility flag it relies on.
 */

import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { consume, produce } from "./scenario.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PORT = Number(process.env.INTEROP_PORT ?? 18971);
const workerd = process.env.WORKERD_BIN;

function die(message) {
  console.error(`interop: ${message}`);
  process.exit(1);
}

if (workerd === undefined || workerd === "") die("set WORKERD_BIN to the workerd binary");
try {
  await globalThis.crypto.subtle.importKey(
    "raw-seed",
    new Uint8Array(32),
    "MLKEM768-X25519",
    false,
    ["decapsulateBits"],
  );
} catch (error) {
  die(`this Node (${process.version}) has no native MLKEM768-X25519: ${error?.name}. Use Node 24.`);
}

function listJs(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return name === "cli" ? [] : listJs(path);
    return name.endsWith(".js") ? [path] : [];
  });
}

const dir = mkdtempSync(join(tmpdir(), "interop-"));
const configPath = join(dir, "worker.capnp");
// `embed` resolves against the config file, so paths are given relative to it.
// The first module is the entry point, so the worker goes first.
const modules = [
  ...["worker.mjs", "scenario.mjs"].map((name) => [`interop/${name}`, join(root, "interop", name)]),
  ...listJs(join(root, "dist")).map((path) => [relative(root, path), path]),
];
const entries = modules
  .map(
    ([name, path]) =>
      `(name = ${JSON.stringify(name)}, esModule = embed ${JSON.stringify(relative(dir, path))})`,
  )
  .join(", ");
const config = `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [(name = "m", worker = (
    modules = [${entries}],
    compatibilityDate = "2026-09-01",
    compatibilityFlags = ["webcrypto_modern_algorithms"],
  ))],
  sockets = [(name = "h", address = "127.0.0.1:${PORT}", http = (), service = "m")],
);
`;
writeFileSync(configPath, config);

const child = spawn(workerd, ["serve", configPath], { stdio: ["ignore", "inherit", "inherit"] });
let exited = false;
child.on("exit", () => {
  exited = true;
});
const stop = () => {
  child.kill();
  rmSync(dir, { recursive: true, force: true });
};

async function call(path, body) {
  const response = await fetch(`http://127.0.0.1:${PORT}${path}`, {
    method: body === undefined ? "GET" : "POST",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const json = await response.json();
  if (!response.ok) throw new Error(`workerd ${path}: ${json.error}`);
  return json;
}

try {
  for (let i = 0; ; i += 1) {
    try {
      await call("/produce");
      break;
    } catch (error) {
      if (exited || i > 40 || String(error).includes("workerd /")) throw error;
      await new Promise((resolveWait) => setTimeout(resolveWait, 250));
    }
  }

  const fromWorkerd = await call("/produce");
  const nodeReads = await consume(fromWorkerd);
  const fromNode = await produce("node");
  const workerdReads = await call("/consume", fromNode);

  for (const reads of [nodeReads, workerdReads]) {
    if (Object.keys(reads.opened).length !== 2)
      die(`${reads.consumer} opened ${Object.keys(reads.opened).length} fields, expected 2`);
  }
  console.log(`interop ok: node ${process.version} opened workerd's bundle, workerd opened node's`);
  console.log(JSON.stringify({ node: nodeReads.opened, workerd: workerdReads.opened }, null, 2));
  stop();
} catch (error) {
  stop();
  die(String(error?.stack ?? error));
}
