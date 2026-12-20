#!/usr/bin/env node
// Reproducibility check for a published release of this package.
//
// Run from a checkout of the release tag. It installs, packs the package the
// same way the publish job does (`npm pack` runs `prepack`, which builds), and
// compares the result with what the npm registry serves for that version:
//
//   byte-identical     sha512 of the local tarball equals the registry's
//                      dist.integrity. The published file is exactly what the
//                      tagged source builds to.
//   content-identical  every file inside the two tarballs matches, but the
//                      archive bytes differ (gzip/tar framing, e.g. a different
//                      npm or zlib). Reported as a failure unless
//                      --allow-content-match is given.
//   content-differs    at least one file differs, is missing or is extra.
//
// Usage:
//   node scripts/verify-release.mjs --version 0.7.0 [--skip-install]
//        [--allow-content-match] [--json-out result.json]
//
// Writes a Markdown report to stdout and, on GitHub Actions, to the job
// summary. Exit code 0 = pass, 1 = mismatch, 2 = usage or environment error.
// Zero dependencies: Node built-ins, npm and tar only.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";

const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

function parseArgs(argv) {
  const opts = { version: "", skipInstall: false, allowContentMatch: false, jsonOut: "" };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--version") opts.version = argv[++i] ?? "";
    else if (arg === "--skip-install") opts.skipInstall = true;
    else if (arg === "--allow-content-match") opts.allowContentMatch = true;
    else if (arg === "--json-out") opts.jsonOut = argv[++i] ?? "";
    else fail(`unknown argument: ${arg}`);
  }
  if (!SEMVER.test(opts.version))
    fail(`--version must be a semver like 1.2.3, got "${opts.version}"`);
  return opts;
}

function fail(message) {
  process.stderr.write(`verify-release: ${message}\n`);
  process.exit(2);
}

function run(cmd, args, options = {}) {
  return execFileSync(cmd, args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
    ...options,
  });
}

function sha512Integrity(buf) {
  return `sha512-${createHash("sha512").update(buf).digest("base64")}`;
}

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

// Walks an extracted tarball. Entries are classified from the directory
// listing itself (no separate stat), and a symlink is recorded as such and
// never followed: the registry tarball is untrusted input.
function walk(dir, root = dir, out = new Map()) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isSymbolicLink()) out.set(relative(root, full), "symlink");
    else if (entry.isDirectory()) walk(full, root, out);
    else if (entry.isFile()) out.set(relative(root, full), sha256(readFileSync(full)));
    else out.set(relative(root, full), "special");
  }
  return out;
}

function extract(tarball, into) {
  mkdirSync(into, { recursive: true });
  run("tar", ["-xzf", tarball, "-C", into]);
  return walk(into);
}

async function fetchJson(url) {
  const res = await fetch(url, { headers: { accept: "application/json" } });
  if (!res.ok) fail(`GET ${url} -> ${res.status}`);
  return res.json();
}

async function fetchBuffer(url) {
  const res = await fetch(url);
  if (!res.ok) fail(`GET ${url} -> ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const pkg = JSON.parse(readFileSync("package.json", "utf8"));
  if (pkg.version !== opts.version) {
    fail(
      `package.json is at ${pkg.version}, not ${opts.version}: check out the v${opts.version} tag first`,
    );
  }

  if (!/^@[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*$|^[a-z0-9][a-z0-9._-]*$/.test(pkg.name))
    fail(`package.json name ${JSON.stringify(pkg.name)} is not a valid npm package name`);
  const registryUrl = `https://registry.npmjs.org/${encodeURIComponent(pkg.name)}/${encodeURIComponent(opts.version)}`;
  const meta = await fetchJson(registryUrl);
  const published = meta.dist?.integrity;
  if (!published?.startsWith("sha512-"))
    fail(`registry has no sha512 integrity for ${pkg.name}@${opts.version}`);

  const work = mkdtempSync(join(tmpdir(), "verify-release-"));
  try {
    if (!opts.skipInstall)
      run("npm", ["ci", "--no-audit", "--no-fund"], { stdio: ["ignore", "inherit", "inherit"] });
    // tsc never deletes stale output, so start from an empty dist/ as a fresh
    // CI checkout does; otherwise files from another build leak into the pack.
    rmSync("dist", { recursive: true, force: true });
    // `npm pack` runs the prepack script (the build), exactly as publishing does.
    const packed = JSON.parse(run("npm", ["pack", "--json", "--pack-destination", work]))[0];
    const localPath = join(work, packed.filename);
    const local = sha512Integrity(readFileSync(localPath));

    const result = {
      package: pkg.name,
      version: opts.version,
      npm: run("npm", ["--version"]).trim(),
      node: process.version,
      publishedIntegrity: published,
      localIntegrity: local,
      status: "byte-identical",
      differences: [],
    };

    if (local !== published) {
      const remoteBuf = await fetchBuffer(meta.dist.tarball);
      if (sha512Integrity(remoteBuf) !== published)
        fail("downloaded registry tarball does not match its own dist.integrity");
      const remotePath = join(work, "registry.tgz");
      writeFileSync(remotePath, remoteBuf);
      const a = extract(remotePath, join(work, "registry"));
      const b = extract(localPath, join(work, "local"));
      for (const [file, hash] of a) {
        if (!b.has(file)) result.differences.push({ file, change: "only in registry" });
        else if (b.get(file) !== hash) result.differences.push({ file, change: "content differs" });
      }
      for (const file of b.keys()) {
        if (!a.has(file)) result.differences.push({ file, change: "only in local build" });
      }
      result.status = result.differences.length === 0 ? "content-identical" : "content-differs";
    }

    const passed =
      result.status === "byte-identical" ||
      (result.status === "content-identical" && opts.allowContentMatch);
    report(result, passed);
    if (passed && result.status === "content-identical" && process.env.GITHUB_ACTIONS) {
      process.stdout.write(
        "::warning::files match but tarball bytes differ (accepted by --allow-content-match)\n",
      );
    }
    if (opts.jsonOut)
      writeFileSync(opts.jsonOut, `${JSON.stringify({ ...result, passed }, null, 2)}\n`);
    process.exitCode = passed ? 0 : 1;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

function report(r, passed) {
  const lines = [
    `### Reproducibility: ${r.package}@${r.version} — ${passed ? "PASS" : "FAIL"} (${r.status})`,
    "",
    "| | |",
    "| --- | --- |",
    `| Registry \`dist.integrity\` | \`${r.publishedIntegrity}\` |`,
    `| Rebuilt from tag | \`${r.localIntegrity}\` |`,
    `| Toolchain | node ${r.node}, npm ${r.npm} |`,
    "",
  ];
  if (r.differences.length > 0) {
    lines.push("| File | Difference |", "| --- | --- |");
    for (const d of r.differences) lines.push(`| \`${d.file}\` | ${d.change} |`);
    lines.push("");
  } else if (r.status === "content-identical") {
    lines.push("Every file matches; only the archive bytes differ (tar/gzip framing).", "");
  }
  const text = `${lines.join("\n")}\n`;
  process.stdout.write(text);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, text);
}

await main();
