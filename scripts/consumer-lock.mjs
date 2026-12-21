#!/usr/bin/env node
// Writes package.json and package-lock.json for a throwaway consumer that
// depends on one package, so `npm ci` can install it. `npm ci` checks the
// tarball against the integrity below, which `npm install <spec>` does not
// pin, and OpenSSF Scorecard counts `npm ci` as a pinned install.
//
//   node scripts/consumer-lock.mjs <dir> <name> <version> <resolved> <integrity>
//
// <resolved> is a registry tarball URL or a file: URL of a local tarball.
// The package must have no runtime dependencies: the lockfile lists only it.
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const [dir, name, version, resolved, integrity] = process.argv.slice(2);
const fail = (msg) => {
  console.error(`consumer-lock: ${msg}`);
  process.exit(2);
};
if (!dir || !name || !version || !resolved || !integrity) fail("five arguments needed");
if (!/^(@[a-z0-9-]+\/)?[a-z0-9-]+$/.test(name)) fail(`bad package name ${name}`);
if (!/^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/.test(version)) fail(`bad version ${version}`);
if (!/^sha512-[A-Za-z0-9+/]+=*$/.test(integrity)) fail("integrity must be sha512-<base64>");
if (!/^(https:\/\/registry\.npmjs\.org\/|file:)/.test(resolved))
  fail(`unexpected resolved ${resolved}`);

const spec = resolved.startsWith("file:") ? resolved : version;
const pkg = { name: "consumer", version: "1.0.0", private: true, dependencies: { [name]: spec } };
const lock = {
  name: "consumer",
  version: "1.0.0",
  lockfileVersion: 3,
  requires: true,
  packages: {
    "": { name: "consumer", version: "1.0.0", dependencies: { [name]: spec } },
    [`node_modules/${name}`]: { version, resolved, integrity },
  },
};
writeFileSync(join(dir, "package.json"), `${JSON.stringify(pkg, null, 2)}\n`);
writeFileSync(join(dir, "package-lock.json"), `${JSON.stringify(lock, null, 2)}\n`);
