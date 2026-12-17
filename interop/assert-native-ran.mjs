/**
 * Fail unless every native X-Wing test actually ran.
 *
 *   npx vitest run --reporter=json --outputFile=report.json
 *   node interop/assert-native-ran.mjs report.json
 *
 * The native tests are `runIf(native)`, so on a runtime without MLKEM768-X25519
 * they skip and the suite stays green. On Node 24 that would hide the only
 * real-implementation coverage of the default adapter. The one test allowed to
 * skip there is the one that asserts the algorithm is missing.
 */

import { readFileSync } from "node:fs";

const ALLOWED = /reported as unavailable/;
const report = JSON.parse(readFileSync(process.argv[2] ?? "report.json", "utf8"));
const tests = report.testResults.flatMap((file) => file.assertionResults);
const skipped = tests.filter((test) => test.status === "skipped" || test.status === "pending");
const stray = skipped.filter((test) => !ALLOWED.test(test.fullName));
const nativeRan = tests.filter((test) => /native/i.test(test.fullName) && test.status === "passed");

if (stray.length > 0) {
  console.error(`tests skipped on Node ${process.versions.node}, which must run them:`);
  for (const test of stray) console.error(`  ${test.fullName}`);
  process.exit(1);
}
if (nativeRan.length === 0) {
  console.error("no passing test mentions the native implementation; the suite changed shape");
  process.exit(1);
}
console.log(
  `native X-Wing tests ran: ${nativeRan.length} passed, ${skipped.length} skipped (allowed)`,
);
