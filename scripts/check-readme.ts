// Checks that the README's examples are what the CLI prints.
//
//   node scripts/check-readme.ts dist/bin.js
//
// Each fenced block in README.md whose first line starts with "$ httpsigcheck"
// is run in testdata/examples, whose files the examples name. The lines shown
// must be the lines printed, and a line "..." stands for any number of lines
// left out. A trailing "# exit N" line on the command gives the expected exit
// status (default 0).

import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

const ROOT = join(import.meta.dirname, "..");

function* blocks(text: string): Generator<{ command: string; expected: string[] }> {
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i]?.startsWith("```") || !lines[i + 1]?.startsWith("$ httpsigcheck")) continue;
    let j = i + 2;
    while (j < lines.length && !lines[j]?.startsWith("```")) j++;
    yield { command: lines[i + 1] ?? "", expected: lines.slice(i + 2, j) };
    i = j;
  }
}

// Splits a command line on spaces, keeping single-quoted words whole. The
// README uses nothing more than that.
function words(s: string): string[] {
  const out: string[] = [];
  for (const m of s.matchAll(/'([^']*)'|(\S+)/g)) out.push(m[1] ?? m[2] ?? "");
  return out;
}

function matches(expected: string[], actual: string[]): boolean {
  // "..." matches any run of lines, including none.
  const go = (e: number, a: number): boolean => {
    if (e === expected.length) return a === actual.length;
    if (expected[e] === "...") {
      for (let k = a; k <= actual.length; k++) if (go(e + 1, k)) return true;
      return false;
    }
    return a < actual.length && expected[e] === actual[a] && go(e + 1, a + 1);
  };
  return go(0, 0);
}

function main(): number {
  const cli = process.argv[2];
  if (!cli) {
    console.error("usage: check-readme.ts PATH-TO-bin.js");
    return 2;
  }
  const bin = resolve(cli);
  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  let n = 0;
  let failed = 0;
  for (const { command, expected } of blocks(readme)) {
    n++;
    const m = /^\$ httpsigcheck(.*?)(?:\s+# exit (\d))?$/.exec(command);
    const args = words(m?.[1] ?? "");
    const wantStatus = Number(m?.[2] ?? 0);
    const r = spawnSync(process.execPath, [bin, ...args], { cwd: join(ROOT, "testdata", "examples"), encoding: "utf8" });
    const actual = (r.stdout + r.stderr).replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n");
    if (r.status !== wantStatus || !matches(expected, actual)) {
      failed++;
      console.log(`FAIL ${command}\n  exit ${r.status}, want ${wantStatus}\n--- printed\n${actual.join("\n")}\n--- README\n${expected.join("\n")}\n`);
    }
  }
  if (n === 0) {
    console.log("no examples found in README.md");
    return 1;
  }
  console.log(`${n - failed} of ${n} README examples match`);
  return failed === 0 ? 0 : 1;
}

process.exitCode = main();
