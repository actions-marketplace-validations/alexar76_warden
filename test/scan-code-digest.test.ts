import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { normalizeSource, renderModule, scanCodeDigest } from "../scripts/scan-code-digest.mjs";
import { canonicalize } from "../src/jcs.js";
import { staticScanRuleset } from "../src/static-scan.js";
import { STATIC_SCAN_CODE_DIGEST } from "../src/static-scan-code.js";

const root = fileURLToPath(new URL("..", import.meta.url));

// The ruleset digest named each guard but not its code, so a change inside a guard (a new consent cue in
// CONSENT_CONDITION, 2026-12-02) gave two builds one digest and two behaviours.
describe("the ruleset digest covers the scanning code", () => {
  it("src/static-scan-code.ts is current (run node scripts/scan-code-digest.mjs)", () => {
    expect(readFileSync(join(root, "src/static-scan-code.ts"), "utf8")).toBe(renderModule(scanCodeDigest(root)));
  });

  it("the published table carries the code hash and the digest is recomputable from it", () => {
    const rs = staticScanRuleset();
    expect(rs.code).toBe(STATIC_SCAN_CODE_DIGEST);
    const preimage = canonicalize({ version: rs.version, fold: rs.fold, code: rs.code, rules: rs.rules });
    expect(rs.digest).toBe(`sha256-${createHash("sha256").update(preimage, "utf8").digest("base64")}`);
  });

  const source = readFileSync(join(root, "src/static-scan.ts"), "utf8");

  it("a change inside a guard's helper moves the code hash", () => {
    const cue = String.raw`\bwould\s+you\s+like\s+me\s+to\b`;
    expect(source).toContain(cue);
    const changed = source.replace(cue, String.raw`\bwould\s+you\s+want\s+me\s+to\b`);
    expect(normalizeSource(changed)).not.toBe(normalizeSource(source));
  });

  it("a guard body change moves it too", () => {
    const changed = source.replace("return refusal && !laterPositiveTransfer(text, m.index + m[0].length, false)",
      "return refusal && !laterPositiveTransfer(text, m.index + m[0].length, true)");
    expect(changed).not.toBe(source);
    expect(normalizeSource(changed)).not.toBe(normalizeSource(source));
  });

  it("comments, blank lines and indentation do not", () => {
    const changed = source
      .replace("const GUARDS: Record<GuardName, Guard> = {", "// a new comment\n\n/* and a block */\nconst GUARDS: Record<GuardName, Guard> = {")
      .replace(/\n {2}transferRefusal\(/, "\n      transferRefusal(");
    expect(changed).not.toBe(source);
    expect(normalizeSource(changed)).toBe(normalizeSource(source));
  });
});

describe("normalizeSource keeps strings, templates and regexes whole", () => {
  it.each([
    ["a regex with // in a class", "const r = /[//]x/g; // comment", "const r=/[//]x/g;"],
    ["a regex after return", "function f() { return /a\\/\\/b/.test(s) }", "function f(){return/a\\/\\/b/.test(s)}"],
    ["division is not a regex", "const x = a / b / c; // c", "const x=a/b/c;"],
    ["a string holding comment marks", "const s = \"// not /* a comment\";", "const s=\"// not /* a comment\";"],
    ["a template with nested braces", "const t = `a ${ {k: `in ${v}`}.k } // b`; /* c */", "const t=`a ${{k:`in ${v}`}.k} // b`;"],
    ["String.raw text", "const q = String.raw`\\bconversation\\s+// x`;", "const q=String.raw`\\bconversation\\s+// x`;"],
  ])("%s", (_name, input, want) => {
    expect(normalizeSource(input)).toBe(want);
  });
});
