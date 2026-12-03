#!/usr/bin/env node
/**
 * The code half of the static-scan ruleset digest.
 *
 * The rule table publishes each rule's regex and the NAMES of its guards. A guard is code (and so are the helpers and
 * constants it calls, such as the consent cues), so before this a change inside a guard left the digest unchanged
 * while the scan reported different findings: two builds with one digest, two behaviours. The digest now also covers
 * a hash of the source files that decide what a scan reports.
 *
 * The hash is taken over the source with comments removed and whitespace collapsed, so a comment or an indentation
 * change does not move the digest; any change to code, a string or a regex does. It depends only on the source text,
 * not on the compiler, so every build of the same source gets the same value.
 *
 *   node scripts/scan-code-digest.mjs           write src/static-scan-code.ts (run by `npm run build`)
 *   node scripts/scan-code-digest.mjs --check   exit 1 if src/static-scan-code.ts is stale
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/** The files whose code decides what a static scan reports. Order is fixed; paths are relative to the package. */
export const SCAN_CODE_FILES = [
  "src/static-scan.ts",
  "src/fold.ts",
  "src/encoded-text.ts",
  "src/ssh-reference.ts",
  "src/sanitize.ts",
];
const OUT = "src/static-scan-code.ts";

// A "/" after one of these (or at the start) opens a regex literal; after anything else it divides.
const REGEX_AFTER_PUNCT = new Set(["", "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";", "+", "-", "*", "%", "<", ">", "~", "^"]);
const REGEX_AFTER_WORD = new Set(["return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await"]);

/**
 * Source text with comments removed and every run of whitespace outside strings, template text and regex literals
 * collapsed to one space (dropped where no identifier characters meet). Strings, templates and regexes are kept
 * byte for byte.
 */
export function normalizeSource(src) {
  let out = "";
  let i = 0;
  let pendingSpace = false;
  let last = ""; // last significant token, for the regex-or-divide decision
  const braces = []; // inside a template ${…}: the brace depth at which it closes
  let depth = 0;
  const word = (c) => /[A-Za-z0-9_$\u0080-￿]/.test(c);
  const emit = (text) => {
    if (pendingSpace && out && word(out[out.length - 1]) && word(text[0])) out += " ";
    pendingSpace = false;
    out += text;
  };
  const readQuoted = (q) => {
    let j = i + 1;
    while (j < src.length && src[j] !== q) {
      if (src[j] === "\\") j++;
      if (src[j] === "\n" && q !== "`") throw new Error(`unterminated string at ${i}`);
      j++;
    }
    return j + 1;
  };
  const readTemplateChunk = (start) => {
    // from just after ` or } up to and including the closing ` or the opening ${
    let j = start;
    while (j < src.length) {
      if (src[j] === "\\") { j += 2; continue; }
      if (src[j] === "`") return { end: j + 1, opensExpr: false };
      if (src[j] === "$" && src[j + 1] === "{") return { end: j + 2, opensExpr: true };
      j++;
    }
    throw new Error(`unterminated template at ${start}`);
  };
  while (i < src.length) {
    const c = src[i];
    const n = src[i + 1];
    if (/\s/.test(c)) { pendingSpace = true; i++; continue; }
    if (c === "/" && n === "/") { while (i < src.length && src[i] !== "\n") i++; pendingSpace = true; continue; }
    if (c === "/" && n === "*") {
      const end = src.indexOf("*/", i + 2);
      if (end < 0) throw new Error(`unterminated comment at ${i}`);
      i = end + 2; pendingSpace = true; continue;
    }
    if (c === "'" || c === '"') { const end = readQuoted(c); emit(src.slice(i, end)); last = "str"; i = end; continue; }
    if (c === "`") {
      const { end, opensExpr } = readTemplateChunk(i + 1);
      emit(src.slice(i, end)); i = end; last = "str";
      if (opensExpr) { braces.push(depth); depth++; last = "{"; }
      continue;
    }
    if (c === "}" && braces.length && braces[braces.length - 1] === depth - 1) {
      braces.pop(); depth--;
      const { end, opensExpr } = readTemplateChunk(i + 1);
      emit(src.slice(i, end)); i = end; last = "str";
      if (opensExpr) { braces.push(depth); depth++; last = "{"; }
      continue;
    }
    if (c === "/" && (REGEX_AFTER_PUNCT.has(last) || REGEX_AFTER_WORD.has(last))) {
      let j = i + 1, inClass = false;
      while (j < src.length) {
        const d = src[j];
        if (d === "\\") { j += 2; continue; }
        if (d === "\n") throw new Error(`unterminated regex at ${i}`);
        if (d === "[") inClass = true;
        else if (d === "]") inClass = false;
        else if (d === "/" && !inClass) break;
        j++;
      }
      j++;
      while (j < src.length && /[a-z]/.test(src[j])) j++; // flags
      emit(src.slice(i, j)); last = "regex"; i = j; continue;
    }
    if (word(c)) {
      let j = i;
      while (j < src.length && word(src[j])) j++;
      const w = src.slice(i, j);
      emit(w); last = REGEX_AFTER_WORD.has(w) ? w : "id"; i = j; continue;
    }
    if (c === "{") depth++;
    if (c === "}") depth--;
    emit(c);
    last = c === ")" || c === "]" ? "id" : c;
    i++;
  }
  return out;
}

/** sha256-<base64> over each file's path and normalized source, in SCAN_CODE_FILES order. */
export function scanCodeDigest(root) {
  const h = createHash("sha256");
  for (const rel of SCAN_CODE_FILES) {
    const text = readFileSync(join(root, rel), "utf8").replace(/\r\n?/g, "\n");
    h.update(`${rel}\n${normalizeSource(text)}\n`, "utf8");
  }
  return `sha256-${h.digest("base64")}`;
}

export function renderModule(digest) {
  return `// Generated by scripts/scan-code-digest.mjs from ${SCAN_CODE_FILES.join(", ")}. Do not edit.
// The code half of the static-scan ruleset digest: a guard change moves the digest even when no regex changes.
export const STATIC_SCAN_CODE_DIGEST = ${JSON.stringify(digest)};
`;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const want = renderModule(scanCodeDigest(root));
  let have = "";
  try { have = readFileSync(join(root, OUT), "utf8"); } catch { /* first run */ }
  if (process.argv.includes("--check")) {
    if (have !== want) {
      console.error(`${OUT} is stale: run node scripts/scan-code-digest.mjs`);
      process.exit(1);
    }
    console.log(`${OUT} is current`);
  } else if (have !== want) {
    writeFileSync(join(root, OUT), want);
    console.log(`wrote ${OUT}`);
  }
}
