import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const root = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const viewer = readFileSync(join(root, "scripts/notary/viewer.mjs"), "utf8");
const locales = JSON.parse(
  readFileSync(join(root, "scripts/notary/locales.json"), "utf8"),
) as Record<string, unknown>;

/**
 * The Notary desk is a static ESM page scanned by CodeQL. Alert #18
 * (js/xss-through-dom) fired when locale text from the DOM/query was
 * concatenated into anchor.href. Keep the home-link path literal-only.
 */
describe("notary viewer DOM sinks", () => {
  it("does not reinterpret text as HTML via innerHTML / write / href concat", () => {
    expect(viewer).not.toMatch(/\.innerHTML\s*=/);
    expect(viewer).not.toMatch(/\.outerHTML\s*=/);
    expect(viewer).not.toMatch(/document\.write\s*\(/);
    expect(viewer).not.toMatch(/insertAdjacentHTML\s*\(/);
    expect(viewer).not.toMatch(/\.href\s*=\s*['"`]\/\?lang=['"`]\s*\+/);
  });

  it("routes home links through a locale→literal href helper", () => {
    expect(viewer).toContain("function notaryHome(");
    expect(viewer).toContain("el.href=notaryHome(lang)");
    for (const code of Object.keys(locales)) {
      expect(viewer).toContain(`/?lang=${code}`);
    }
  });

  it("copies UI strings with textContent, not HTML sinks", () => {
    expect(viewer).toContain("el.textContent=copy[el.dataset.copy]");
    expect(viewer).toContain("label.textContent=copy.loading");
  });
});
