import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseCycloneDxJson, SbomParseError } from "../src/index.js";

function readFixture(name: string): string {
  return readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8");
}

describe("parseCycloneDxJson", () => {
  it("returns the subject and traverses and deduplicates dependencies", () => {
    expect(parseCycloneDxJson(readFixture("nested-bom.json"))).toEqual({
      subject: {
        name: "tracker",
        version: "1.0.0",
        purl: "pkg:npm/tracker@1.0.0",
        bomRef: "root",
        licenses: [],
      },
      components: [
        {
          name: "parent",
          version: "2.0.0",
          purl: "pkg:npm/parent@2.0.0",
          bomRef: "parent-first",
          licenses: ["MIT"],
        },
        {
          name: "child",
          version: "3.0.0",
          purl: "pkg:npm/child@3.0.0",
          licenses: ["MIT OR Apache-2.0"],
        },
        { group: "internal", name: "helper", version: "4.0.0", licenses: [] },
        { name: "sibling", licenses: ["Internal license"] },
        { group: "internal", name: "helper", version: "5.0.0", licenses: [] },
      ],
    });
  });

  it.each(["1.2", "1.3", "1.4", "1.5", "1.6", "1.7"])("accepts a CycloneDX %s object without components", (specVersion) => {
    expect(parseCycloneDxJson({ bomFormat: "CycloneDX", specVersion })).toEqual({ components: [] });
  });

  it("keeps components whose purls cannot be normalized", () => {
    const bom = parseCycloneDxJson({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [
        { name: "helper", group: "internal", purl: "invalid" },
        { name: "helper", group: "internal" },
        { name: "helper", group: "external" },
      ],
    });

    expect(bom.components).toEqual([
      { name: "helper", group: "internal", licenses: [] },
      { name: "helper", group: "external", licenses: [] },
    ]);
  });

  it("rejects a different bomFormat", () => {
    expect(() => parseCycloneDxJson(readFixture("invalid-format.json"))).toThrow(SbomParseError);
  });

  it.each(["1.1", "2.0", 1.6])("rejects unsupported specVersion %j", (specVersion) => {
    expect(() => parseCycloneDxJson({ bomFormat: "CycloneDX", specVersion })).toThrow(SbomParseError);
  });

  it("rejects a missing specVersion", () => {
    expect(() => parseCycloneDxJson({ bomFormat: "CycloneDX" })).toThrow(SbomParseError);
  });

  it("rejects malformed JSON", () => {
    expect(() => parseCycloneDxJson("{invalid")).toThrow(SbomParseError);
  });

  it("skips license entries without an ID, name, or expression", () => {
    const bom = parseCycloneDxJson({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [
        { name: "empty", licenses: [{}] },
        { name: "mixed", licenses: [{ license: { url: "https://x" } }, { license: { id: "MIT" } }] },
      ],
    });

    expect(bom.components).toEqual([
      { name: "empty", licenses: [] },
      { name: "mixed", licenses: ["MIT"] },
    ]);
  });

  it.each([
    { metadata: { component: null } },
    { components: {} },
    { components: [{ version: "1.0.0" }] },
    { components: [{ name: "parent", components: [null] }] },
    { components: [{ name: "parent", version: 2 }] },
    { components: [{ name: "parent", licenses: ["MIT"] }] },
    { components: [{ name: "parent", licenses: [{ license: { id: 1 } }] }] },
    { components: [{ name: "parent", licenses: [{ license: { id: "MIT", name: 1 } }] }] },
    { components: [{ name: "parent", licenses: [{ license: { id: "MIT" }, expression: 1 }] }] },
  ])("rejects malformed component data %j", (fields) => {
    const bom = { bomFormat: "CycloneDX", specVersion: "1.6", ...fields };
    expect(() => parseCycloneDxJson(bom)).toThrow(SbomParseError);
  });
});
