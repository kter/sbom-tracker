import { describe, expect, it } from "vitest";
import { hasVersion, normalizePurl, purlParts } from "../src/index.js";

describe("normalizePurl", () => {
  it("canonicalizes package names and removes qualifiers and subpaths", () => {
    expect(normalizePurl("pkg:PyPI/Foo_Bar@1.0?arch=x86#src/file")).toBe("pkg:pypi/foo-bar@1.0");
    expect(normalizePurl("pkg:npm/%40scope/foo?arch=x86")).toBe("pkg:npm/%40scope/foo");
    expect(normalizePurl("pkg:npm/@Scope/Foo@1.0.0?x=y")).toBe("pkg:npm/%40scope/foo@1.0.0");
  });

  it.each(["", "https://example.com/pkg", "pkg:npm/", "pkg:npm/%xx"])("returns null for invalid purl %j", (purl) => {
    expect(normalizePurl(purl)).toBeNull();
  });
});

describe("hasVersion", () => {
  it("checks for a parsed version rather than an @ character", () => {
    expect(hasVersion("pkg:npm/%40scope/foo@1.0.0")).toBe(true);
    expect(hasVersion("pkg:npm/@scope/foo?version=1.0.0")).toBe(false);
    expect(hasVersion("invalid@1.0.0")).toBe(false);
  });
});

describe("purlParts", () => {
  it("returns decoded parts and omits absent namespace and version", () => {
    expect(purlParts("pkg:npm/%40scope/library@1.0?arch=x86#src")).toEqual({
      type: "npm", namespace: "@scope", name: "library", version: "1.0",
    });
    expect(purlParts("pkg:pypi/foo")).toEqual({ type: "pypi", name: "foo" });
    expect(purlParts("pkg:npm/%xx")).toBeNull();
  });
});
