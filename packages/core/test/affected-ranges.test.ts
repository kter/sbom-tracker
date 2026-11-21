import { describe, expect, it } from "vitest";
import { extractAffectedRanges, fixedVersionFor, type AffectedRange } from "../src/affected-ranges.js";

const minimist = { name: "minimist", ecosystem: "npm", purl: "pkg:npm/minimist" };
const minimistAffected = [
  { package: minimist, ranges: [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "1.2.6" }] }] },
  { package: minimist, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "0.2.4" }] }] },
];

function range(events: AffectedRange["events"], purl = minimist.purl): AffectedRange {
  return { purl, type: "SEMVER", events };
}

describe("fixedVersionFor", () => {
  it.each([
    ["1.0.0", "1.2.6"], ["1.2.0", "1.2.6"], ["0.1.0", "0.2.4"],
    ["0.2.4", undefined], ["0.3.0", undefined], ["1.2.6", undefined],
  ])("selects the minimist fix for %s", (version, expected) => {
    expect(fixedVersionFor(extractAffectedRanges(minimistAffected), `pkg:npm/minimist@${version}`)).toBe(expected);
  });

  it("uses pillow's ECOSYSTEM range with an explicit versions list", () => {
    const ranges = extractAffectedRanges([{
      package: { name: "pillow", ecosystem: "PyPI", purl: "pkg:pypi/pillow" },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "11.0.0" }, { fixed: "13.0.0" }] }],
      versions: ["12.2.0"],
    }]);
    expect(fixedVersionFor(ranges, "pkg:pypi/pillow@12.2.0")).toBe("13.0.0");
  });

  it("handles multiple intervals in one range and closes intervals at last_affected and limit", () => {
    const ranges = [range([
      { introduced: "0" }, { last_affected: "1.0" }, { fixed: "1.5" },
      { introduced: "2.0" }, { limit: "2.5" }, { fixed: "2.8" },
      { introduced: "3.0" }, { fixed: "4.0" }, { introduced: "5.0" }, { fixed: "6.0" },
    ])];
    expect(fixedVersionFor(ranges, "pkg:npm/minimist@1.0")).toBeUndefined();
    expect(fixedVersionFor(ranges, "pkg:npm/minimist@2.1")).toBeUndefined();
    expect(fixedVersionFor(ranges, "pkg:npm/minimist@3.5")).toBe("4.0");
    expect(fixedVersionFor(ranges, "pkg:npm/minimist@4.5")).toBeUndefined();
    expect(fixedVersionFor(ranges, "pkg:npm/minimist@5.5")).toBe("6.0");
  });

  it("chooses the smallest containing fix even when another interval only supplies last_affected", () => {
    const ranges = [
      range([{ introduced: "0" }, { last_affected: "1.2.0" }]),
      range([{ introduced: "0" }, { fixed: "1.10.0" }]),
      range([{ introduced: "1.0.0" }, { fixed: "1.3.0" }]),
    ];
    expect(fixedVersionFor(ranges, "pkg:npm/minimist@1.2.0")).toBe("1.3.0");
  });

  it("matches parsed purl identities and ignores different packages and GIT ranges", () => {
    const events = [{ introduced: "0" }, { fixed: "2.0" }];
    const ranges = extractAffectedRanges([
      { package: { purl: "pkg:npm/@scope/Library@9?tag=test#src" }, ranges: [{ type: "SEMVER", events }] },
      { package: { purl: "pkg:npm/@other/library" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.4" }] }] },
      { package: { purl: "pkg:npm/@scope/library" }, ranges: [{ type: "GIT", events: [{ introduced: "0" }, { fixed: "1.1" }] }] },
    ]);
    expect(fixedVersionFor(ranges, "pkg:npm/%40scope/library@1?arch=x86")).toBe("2.0");
    expect(fixedVersionFor(ranges, "pkg:npm/library@1")).toBeUndefined();
    expect(fixedVersionFor(ranges, "pkg:pypi/library@1")).toBeUndefined();
  });

  it.each([
    ["npm", "@scope/library", "pkg:npm/%40scope/library@1"],
    ["PyPI", "Some.__Library", "pkg:pypi/some-library@1"],
    ["Go", "example.com/path/library", "pkg:golang/example.com/path/library@1"],
    ["Maven", "org.example:library", "pkg:maven/org.example/library@1"],
    ["RubyGems", "library", "pkg:gem/library@1"],
    ["crates.io", "library", "pkg:cargo/library@1"],
    ["NuGet", "Library", "pkg:nuget/Library@1"],
    ["Packagist", "vendor/library", "pkg:composer/vendor/library@1"],
  ])("matches %s package %s by ecosystem and name", (ecosystem, name, purl) => {
    expect(fixedVersionFor([{ ecosystem, name, type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2" }] }], purl))
      .toBe("2");
  });

  it("uses the supplied affected purl ahead of ecosystem and name", () => {
    const other = { ...range([{ introduced: "0" }, { fixed: "2" }], "pkg:npm/other"), ecosystem: "npm", name: "minimist" };
    expect(fixedVersionFor([other], "pkg:npm/minimist@1")).toBeUndefined();
  });

  it("leaves the fix unknown if a needed version cannot be compared", () => {
    const intervals = [
      range([{ introduced: "0" }, { fixed: "latest" }]),
      range([{ introduced: "unknown" }, { fixed: "2" }]),
    ];
    expect(fixedVersionFor(intervals, "pkg:npm/minimist@1")).toBeUndefined();
    expect(fixedVersionFor([range([{ introduced: "0" }, { fixed: "2" }])], "pkg:npm/minimist@main")).toBeUndefined();
    expect(fixedVersionFor(extractAffectedRanges(minimistAffected), "pkg:npm/minimist")).toBeUndefined();
  });
});

describe("extractAffectedRanges", () => {
  it("keeps only supported range fields and ignores malformed entries, ranges and events", () => {
    const events = [
      null, false, [], {}, { introduced: 0 }, { fixed: " " }, { introduced: "0", fixed: "1" },
      { introduced: "0", ignored: 1 }, { last_affected: "1" }, { introduced: "2" }, { limit: "3" },
      { introduced: "4" }, { fixed: "5" },
    ];
    const affected = [
      null, 42, [], {}, { package: "minimist" }, { package: minimist, ranges: {} },
      { package: {}, ranges: [{ type: "SEMVER", events }] },
      {
        package: { ...minimist, ignored: "field" }, versions: ["1.0.0"], database_specific: { ignored: true },
        ranges: [
          null, {}, { type: "GIT", events }, { type: "SEMVER", events: {} },
          { type: "SEMVER", events: [null] }, { type: "SEMVER", events, repo: "ignored" },
          { type: "ECOSYSTEM", events: [{ introduced: "6" }, { fixed: "7" }] },
        ],
      },
    ];
    expect(extractAffectedRanges(affected)).toEqual([
      { ...minimist, type: "SEMVER", events: [
        { introduced: "0" }, { last_affected: "1" }, { introduced: "2" }, { limit: "3" }, { introduced: "4" }, { fixed: "5" },
      ] },
      { ...minimist, type: "ECOSYSTEM", events: [{ introduced: "6" }, { fixed: "7" }] },
    ]);
    expect(extractAffectedRanges(null)).toEqual([]);
    expect(extractAffectedRanges({})).toEqual([]);
  });
});
