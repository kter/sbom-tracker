import { purlParts } from "./purl.js";
import { compareVersions } from "./versions.js";

const eventFields = ["introduced", "fixed", "last_affected", "limit"] as const;
type RangeEvent = Partial<Record<typeof eventFields[number], string>>;

export interface AffectedRange {
  purl?: string;
  ecosystem?: string;
  name?: string;
  type: "SEMVER" | "ECOSYSTEM";
  events: RangeEvent[];
}

function record(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>;
}

function extractEvent(value: unknown): RangeEvent | undefined {
  const event = record(value);
  if (!event) return undefined;
  const fields = eventFields.filter((field) => Object.hasOwn(event, field));
  const field = fields[0];
  if (!field || fields.length !== 1) return undefined;
  const version = event[field];
  if (typeof version === "string" && version.trim() === version && version) return { [field]: version };
}

export function extractAffectedRanges(affected: unknown): AffectedRange[] {
  if (!Array.isArray(affected)) return [];
  const result: AffectedRange[] = [];
  for (const entry of affected) {
    const item = record(entry);
    const pkg = record(item?.package);
    if (!pkg || !Array.isArray(item?.ranges)) continue;
    const { purl, ecosystem, name } = pkg;
    const identity = {
      ...(typeof purl === "string" && purl ? { purl } : {}),
      ...(typeof ecosystem === "string" && ecosystem ? { ecosystem } : {}),
      ...(typeof name === "string" && name ? { name } : {}),
    };
    if (!identity.purl && !(identity.ecosystem && identity.name)) continue;

    for (const value of item.ranges) {
      const range = record(value);
      if ((range?.type !== "SEMVER" && range?.type !== "ECOSYSTEM") || !Array.isArray(range.events)) continue;
      const events = range.events.map(extractEvent).filter((event): event is RangeEvent => event !== undefined);
      if (events.length) result.push({ ...identity, type: range.type, events });
    }
  }
  return result;
}

const ecosystems = new Map([
  ["npm", "npm"], ["pypi", "PyPI"], ["golang", "Go"], ["maven", "Maven"], ["gem", "RubyGems"],
  ["cargo", "crates.io"], ["nuget", "NuGet"], ["composer", "Packagist"],
]);

function packageName(type: string, name: string) {
  return type === "pypi" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name;
}

function matchesPackage(range: AffectedRange, { type, namespace, name }: NonNullable<ReturnType<typeof purlParts>>) {
  if (range.purl !== undefined) {
    const affected = purlParts(range.purl);
    return affected?.type === type && affected.namespace === namespace &&
      packageName(type, affected.name) === packageName(type, name);
  }
  const ecosystem = ecosystems.get(type);
  if (!ecosystem || range.ecosystem !== ecosystem || range.name === undefined) return false;
  const qualifiedName = namespace ? `${namespace}${type === "maven" ? ":" : "/"}${name}` : name;
  return packageName(type, range.name) === packageName(type, qualifiedName);
}

export function fixedVersionFor(ranges: readonly AffectedRange[] | undefined, purl: string): string | undefined {
  const pkg = purlParts(purl);
  if (!pkg?.version) return undefined;
  let smallest: string | undefined;
  for (const range of ranges ?? []) {
    if ((range.type !== "SEMVER" && range.type !== "ECOSYSTEM") || !matchesPackage(range, pkg)) continue;
    let introduced: string | undefined;
    for (const event of range.events) {
      if (event.introduced !== undefined) {
        introduced = event.introduced;
        continue;
      }
      // Each closing event ends the current interval. Only a fixed event supplies an upgrade.
      const start = introduced;
      introduced = undefined;
      if (start === undefined || event.fixed === undefined) continue;
      const lower = start === "0" ? 0 : compareVersions(pkg.version, start);
      if (lower === undefined || lower < 0) continue;
      const upper = compareVersions(pkg.version, event.fixed);
      if (upper !== undefined && upper < 0 &&
          (smallest === undefined || (compareVersions(event.fixed, smallest) ?? 0) < 0)) {
        smallest = event.fixed;
      }
    }
  }
  return smallest;
}
