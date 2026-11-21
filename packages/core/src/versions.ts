type Segment = bigint | string;

const prereleaseLabels = new Map([
  ["a", "alpha"], ["alpha", "alpha"], ["b", "beta"], ["beta", "beta"], ["rc", "rc"],
]);

function segments(value: string): Segment[] {
  return (value.match(/[a-z]+|\d+/g) ?? []).map((part) => /^\d/.test(part) ? BigInt(part) : part);
}

function parseVersion(version: string) {
  const base = version.toLowerCase().split("+", 1)[0]!;
  const match = /^v?(\d+(?:\.\d+)*)(?:([-._]?)([a-z\d]+(?:[-._][a-z\d]+)*))?$/.exec(base);
  if (!match) return undefined;
  const [, release, separator, suffix] = match;
  const numbers = release!.split(".").map((part) => BigInt(part));
  if (!suffix) return { numbers, phase: 0, suffix: [] };

  const parts = segments(suffix);
  if (separator === "-") return { numbers, phase: -1, suffix: parts };

  // Attached or dotted labels cover the common PEP 440 suffixes.
  if (parts.length > 2 || (parts.length === 2 && typeof parts[1] !== "bigint")) return undefined;
  const label = parts[0];
  if (label === "post") return { numbers, phase: 1, suffix: parts.slice(1) };
  if (label === "dev") return { numbers, phase: -2, suffix: parts.slice(1) };
  const normalized = typeof label === "string" ? prereleaseLabels.get(label) : undefined;
  if (normalized) return { numbers, phase: -1, suffix: [normalized, ...parts.slice(1)] };
}

export function compareVersions(a: string, b: string): number | undefined {
  const left = parseVersion(a);
  const right = parseVersion(b);
  if (!left || !right) return undefined;
  for (let index = 0; index < Math.max(left.numbers.length, right.numbers.length); index++) {
    const x = left.numbers[index] ?? 0n;
    const y = right.numbers[index] ?? 0n;
    if (x !== y) return x < y ? -1 : 1;
  }
  if (left.phase !== right.phase) return left.phase < right.phase ? -1 : 1;
  for (let index = 0; index < Math.min(left.suffix.length, right.suffix.length); index++) {
    const x = left.suffix[index]!;
    const y = right.suffix[index]!;
    if (typeof x !== typeof y) return typeof x === "bigint" ? -1 : 1;
    if (x !== y) return x < y ? -1 : 1;
  }
  return Math.sign(left.suffix.length - right.suffix.length);
}
