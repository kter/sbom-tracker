import { PackageURL } from "packageurl-js";

function parsePurl(purl: string): PackageURL | null {
  try {
    return PackageURL.fromString(purl);
  } catch {
    return null;
  }
}

export function normalizePurl(purl: string): string | null {
  const parsed = parsePurl(purl);
  if (!parsed) return null;

  parsed.qualifiers = undefined;
  parsed.subpath = undefined;
  return parsed.toString();
}

export function hasVersion(purl: string): boolean {
  return Boolean(parsePurl(purl)?.version);
}

export function purlParts(purl: string): { type: string; namespace?: string; name: string; version?: string } | null {
  const parsed = parsePurl(purl);
  if (!parsed) return null;
  const { type, namespace, name, version } = parsed;
  return { type, name, ...(namespace ? { namespace } : {}), ...(version ? { version } : {}) };
}
