import { normalizePurl } from "./purl.js";
import type { BomComponent, ParsedBom } from "./types.js";

export class SbomParseError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "SbomParseError";
  }
}

function readObject(value: unknown, field: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new SbomParseError(`${field} must be an object`);
  }
  return value as Record<string, unknown>;
}

function readString(value: unknown, field: string): string | undefined {
  if (value === undefined || typeof value === "string") return value;
  throw new SbomParseError(`${field} must be a string`);
}

function readArray(value: unknown, field: string): unknown[] {
  if (value === undefined) return [];
  if (Array.isArray(value)) return value;
  throw new SbomParseError(`${field} must be an array`);
}

function parseComponent(value: Record<string, unknown>): BomComponent {
  const name = readString(value.name, "component.name");
  if (!name) throw new SbomParseError("component.name is required");

  const licenses: string[] = [];
  for (const entry of readArray(value.licenses, "component.licenses")) {
    const choice = readObject(entry, "license entry");
    const license = choice.license === undefined
      ? undefined
      : readObject(choice.license, "license");
    const id = readString(license?.id, "license.id");
    const licenseName = readString(license?.name, "license.name");
    const expression = readString(choice.expression, "license expression");
    const text = id ?? licenseName ?? expression;
    if (text !== undefined) licenses.push(text);
  }

  const component: BomComponent = { name, licenses };
  const version = readString(value.version, "component.version");
  const group = readString(value.group, "component.group");
  const purl = readString(value.purl, "component.purl");
  const bomRef = readString(value["bom-ref"], "component.bom-ref");
  const normalizedPurl = purl === undefined ? null : normalizePurl(purl);
  if (version !== undefined) component.version = version;
  if (group !== undefined) component.group = group;
  if (normalizedPurl !== null) component.purl = normalizedPurl;
  if (bomRef !== undefined) component.bomRef = bomRef;
  return component;
}

export function parseCycloneDxJson(input: unknown): ParsedBom {
  let document: unknown = input;
  if (typeof input === "string") {
    try {
      document = JSON.parse(input);
    } catch (cause) {
      throw new SbomParseError("invalid SBOM JSON", { cause });
    }
  }

  const bom = readObject(document, "SBOM");
  if (bom.bomFormat !== "CycloneDX") {
    throw new SbomParseError('bomFormat must be "CycloneDX"');
  }
  const specVersion = bom.specVersion;
  if (typeof specVersion !== "string" || !/^1\.[2-7]$/.test(specVersion)) {
    throw new SbomParseError("CycloneDX specVersion must be a string from 1.2 through 1.7");
  }

  const parsed: ParsedBom = { components: [] };
  if (bom.metadata !== undefined) {
    const metadata = readObject(bom.metadata, "metadata");
    if (metadata.component !== undefined) {
      parsed.subject = parseComponent(readObject(metadata.component, "metadata.component"));
    }
  }

  const seen = new Set<string>();
  function collect(components: unknown[]) {
    for (const entry of components) {
      const value = readObject(entry, "component");
      const component = parseComponent(value);
      const key = component.purl
        ?? JSON.stringify([component.group ?? "", component.name, component.version ?? ""]);
      if (!seen.has(key)) {
        seen.add(key);
        parsed.components.push(component);
      }
      collect(readArray(value.components, "component.components"));
    }
  }

  collect(readArray(bom.components, "components"));
  return parsed;
}
