export interface BomComponent {
  name: string;
  version?: string;
  group?: string;
  purl?: string;
  bomRef?: string;
  licenses: string[];
}

export interface ParsedBom {
  subject?: BomComponent;
  components: BomComponent[];
}

export interface OsvVulnerability {
  id: string;
  modified: string;
  published?: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: { type?: string; score: string }[];
  database_specific?: { severity?: string; [key: string]: unknown };
  affected?: Record<string, unknown>[];
  references?: { type: string; url: string }[];
}
