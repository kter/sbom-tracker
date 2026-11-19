export interface FindingKey {
  purl: string;
  vulnId: string;
}

function indexFindings(findings: FindingKey[]): Map<string, FindingKey> {
  const byKey = new Map<string, FindingKey>();
  for (const finding of findings) {
    const key = JSON.stringify([finding.purl, finding.vulnId]);
    if (!byKey.has(key)) byKey.set(key, finding);
  }
  return byKey;
}

export function diffFindings(previous: FindingKey[], current: FindingKey[]): {
  added: FindingKey[];
  resolved: FindingKey[];
  unchanged: FindingKey[];
} {
  const previousByKey = indexFindings(previous);
  const currentByKey = indexFindings(current);
  const added: FindingKey[] = [];
  const resolved: FindingKey[] = [];
  const unchanged: FindingKey[] = [];

  for (const [key, finding] of currentByKey) {
    (previousByKey.has(key) ? unchanged : added).push(finding);
  }
  for (const [key, finding] of previousByKey) {
    if (!currentByKey.has(key)) resolved.push(finding);
  }

  return { added, resolved, unchanged };
}

export function diffComponents(previousPurls: string[], currentPurls: string[]): {
  added: string[];
  removed: string[];
} {
  const previous = new Set(previousPurls);
  const current = new Set(currentPurls);
  return {
    added: [...current].filter((purl) => !previous.has(purl)),
    removed: [...previous].filter((purl) => !current.has(purl)),
  };
}
