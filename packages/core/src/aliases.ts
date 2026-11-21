function priority(id: string): number {
  if (id.startsWith("GHSA-")) return 0;
  if (id.startsWith("PYSEC-")) return 1;
  if (id.startsWith("CVE-")) return 2;
  return 3;
}

export function canonicalOrder(a: string, b: string): number {
  return priority(a) - priority(b) || (a < b ? -1 : a > b ? 1 : 0);
}

export function groupAliases(records: { id: string; aliases: string[] }[]): {
  canonicalId: string; memberIds: string[]; aliases: string[];
}[] {
  const parents = new Map<string, string>();

  function root(id: string): string {
    while (parents.has(id)) {
      const parent = parents.get(id)!;
      const grandparent = parents.get(parent);
      if (grandparent !== undefined) parents.set(id, grandparent);
      id = parent;
    }
    return id;
  }

  // Alias-only IDs connect records but cannot become canonical themselves.
  for (const { id, aliases } of records) {
    for (const alias of aliases) {
      const memberRoot = root(id);
      const aliasRoot = root(alias);
      if (memberRoot !== aliasRoot) parents.set(aliasRoot, memberRoot);
    }
  }

  const groups = new Map<string, { memberIds: Set<string>; aliases: Set<string> }>();
  for (const { id, aliases } of records) {
    const groupRoot = root(id);
    let group = groups.get(groupRoot);
    if (!group) groups.set(groupRoot, group = { memberIds: new Set(), aliases: new Set() });
    group.memberIds.add(id);
    group.aliases.add(id);
    for (const alias of aliases) group.aliases.add(alias);
  }

  return [...groups.values()].map(({ memberIds, aliases }) => {
    const ordered = [...memberIds].sort(canonicalOrder);
    const canonicalId = ordered[0]!;
    aliases.delete(canonicalId);
    return { canonicalId, memberIds: ordered, aliases: [...aliases].sort() };
  }).sort((a, b) => canonicalOrder(a.canonicalId, b.canonicalId));
}
