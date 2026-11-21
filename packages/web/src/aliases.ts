export function formatFindingAliases(aliases: string[] = []): string {
  const visible = aliases.slice(0, 3).join(", ");
  return aliases.length > 3 ? `${visible} +${aliases.length - 3}` : visible;
}
