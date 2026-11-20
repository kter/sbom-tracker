type QueryChanges = Record<string, string | number | undefined>;

export function readQuery(href: string) {
  const path = href.split("#", 1)[0]!;
  const start = path.indexOf("?");
  return new URLSearchParams(start === -1 ? "" : path.slice(start + 1));
}

export function withQuery(href: string, changes: QueryChanges) {
  const params = readQuery(href);
  for (const [key, value] of Object.entries(changes)) {
    if (value === undefined) params.delete(key);
    else params.set(key, String(value));
  }
  // URLSearchParams writes spaces as "+"; send %20 so servers that only percent-decode
  // (API Gateway query parameters) still see a space. A literal "+" is already %2B.
  const query = params.toString().replaceAll("+", "%20");
  const hashStart = href.indexOf("#");
  const hash = hashStart === -1 ? "" : href.slice(hashStart);
  return href.split(/[?#]/, 1)[0] + (query ? `?${query}` : "") + hash;
}

export function queryChoice<T extends string>(params: URLSearchParams, key: string, values: readonly T[]) {
  const value = params.get(key);
  return values.find((choice) => choice === value);
}
