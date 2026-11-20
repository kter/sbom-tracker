import { useSyncExternalStore, type ComponentPropsWithoutRef } from "react";
import { withQuery } from "./query";

export function matchPath(pattern: string, path: string): Record<string, string> | null {
  const pathname = path.split(/[?#]/, 1)[0];
  if (!pathname?.startsWith("/") || !pattern.startsWith("/")) return null;
  const segments = pathname.replace(/\/$/, "").split("/");
  const expected = pattern.replace(/\/$/, "").split("/");
  if (segments.length !== expected.length) return null;

  const params: Record<string, string> = {};
  try {
    for (const [index, segment] of expected.entries()) {
      const value = decodeURIComponent(segments[index]!);
      if (segment.startsWith(":")) {
        if (!value) return null;
        params[segment.slice(1)] = value;
      } else if (segment !== value) {
        return null;
      }
    }
  } catch {
    return null;
  }
  return params;
}

function currentPath() {
  const { pathname, search, hash } = window.location;
  return pathname + search + hash;
}

function subscribe(listener: () => void) {
  window.addEventListener("popstate", listener);
  return () => window.removeEventListener("popstate", listener);
}

export function useRoute() {
  return useSyncExternalStore(subscribe, currentPath);
}

export function navigate(href: string, { replace = false, scroll = !replace }: { replace?: boolean; scroll?: boolean } = {}) {
  if (href === currentPath()) return;
  if (replace) window.history.replaceState(null, "", href);
  else window.history.pushState(null, "", href);
  window.dispatchEvent(new PopStateEvent("popstate"));
  if (scroll) window.scrollTo(0, 0);
}

export function updateRouteQuery(changes: Parameters<typeof withQuery>[1], { replace = false } = {}) {
  navigate(withQuery(currentPath(), changes), { replace, scroll: false });
}

export const projectHref = (id: string) => `/projects/${encodeURIComponent(id)}`;
export const vulnerabilityHref = (id: string) => `/vulns/${encodeURIComponent(id)}`;
export const componentHref = (purl: string) => withQuery("/components/view", { purl });

export function Link({ href, onClick, target, download, ...props }: ComponentPropsWithoutRef<"a"> & { href: string }) {
  return (
    <a {...props} href={href} target={target} download={download} onClick={(event) => {
      onClick?.(event);
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey ||
          event.shiftKey || event.altKey || (target && target !== "_self") || download != null) return;
      const url = new URL(event.currentTarget.href);
      if (url.origin !== window.location.origin) return;
      event.preventDefault();
      navigate(url.pathname + url.search + url.hash);
    }} />
  );
}
