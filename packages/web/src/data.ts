import { useCallback, useEffect, useRef, useState } from "react";
import type { Page, PageOptions } from "./api";

export function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : "Something went wrong. Please try again.";
}

export function useResource<T>(load: (signal: AbortSignal) => Promise<T>) {
  const [data, setData] = useState<T>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string>();
  const [revision, setRevision] = useState(0);
  const refresh = useCallback(() => setRevision((current) => current + 1), []);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(undefined);
    void load(controller.signal).then((value) => {
      if (!controller.signal.aborted) setData(value);
    }).catch((failure: unknown) => {
      if (!controller.signal.aborted) setError(errorMessage(failure));
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [load, revision]);

  return { data, setData, loading, error, refresh };
}

export function usePage<T>(load: (options: PageOptions, signal: AbortSignal) => Promise<Page<T>>, key: keyof T) {
  const [page, setPage] = useState<Page<T>>({ items: [] });
  const [loading, setLoading] = useState(true);
  const [failure, setFailure] = useState<{ message: string; nextToken?: string }>();
  const request = useRef<AbortController | null>(null);

  const fetchPage = useCallback(async (nextToken?: string) => {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setLoading(true);
    setFailure(undefined);
    try {
      const result = await load({ nextToken }, controller.signal);
      if (controller.signal.aborted) return;
      setPage((previous) => {
        if (!nextToken) return result;
        const items = new Map(previous.items.map((item) => [item[key], item]));
        for (const item of result.items) items.set(item[key], item);
        return { items: [...items.values()], nextToken: result.nextToken };
      });
    } catch (error) {
      if (!controller.signal.aborted) setFailure({ message: errorMessage(error), nextToken });
    } finally {
      if (!controller.signal.aborted) {
        request.current = null;
        setLoading(false);
      }
    }
  }, [key, load]);

  useEffect(() => {
    void fetchPage();
    return () => {
      request.current?.abort();
      request.current = null;
    };
  }, [fetchPage]);

  return {
    ...page,
    loading,
    error: failure?.message,
    refresh: () => void fetchPage(),
    loadMore: () => {
      if (page.nextToken) void fetchPage(page.nextToken);
    },
    retry: () => void fetchPage(failure?.nextToken),
    updateItems: (update: (items: T[]) => T[]) => setPage((current) => ({ ...current, items: update(current.items) })),
  };
}
