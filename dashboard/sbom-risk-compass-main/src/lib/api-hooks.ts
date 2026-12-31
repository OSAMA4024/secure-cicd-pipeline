import { useCallback, useEffect, useState } from "react";

import { API_BASE_URL, getApi } from "./api";
import { getAccessToken, getSelectedApplicationId } from "./auth-session";
import { useAuth } from "./auth-context";

export interface ApiResource<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  refetch: () => void;
}

export function useApiResource<T>(path: string): ApiResource<T> {
  const { scopeVersion } = useAuth();
  const [data, setData] = useState<T | null>(null);
  const [loadedKey, setLoadedKey] = useState<string | null>(null);
  const [loading, setLoading] = useState(Boolean(API_BASE_URL));
  const [error, setError] = useState<string | null>(null);
  const [revision, setRevision] = useState(0);
  const resourceKey = `${scopeVersion}:${path}`;

  const refetch = useCallback(() => setRevision((value) => value + 1), []);

  useEffect(() => {
    if (!API_BASE_URL) {
      setLoading(false);
      setError("VITE_API_BASE_URL is not configured");
      return;
    }
    if (!getAccessToken()) {
      setLoading(false);
      setError("Sign in to access live backend data");
      return;
    }
    if (!getSelectedApplicationId()) {
      setLoading(false);
      setError("Select an application to load its data");
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    getApi<T>(path, controller.signal)
      .then((result) => {
        setData(result);
        setLoadedKey(resourceKey);
      })
      .catch((cause: unknown) => {
        if (!controller.signal.aborted) {
          setError(cause instanceof Error ? cause.message : "The API request failed");
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [path, revision, resourceKey, scopeVersion]);

  return { data: loadedKey === resourceKey ? data : null, loading, error, refetch };
}
