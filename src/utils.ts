export async function safeFetch(
  url: string,
  init: RequestInit & { timeout?: number } = {},
): Promise<Response | null> {
  const { timeout = 5000, ...fetchInit } = init;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeout);
  try {
    return await fetch(url, { redirect: 'manual', ...fetchInit, signal: ac.signal });
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export type DetailedFetchResult =
  | { response: Response; error: null }
  | { response: null; error: string };

/**
 * Like {@link safeFetch} but preserves the error message on failure
 * so callers can distinguish different failure modes (e.g. cert errors
 * vs connection refused).
 */
export async function safeFetchDetailed(
  url: string,
  init: RequestInit & { timeout?: number } = {},
): Promise<DetailedFetchResult> {
  const { timeout = 5000, ...fetchInit } = init;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeout);
  try {
    const response = await fetch(url, { redirect: 'manual', ...fetchInit, signal: ac.signal });
    return { response, error: null };
  } catch (err) {
    return { response: null, error: err instanceof Error ? err.message : String(err) };
  } finally {
    clearTimeout(timer);
  }
}

export async function bodyText(res: Response): Promise<string> {
  try {
    return await res.text();
  } catch {
    return '';
  }
}
