// JSON over HTTPS with a real time limit, so one slow source cannot hold up a check.
export async function fetchJson(url, { timeoutMs = 8000, headers = {} } = {}) {
  const response = await fetch(url, {
    headers: { Accept: 'application/json', 'User-Agent': 'EmailCheck/2.0', ...headers },
    signal: AbortSignal.timeout(timeoutMs)
  });
  const text = await response.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch {
    // Some services answer errors as plain text. The status code tells the caller enough.
  }
  return { status: response.status, body };
}

// Remembers answers for a while. Failed calls are not kept, so they are tried again next time.
export function remember(load, { ttlMs, max = 5000 }) {
  const kept = new Map();
  return async (key) => {
    const hit = kept.get(key);
    if (hit && Date.now() - hit.at < ttlMs) return hit.value;
    const value = await load(key);
    if (kept.size >= max) kept.delete(kept.keys().next().value);
    kept.set(key, { at: Date.now(), value });
    return value;
  };
}
