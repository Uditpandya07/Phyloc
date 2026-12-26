const TOKEN_KEY = "phyloc_token";

export const tokenStore = {
  get: () => localStorage.getItem(TOKEN_KEY) || "",
  set: (token) => localStorage.setItem(TOKEN_KEY, token),
  clear: () => localStorage.removeItem(TOKEN_KEY),
};

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function send(path, { method = "GET", body, token, accept } = {}) {
  let response;
  try {
    response = await fetch(path, {
      method,
      headers: {
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(body ? { "Content-Type": "application/json" } : {}),
        ...(accept ? { Accept: accept } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError("Phyloc's server did not answer. Check that it is running, then try again.", 0);
  }

  if (!response.ok) {
    throw new ApiError(await readError(response), response.status);
  }
  return response;
}

async function readError(response) {
  if (response.status === 429) {
    return "Too many requests in the last minute. Wait a moment, then try again.";
  }
  const text = await response.text();
  try {
    return JSON.parse(text).error || `The server answered with an error (${response.status}).`;
  } catch {
    return `The server answered with an error (${response.status}).`;
  }
}

export async function request(path, options = {}) {
  const response = await send(path, options);
  return options.as === "text" ? response.text() : response.json();
}

// Runs one check and calls onSource as each source answers. Resolves with the saved lookup.
export async function streamLookup({ email, fresh, token, onSource }) {
  const response = await send("/api/lookups", {
    method: "POST",
    body: { email, fresh },
    token,
    accept: "application/x-ndjson",
  });

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let lookup = null;

  const handle = (line) => {
    if (!line.trim()) return;
    const event = JSON.parse(line);
    if (event.type === "source" && event.component) onSource(event.component);
    if (event.type === "result") lookup = event.lookup;
    if (event.type === "error") throw new ApiError(event.error, 500);
  };

  for (;;) {
    const { done, value } = await reader.read();
    buffer += decoder.decode(value || new Uint8Array(), { stream: !done });
    const lines = buffer.split("\n");
    buffer = lines.pop();
    lines.forEach(handle);
    if (done) break;
  }
  handle(buffer);

  if (!lookup) throw new ApiError("The check stopped before it finished. Try it again.", 0);
  return lookup;
}
