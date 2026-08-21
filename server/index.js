import { createServer } from "node:http";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join, extname, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildDashboard,
  createApiKey,
  createBulkJob,
  createSession,
  createUser,
  getLegalDocuments,
  getLookupById,
  getSessionByToken,
  getUserBySessionToken,
  listApiKeys,
  listSessionsForUser,
  readDatabase,
  recordLookup,
  resolveUserByApiKey,
  revokeSession,
  rotateApiKey,
  sanitizeUser,
  seedDatabase,
  updatePassword,
  updateProfile,
  verifyPassword,
} from "./lib/store.js";
import { getProviderManifest, analyzeEmail, analyzeBulk, computeDashboardMetrics } from "./lib/intelligence.js";

const __dirname = fileURLToPath(new URL(".", import.meta.url));
const rootDir = join(__dirname, "..");
const distDir = join(rootDir, "dist");
const publicFiles = new Map([
  [".js", "text/javascript; charset=utf-8"],
  [".css", "text/css; charset=utf-8"],
  [".html", "text/html; charset=utf-8"],
  [".json", "application/json; charset=utf-8"],
  [".svg", "image/svg+xml"],
  [".ico", "image/x-icon"],
]);
const port = Number(process.env.PORT || 3000);
const rateWindowMs = 60 * 1000;
const rateLimitState = new Map();
const rateLimits = {
  public: { limit: 30, windowMs: rateWindowMs },
  auth: { limit: 10, windowMs: rateWindowMs },
  lookup: { limit: 60, windowMs: rateWindowMs },
};

await seedDatabase();

const server = createServer(async (request, response) => {
  setCorsHeaders(response);

  if (request.method === "OPTIONS") {
    response.writeHead(204);
    response.end();
    return;
  }

  const url = new URL(request.url || "/", `http://${request.headers.host}`);

  try {
    enforceRateLimit(request, response, selectRateProfile(url.pathname));

    if (url.pathname === "/api/health" && request.method === "GET") {
      sendJson(response, 200, {
        status: "ok",
        timestamp: new Date().toISOString(),
        environment: process.env.NODE_ENV || "development",
      });
      return;
    }

    if (url.pathname === "/api/legal" && request.method === "GET") {
      sendJson(response, 200, { documents: getLegalDocuments() });
      return;
    }

    if (url.pathname === "/api/providers" && request.method === "GET") {
      sendJson(response, 200, { providers: getProviderManifest() });
      return;
    }

    if (url.pathname === "/api/auth/register" && request.method === "POST") {
      const body = await readBody(request);
      const user = createUser(body.email, body.password);
      const token = createSession(user.id, request);
      sendJson(response, 201, { token, user: sanitizeUser(user) });
      return;
    }

    if (url.pathname === "/api/auth/login" && request.method === "POST") {
      const body = await readBody(request);
      const db = readDatabase();
      const user = db.users.find((entry) => entry.email.toLowerCase() === String(body.email || "").toLowerCase());

      if (!user || !verifyPassword(body.password, user.password)) {
        sendJson(response, 401, { error: "Invalid credentials." });
        return;
      }

      const token = createSession(user.id, request);
      sendJson(response, 200, { token, user: sanitizeUser(user) });
      return;
    }

    const bearerToken = getBearerToken(request);
    const apiKey = getApiKey(request);
    const authUser = getUserBySessionToken(bearerToken) || resolveUserByApiKey(apiKey);
    const activeSession = getSessionByToken(bearerToken);

    if (url.pathname === "/api/auth/me" && request.method === "GET") {
      requireAuth(authUser);
      sendJson(response, 200, {
        user: sanitizeUser(authUser),
        sessions: listSessionsForUser(authUser.id),
      });
      return;
    }

    if (url.pathname === "/api/auth/password" && request.method === "POST") {
      requireAuth(authUser);
      const body = await readBody(request);
      const auditEntry = updatePassword(authUser.id, body.currentPassword, body.nextPassword);
      sendJson(response, 200, { ok: true, auditEntry });
      return;
    }

    if (url.pathname === "/api/auth/profile" && request.method === "POST") {
      requireAuth(authUser);
      const body = await readBody(request);
      const result = updateProfile(authUser.id, body.name);
      sendJson(response, 200, result);
      return;
    }

    if (url.pathname === "/api/auth/logout" && request.method === "POST") {
      requireAuth(authUser);
      if (!activeSession) {
        sendJson(response, 200, { ok: true });
        return;
      }
      const auditEntry = revokeSession(authUser.id, activeSession.id);
      sendJson(response, 200, { ok: true, auditEntry });
      return;
    }

    if (url.pathname.startsWith("/api/sessions/") && request.method === "DELETE") {
      requireAuth(authUser);
      const sessionId = url.pathname.split("/").pop();
      const auditEntry = revokeSession(authUser.id, sessionId);
      sendJson(response, 200, { ok: true, auditEntry, sessions: listSessionsForUser(authUser.id) });
      return;
    }

    if (url.pathname === "/api/dashboard" && request.method === "GET") {
      requireAuth(authUser);
      sendJson(response, 200, buildDashboard(authUser.id));
      return;
    }

    if (url.pathname === "/api/lookups" && request.method === "POST") {
      requireAuth(authUser);
      const body = await readBody(request);
      if (!body.email) {
        sendJson(response, 400, { error: "Email is required" });
        return;
      }
      const result = await recordLookup(authUser.id, body.email);
      sendJson(response, 200, result);
      return;
    }

    if (url.pathname.startsWith("/api/lookups/") && url.pathname.endsWith("/report") && request.method === "GET") {
      requireAuth(authUser);
      const lookupId = url.pathname.split("/")[3];
      const lookup = getLookupById(authUser.id, lookupId);
      if (!lookup) {
        sendJson(response, 404, { error: "Lookup not found." });
        return;
      }

      response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      response.end(renderLookupReport(lookup, authUser));
      return;
    }

    if (url.pathname === "/api/bulk-jobs" && request.method === "POST") {
      requireAuth(authUser);
      const body = await readBody(request);
      const { job, auditEntry } = await createBulkJob(authUser.id, body.emails || []);
      sendJson(response, 201, { job, auditEntry });
      return;
    }

    if (url.pathname === "/api/api-keys/rotate" && request.method === "POST") {
      requireAuth(authUser);
      const { plaintextKey, auditEntry } = rotateApiKey(authUser.id);
      sendJson(response, 200, {
        plaintextKey,
        apiKeys: listApiKeys(authUser.id),
        auditEntry,
      });
      return;
    }

    if (url.pathname === "/api/api-keys" && request.method === "POST") {
      requireAuth(authUser);
      const key = createApiKey(authUser.id, "Primary API Key");
      sendJson(response, 201, key);
      return;
    }

    if (serveStaticFile(url.pathname, response)) {
      return;
    }

    sendJson(response, 404, { error: "Not found." });
  } catch (error) {
    sendJson(response, error.statusCode || 500, { error: error.message || "Internal server error." });
  }
});

server.listen(port, () => {
  console.log(`\n========================================`);
  console.log(`🛡️  Phyloc Intelligence Engine starting...`);
  console.log(`========================================\n`);
});

function serveStaticFile(pathname, response) {
  if (!existsSync(distDir)) {
    return false;
  }

  const safePath = pathname === "/" ? "/index.html" : pathname;
  const normalized = normalize(safePath).replace(/^(\.\.[/\\])+/, "");
  const target = join(distDir, normalized);

  if (existsSync(target) && statSync(target).isFile()) {
    const file = readFileSync(target);
    response.writeHead(200, { "Content-Type": publicFiles.get(extname(target)) || "application/octet-stream" });
    response.end(file);
    return true;
  }

  if (existsSync(join(distDir, "index.html"))) {
    response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    response.end(readFileSync(join(distDir, "index.html")));
    return true;
  }

  return false;
}

function setCorsHeaders(response) {
  response.setHeader("Access-Control-Allow-Origin", "*");
  response.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key");
  response.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
}

function sendJson(response, statusCode, payload) {
  response.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8" });
  response.end(JSON.stringify(payload));
}

function requireAuth(user) {
  if (!user) {
    const error = new Error("Authentication required.");
    error.statusCode = 401;
    throw error;
  }
}

async function readBody(request) {
  const chunks = [];
  for await (const chunk of request) {
    chunks.push(chunk);
  }

  if (!chunks.length) {
    return {};
  }

  return JSON.parse(Buffer.concat(chunks).toString("utf-8"));
}

function getBearerToken(request) {
  const header = request.headers.authorization || "";
  return header.startsWith("Bearer ") ? header.slice(7) : "";
}

function getApiKey(request) {
  return request.headers["x-api-key"] || "";
}

function selectRateProfile(pathname) {
  if (pathname.startsWith("/api/auth/")) {
    return "auth";
  }
  if (pathname.startsWith("/api/lookups") || pathname.startsWith("/api/bulk-jobs")) {
    return "lookup";
  }
  return "public";
}

function enforceRateLimit(request, response, profileName) {
  const profile = rateLimits[profileName];
  const ip = request.socket.remoteAddress || "unknown";
  const key = `${profileName}:${ip}`;
  const currentTime = Date.now();
  const existing = rateLimitState.get(key);

  if (!existing || currentTime - existing.windowStart > profile.windowMs) {
    rateLimitState.set(key, { count: 1, windowStart: currentTime });
    return;
  }

  existing.count += 1;
  if (existing.count <= profile.limit) {
    return;
  }

  response.setHeader("Retry-After", Math.ceil(profile.windowMs / 1000));
  const error = new Error("Rate limit exceeded.");
  error.statusCode = 429;
  throw error;
}

function renderLookupReport(lookup, user) {
  const categories = lookup.categories
    .map(
      (category) => `
        <tr>
          <td>${escapeHtml(category.name)}</td>
          <td>${category.score}</td>
          <td>${escapeHtml(category.reason)}</td>
        </tr>`,
    )
    .join("");

  return `<!doctype html>
  <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <title>Truemail Report</title>
      <style>
        body { font-family: Arial, sans-serif; background: #0b1f3f; color: #fff; padding: 32px; }
        .card { background: #122a52; border-radius: 16px; padding: 24px; margin-bottom: 24px; }
        table { width: 100%; border-collapse: collapse; }
        td, th { border-bottom: 1px solid rgba(255,255,255,0.12); padding: 12px 8px; text-align: left; }
      </style>
    </head>
    <body>
      <div class="card">
        <h1>Truemail Lookup Report</h1>
        <p>Email: ${escapeHtml(lookup.email)}</p>
        <p>Verdict: ${escapeHtml(lookup.verdict)}</p>
        <p>Trust Score: ${lookup.score}</p>
        <p>Generated for: ${escapeHtml(user.email)}</p>
        <p>Generated at: ${escapeHtml(new Date().toISOString())}</p>
      </div>
      <div class="card">
        <h2>Summary</h2>
        <p>${escapeHtml(lookup.summary)}</p>
      </div>
      <div class="card">
        <h2>Category Breakdown</h2>
        <table>
          <thead><tr><th>Category</th><th>Score</th><th>Reason</th></tr></thead>
          <tbody>${categories}</tbody>
        </table>
      </div>
    </body>
  </html>`;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
