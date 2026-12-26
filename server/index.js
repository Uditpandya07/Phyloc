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
  getBulkJobById,
  getLegalDocuments,
  getLookupById,
  getSessionByToken,
  getUserBySessionToken,
  listApiKeys,
  listLookups,
  listSessionsForUser,
  readDatabase,
  recordLookup,
  resolveUserByApiKey,
  revokeApiKey,
  revokeSession,
  rotateApiKey,
  sanitizeUser,
  seedDatabase,
  updatePassword,
  updateProfile,
  verifyPassword,
} from "./lib/store.js";
import { getProviderManifest } from "./lib/intelligence.js";
import { checkSyntax, readAddress } from "./lib/address.js";
import { leaksOf } from "./lib/breaches.js";
import { breachCatalogue } from "./lib/enrichers/xposedornot.js";

// Settings such as PORT and EMAILREP_API_KEY can live in a .env file.
try {
  process.loadEnvFile(fileURLToPath(new URL("../.env", import.meta.url)));
} catch {
  // No .env file, or a Node version without loadEnvFile: use the environment as it is.
}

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
  [".png", "image/png"],
  [".woff2", "font/woff2"],
  [".txt", "text/plain; charset=utf-8"],
]);
const port = Number(process.env.PORT || 3000);
// Loopback by default. A container has to set HOST=0.0.0.0 to be reachable from outside.
const host = process.env.HOST || "127.0.0.1";
// Behind a hosting proxy every request comes from the proxy, so visitors would share one rate limit.
// Name the header in which the proxy puts the visitor's address. Leave it empty without a proxy.
const clientIpHeader = String(process.env.CLIENT_IP_HEADER || "").trim().toLowerCase();
const rateWindowMs = 60 * 1000;
const rateLimitState = new Map();
const rateLimits = {
  public: { limit: 30, windowMs: rateWindowMs },
  session: { limit: 300, windowMs: rateWindowMs },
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
    const rateProfile = selectRateProfile(request.method, url.pathname);
    if (rateProfile) {
      enforceRateLimit(request, response, rateProfile);
    }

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

    // Every breach on record, so a report can say whether an address was in a given one.
    if (url.pathname === "/api/breaches" && request.method === "GET") {
      const breaches = await breachCatalogue().catch(() => null);
      if (!breaches) {
        sendJson(response, 502, { error: "The breach list is not available right now." });
        return;
      }
      sendJson(response, 200, { breaches: [...breaches.values()].map(({ description, ...breach }) => breach) });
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
        sessions: listSessionsForUser(authUser.id, activeSession?.id),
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
      sendJson(response, 200, {
        ok: true,
        auditEntry,
        sessions: listSessionsForUser(authUser.id, activeSession?.id),
      });
      return;
    }

    if (url.pathname === "/api/dashboard" && request.method === "GET") {
      requireAuth(authUser);
      sendJson(response, 200, buildDashboard(authUser.id, activeSession?.id));
      return;
    }

    if (url.pathname === "/api/lookups" && request.method === "POST") {
      requireAuth(authUser);
      const body = await readBody(request);
      const email = readAddress(body.email);
      if (!email) {
        sendJson(response, 400, { error: "Email is required" });
        return;
      }
      // Words and sentences are turned away here, so nothing is asked, scored or saved.
      const syntax = checkSyntax(email);
      if (!syntax.valid) {
        sendJson(response, 400, { error: syntax.error });
        return;
      }
      if (String(request.headers.accept || "").includes("application/x-ndjson")) {
        await streamLookup(response, authUser.id, email, { bypassCache: body.fresh === true });
        return;
      }
      const result = await recordLookup(authUser.id, email, { bypassCache: body.fresh === true });
      sendJson(response, 200, result);
      return;
    }

    if (url.pathname === "/api/lookups" && request.method === "GET") {
      requireAuth(authUser);
      sendJson(response, 200, { lookups: listLookups(authUser.id) });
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

    if (url.pathname.startsWith("/api/lookups/") && request.method === "GET") {
      requireAuth(authUser);
      const lookup = getLookupById(authUser.id, url.pathname.split("/")[3]);
      if (!lookup) {
        sendJson(response, 404, { error: "Lookup not found." });
        return;
      }
      sendJson(response, 200, { lookup });
      return;
    }

    if (url.pathname === "/api/bulk-jobs" && request.method === "POST") {
      requireAuth(authUser);
      const body = await readBody(request);
      const { job, skipped, auditEntry } = await createBulkJob(authUser.id, body.emails || []);
      sendJson(response, 201, { job, skipped, auditEntry });
      return;
    }

    if (url.pathname.startsWith("/api/bulk-jobs/") && request.method === "GET") {
      requireAuth(authUser);
      const job = getBulkJobById(authUser.id, url.pathname.split("/")[3]);
      if (!job) {
        sendJson(response, 404, { error: "Bulk job not found." });
        return;
      }
      sendJson(response, 200, { job });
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
      const body = await readBody(request);
      const name = String(body.name || "").trim().slice(0, 60) || "Primary API Key";
      const key = createApiKey(authUser.id, name);
      sendJson(response, 201, key);
      return;
    }

    if (url.pathname.startsWith("/api/api-keys/") && request.method === "DELETE") {
      requireAuth(authUser);
      const auditEntry = revokeApiKey(authUser.id, url.pathname.split("/")[3]);
      sendJson(response, 200, { ok: true, auditEntry, apiKeys: listApiKeys(authUser.id) });
      return;
    }

    // An unknown API path is an error, not the app's HTML page.
    if (url.pathname.startsWith("/api/")) {
      sendJson(response, 404, { error: "Not found." });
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

server.listen(port, host, () => {
  console.log(`\n========================================`);
  console.log(`🛡️  Phyloc Intelligence Engine starting...`);
  console.log(`========================================\n`);
  console.log(`Listening on http://${host}:${port}\n`);
});

// Sends one JSON line per source as it answers, then the finished lookup.
async function streamLookup(response, userId, email, options) {
  response.writeHead(200, {
    "Content-Type": "application/x-ndjson; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Accel-Buffering": "no",
  });
  const send = (event) => response.write(`${JSON.stringify(event)}\n`);

  try {
    const result = await recordLookup(userId, email, {
      ...options,
      onSource: (component) => send({ type: "source", component }),
    });
    send({ type: "result", ...result });
  } catch (error) {
    send({ type: "error", error: error.message || "The check failed." });
  }
  response.end();
}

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

  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf-8")) || {};
  } catch {
    const error = new Error("The request body is not valid JSON.");
    error.statusCode = 400;
    throw error;
  }
}

function getBearerToken(request) {
  const header = request.headers.authorization || "";
  return header.startsWith("Bearer ") ? header.slice(7) : "";
}

function getApiKey(request) {
  return request.headers["x-api-key"] || "";
}

function selectRateProfile(method, pathname) {
  // The page's own scripts, styles and fonts are not API calls.
  if (!pathname.startsWith("/api/")) {
    return null;
  }
  // Tight limit only where a password can be guessed.
  if (["/api/auth/login", "/api/auth/register", "/api/auth/password"].includes(pathname)) {
    return "auth";
  }
  if (method === "POST" && (pathname === "/api/lookups" || pathname === "/api/bulk-jobs")) {
    return "lookup";
  }
  if (["/api/health", "/api/legal", "/api/providers", "/api/breaches"].includes(pathname)) {
    return "public";
  }
  return "session";
}

function clientIp(request) {
  // The last entry is the one the nearest proxy added. Earlier ones can be made up by the visitor.
  const forwarded = clientIpHeader && String(request.headers[clientIpHeader] || "").split(",").pop().trim();
  return forwarded || request.socket.remoteAddress || "unknown";
}

function enforceRateLimit(request, response, profileName) {
  const profile = rateLimits[profileName];
  const ip = clientIp(request);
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

const sourceNames = {
  dns: "Mail servers",
  emailrep: "Reputation (EmailRep)",
  leakcheck: "Breach records (LeakCheck)",
  xposedornot: "Breach records (XposedOrNot)",
  disposable: "Disposable provider lists",
  threatfeeds: "Phishing and malware lists",
  registration: "Domain age",
  spamreports: "Spam reports (StopForumSpam)",
  lookalike: "Lookalike check",
  domain: "Domain standing",
  patterns: "Address pattern",
  syntax: "Format",
};

function renderLookupReport(lookup, user) {
  const sources = [...lookup.breakdown.components]
    .sort((a, b) => b.weight - a.weight)
    .map(
      (component) => `
          <tr>
            <td>${escapeHtml(sourceNames[component.id] || component.id)}</td>
            <td>${component.available ? `${Math.round(component.weight * 100)}%` : "–"}</td>
            <td>${component.available ? component.score : "No answer"}</td>
          </tr>`,
    )
    .join("");
  const leaks = leaksOf(lookup);
  const findings = (lookup.engine ? lookup.details || [] : []).map((line) => `<li>${escapeHtml(line)}</li>`).join("");
  const breaches = leaks
    .map(
      (breach) => `
          <tr>
            <td>${escapeHtml(breach.name)}</td>
            <td>${escapeHtml(String(breach.breachedDate || "").slice(0, 7) || "Not stated")}</td>
            <td>${escapeHtml((breach.exposedData || []).join(", ") || "Not stated")}</td>
          </tr>`,
    )
    .join("");

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Phyloc report</title>
    <style>
      body { margin: 0; font: 16px/1.5 system-ui, sans-serif; color: #161238; background: #fff; }
      header { background: #161238; color: #fff; padding: 40px max(24px, calc(50vw - 400px)); }
      header h1 { margin: 0; font-size: 28px; overflow-wrap: anywhere; }
      header p { margin: 8px 0 0; }
      .brand { display: flex; align-items: center; gap: 10px; margin: 0 0 32px; font-weight: 600; }
      .brand b { color: #38bdf8; }
      .brand span { font-weight: 400; color: #c3bde3; }
      footer { margin-top: 40px; color: #655f91; font-size: 14px; }
      .score { font-size: 56px; line-height: 1; margin: 24px 0 0; }
      main { padding: 32px max(24px, calc(50vw - 400px)); }
      h2 { font-size: 20px; margin: 32px 0 8px; }
      li { overflow-wrap: anywhere; }
      table { width: 100%; border-collapse: collapse; }
      td, th { border-bottom: 1px solid #dedbf0; padding: 10px 12px 10px 0; text-align: left; vertical-align: top; }
      @media print { header { print-color-adjust: exact; -webkit-print-color-adjust: exact; } }
    </style>
  </head>
  <body>
    <header>
      <p class="brand">
        <svg width="30" height="30" viewBox="10 12 80 86" aria-hidden="true">
          <path d="M15 30 50 45V95L25 65Z" fill="#4338ca"/><path d="M85 30 50 45V95L75 65Z" fill="#0b7db4"/><path d="M50 15 85 30 50 45 15 30Z" fill="#5fa8f8"/><path d="M50 23 65 30 50 37 35 30Z" fill="#fff"/>
        </svg>
        <span style="color:#fff;font-weight:600">Phyloc<b>.</b></span> <span>A PhishX product</span>
      </p>
      <h1>${escapeHtml(lookup.email)}</h1>
      <p class="score">${lookup.trustScore}</p>
      <p>${escapeHtml(lookup.verdict)}, scored out of 100</p>
      <p>Checked ${escapeHtml(lookup.createdAt)} for ${escapeHtml(user.email)}</p>
    </header>
    <main>
      <h2>How the score was made</h2>
      <table>
        <thead><tr><th>Source</th><th>Share of score</th><th>Source score</th></tr></thead>
        <tbody>${sources}</tbody>
      </table>
      ${findings ? `<h2>What was found</h2>
      <ul>${findings}</ul>` : ""}
      ${breaches ? `<h2>Leaked in ${leaks.length} known ${leaks.length === 1 ? "breach" : "breaches"}</h2>
      <table>
        <thead><tr><th>Breach</th><th>Date</th><th>What was exposed</th></tr></thead>
        <tbody>${breaches}</tbody>
      </table>` : ""}
      <footer>Made with Phyloc, a PhishX product.</footer>
    </main>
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
