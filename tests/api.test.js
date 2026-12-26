import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

// The real server on a temporary database. offline.mjs answers in place of the
// internet, so no address leaves this machine.
const PORT = 38117;
const base = `http://127.0.0.1:${PORT}`;
const folder = mkdtempSync(join(tmpdir(), "phyloc-test-"));
const adminPassword = randomBytes(12).toString("hex");
let server;

before(async () => {
  // An admin made by an earlier version, with a password that is no longer the one in the settings.
  const admin = { id: "seed-admin", email: "old@example.com", name: "Admin", role: "admin", plan: "enterprise", password: "00:00", createdAt: "2026-01-01T00:00:00.000Z" };
  const empty = { users: [admin], sessions: [], apiKeys: [], lookups: [], bulkJobs: [], auditLogs: [] };
  writeFileSync(join(folder, "db.json"), JSON.stringify(empty));
  server = spawn(process.execPath, ["--import", new URL("./helpers/offline.mjs", import.meta.url).href, fileURLToPath(new URL("../server/index.js", import.meta.url))], {
    env: { ...process.env, PORT: String(PORT), HOST: "127.0.0.1", PHYLOC_DATA_DIR: folder, CLIENT_IP_HEADER: "x-forwarded-for", ADMIN_EMAIL: "admin@example.com", ADMIN_PASSWORD: adminPassword },
    stdio: "ignore",
  });
  for (let attempt = 0; attempt < 50; attempt += 1) {
    if (await fetch(`${base}/api/health`).then((answer) => answer.ok, () => false)) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error("The server did not start");
});

after(() => {
  server.kill();
  rmSync(folder, { recursive: true, force: true });
});

async function call(method, path, { token, key, body, accept } = {}) {
  const response = await fetch(`${base}${path}`, {
    method,
    headers: {
      "Content-Type": "application/json",
      ...(token && { Authorization: `Bearer ${token}` }),
      ...(key && { "X-API-Key": key }),
      ...(accept && { Accept: accept }),
    },
    body: body && JSON.stringify(body),
  });
  const text = await response.text();
  const json = response.headers.get("content-type")?.startsWith("application/json");
  return { status: response.status, body: json ? JSON.parse(text) : text };
}

let people = 0;
async function newUser() {
  people += 1;
  const { status, body } = await call("POST", "/api/auth/register", {
    body: { name: "Test Person", email: `person${people}@example.com`, password: "only-for-this-test-1" },
  });
  assert.equal(status, 201);
  return body.token;
}
const audit = () => JSON.parse(readFileSync(join(folder, "db.json"), "utf8")).auditLogs.map((entry) => entry.action);

test("the admin account follows the server settings", async () => {
  const signIn = (email) => call("POST", "/api/auth/login", { body: { email, password: adminPassword } });
  const { status, body } = await signIn("admin@example.com");
  assert.equal(status, 200);
  assert.equal(body.user.role, "admin");
  assert.equal(body.user.settingsPassword, undefined);
  assert.equal((await signIn("old@example.com")).status, 401);
  assert.ok(audit().includes("admin_settings_applied"));
});

test("visitors behind a proxy get a rate limit each", async () => {
  const visit = (forwarded) => fetch(`${base}/api/health`, { headers: { "X-Forwarded-For": forwarded } }).then((answer) => answer.status);
  const first = [];
  for (let index = 0; index < 31; index += 1) first.push(await visit(`10.9.9.${index}, 203.0.113.7`));
  assert.deepEqual([first.at(0), first.at(-1)], [200, 429]);
  assert.equal(await visit("203.0.113.8"), 200);
});

test("private routes need a session", async () => {
  for (const path of ["/api/dashboard", "/api/lookups", "/api/lookups/some-id", "/api/bulk-jobs/some-id"]) {
    assert.equal((await call("GET", path)).status, 401, path);
  }
});

test("an unknown API path is a JSON error, not the app", async () => {
  const { status, body } = await call("GET", "/api/nothing-here");
  assert.equal(status, 404);
  assert.equal(body.error, "Not found.");
});

test("a check is scored, saved, listed, opened and downloaded", async () => {
  const token = await newUser();
  const made = await call("POST", "/api/lookups", { token, body: { email: "Maria <maria&co@example.com>" } });
  assert.equal(made.status, 200);
  assert.equal(made.body.lookup.email, "maria&co@example.com");
  assert.equal(made.body.lookup.trustScore, 25);
  const { id } = made.body.lookup;

  const list = await call("GET", "/api/lookups", { token });
  assert.ok(JSON.stringify(list.body).includes(id));
  const one = await call("GET", `/api/lookups/${id}`, { token });
  assert.equal(one.body.lookup.breakdown.cap, "no_mail_server");

  const report = await call("GET", `/api/lookups/${id}/report`, { token });
  assert.ok(report.body.includes("maria&amp;co@example.com"));
  assert.ok(!report.body.includes("maria&co@"));
  assert.ok(audit().includes("lookup_created"));
});

test("a check can be followed source by source", async () => {
  const token = await newUser();
  const { body } = await call("POST", "/api/lookups", { token, accept: "application/x-ndjson", body: { email: "maria@example.com" } });
  const events = body.trim().split("\n").map((line) => JSON.parse(line));
  assert.equal(events.at(-1).type, "result");
  assert.equal(events.length - 1, events.at(-1).lookup.breakdown.components.length);
  assert.ok(events.slice(0, -1).every((event) => event.type === "source"));
});

test("nobody can open another account's report", async () => {
  const [mine, theirs] = [await newUser(), await newUser()];
  const { body } = await call("POST", "/api/lookups", { token: mine, body: { email: "maria@example.com" } });
  assert.equal((await call("GET", `/api/lookups/${body.lookup.id}`, { token: theirs })).status, 404);
  assert.equal((await call("GET", `/api/lookups/${body.lookup.id}/report`, { token: theirs })).status, 404);
});

test("words and sentences are refused, and nothing is saved", async () => {
  const token = await newUser();
  for (const email of ["hello", "is this address safe", "mail maria@example.com please", "www.example.com"]) {
    for (const accept of [undefined, "application/x-ndjson"]) {
      const { status, body } = await call("POST", "/api/lookups", { token, accept, body: { email } });
      assert.equal(status, 400, email);
      assert.match(body.error, /not an email address/);
    }
  }
  assert.equal((await call("POST", "/api/bulk-jobs", { token, body: { emails: ["hello", "some words"] } })).status, 400);
  const { body } = await call("GET", "/api/dashboard", { token });
  assert.equal(body.lookups.length, 0);
  assert.equal(body.bulkJobs.length, 0);
});

test("a bulk job skips what is not an address and runs to the end", async () => {
  const token = await newUser();
  const { status, body } = await call("POST", "/api/bulk-jobs", { token, body: { emails: ["one@example.com", "not an address", "two@example.com"] } });
  assert.equal(status, 201);
  assert.deepEqual(body.skipped, ["not an address"]);
  let job = body.job;
  for (let attempt = 0; attempt < 40 && job.status === "processing"; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 100));
    job = (await call("GET", `/api/bulk-jobs/${job.id}`, { token })).body.job;
  }
  assert.equal(job.status, "completed");
  assert.equal(job.results.length, 2);
});

test("an API key works until it is revoked", async () => {
  const token = await newUser();
  const made = await call("POST", "/api/api-keys", { token, body: { name: "Script" } });
  assert.equal(made.status, 201);
  const key = made.body.plaintextKey;
  assert.equal((await call("GET", "/api/lookups", { key })).status, 200);

  const keyId = (await call("GET", "/api/dashboard", { token })).body.apiKeys.find((entry) => entry.name === "Script").id;
  assert.equal((await call("DELETE", `/api/api-keys/${keyId}`, { token })).status, 200);
  assert.equal((await call("GET", "/api/lookups", { key })).status, 401);
});

test("a body that is not JSON is refused politely", async () => {
  const response = await fetch(`${base}/api/auth/login`, { method: "POST", body: "{oops" });
  assert.equal(response.status, 400);
});
