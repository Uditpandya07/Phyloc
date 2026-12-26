import { createHash, pbkdf2Sync, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { checkSyntax, readAddress } from "./address.js";
import { analyzeEmail, explainSaved } from "./intelligence.js";

const __dirname = fileURLToPath(new URL(".", import.meta.url));
const dataDir = process.env.PHYLOC_DATA_DIR || join(__dirname, "..", "..", "data");
const dataPath = join(dataDir, "db.json");

const RISKY_VERDICTS = ["High Risk", "Critical Risk"];
const SESSION_TOUCH_MS = 60 * 1000;

function httpError(statusCode, message) {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
}

const ADMIN_ID = "seed-admin";
// Earlier versions created the admin with this password. It is public, so it must not stay in use.
const OLD_DEFAULT_PASSWORD = "ChangeMe123!";

// The same two settings PhishX uses, so both products can share one admin sign-in.
function adminSettings() {
  return {
    email: String(process.env.ADMIN_EMAIL || "").trim().toLowerCase(),
    password: String(process.env.ADMIN_PASSWORD || ""),
  };
}

export async function seedDatabase() {
  ensureDataDirectory();
  if (existsSync(dataPath)) {
    failInterruptedJobs();
    applyAdminSettings();
    return;
  }

  const settings = adminSettings();
  const password = settings.password || randomBytes(12).toString("base64url");
  const adminPassword = hashPassword(password);
  const email = settings.email || "admin@phishx.com";
  if (!settings.password) {
    console.log(
      process.env.NODE_ENV === "production"
        ? "No ADMIN_PASSWORD is set, so nobody can sign in as admin yet. Set it and restart."
        : `Admin account created. Shown only once: ${email} / ${password}`,
    );
  }
  const analysis = await analyzeEmail("billing@vendor-alert.co");
  const seededLookup = enrichLookup(ADMIN_ID, analysis);
  const seededKey = buildApiKeyRecord(ADMIN_ID, "Primary API Key");

  writeDatabase({
    users: [
      {
        id: ADMIN_ID,
        email,
        name: "Phyloc Admin",
        role: "admin",
        plan: "enterprise",
        password: adminPassword,
        settingsPassword: settings.password ? adminPassword : null,
        createdAt: now(),
      },
    ],
    sessions: [],
    apiKeys: [seededKey.record],
    lookups: [seededLookup],
    bulkJobs: [],
    auditLogs: [
      {
        id: createId("audit"),
        userId: ADMIN_ID,
        action: "seeded_workspace",
        description: "Seeded admin account and initial lookup history.",
        createdAt: now(),
      },
    ],
  });
}

/*
 * Brings the admin account in line with ADMIN_EMAIL and ADMIN_PASSWORD. A password is
 * applied once per change of the setting, so one changed later in the app is kept.
 */
function applyAdminSettings() {
  const { email, password } = adminSettings();
  const db = readDatabase();
  const admin = db.users.find((user) => user.id === ADMIN_ID);
  if (!admin) {
    return;
  }

  const changes = [];
  if (email && email !== admin.email) {
    if (db.users.some((user) => user.email === email)) {
      console.warn("ADMIN_EMAIL belongs to another account, so the admin keeps its old address.");
    } else {
      admin.email = email;
      changes.push("email");
    }
  }
  if (password && !verifyPassword(password, admin.settingsPassword)) {
    admin.password = hashPassword(password);
    admin.settingsPassword = admin.password;
    db.sessions = db.sessions.filter((session) => session.userId !== ADMIN_ID);
    changes.push("password");
  }
  if (changes.length) {
    db.auditLogs.push({
      id: createId("audit"),
      userId: ADMIN_ID,
      action: "admin_settings_applied",
      description: `Admin ${changes.join(" and ")} updated from the server settings.`,
      createdAt: now(),
    });
    writeDatabase(db);
  }
  if (verifyPassword(OLD_DEFAULT_PASSWORD, admin.password)) {
    console.warn("The admin still uses the old default password, which is public. Set ADMIN_PASSWORD and restart.");
  }
}

// A bulk job runs in memory, so a restart ends it. Without this it would say "processing" forever.
function failInterruptedJobs() {
  const db = readDatabase();
  const interrupted = db.bulkJobs.filter((job) => job.status === "processing");
  if (!interrupted.length) {
    return;
  }

  interrupted.forEach((job) => {
    job.status = "failed";
    job.summary = `Stopped by a server restart after ${job.results.length} of ${job.emails.length} addresses.`;
  });
  writeDatabase(db);
}

export function readDatabase() {
  ensureDataDirectory();
  return JSON.parse(readFileSync(dataPath, "utf-8"));
}

export function buildDashboard(userId, activeSessionId = null) {
  const db = readDatabase();
  const lookups = db.lookups.filter((entry) => entry.userId === userId).sort(sortByNewest);
  const bulkJobs = db.bulkJobs.filter((entry) => entry.userId === userId).sort(sortByNewest);
  const auditLogs = db.auditLogs.filter((entry) => entry.userId === userId).sort(sortByNewest);

  return {
    lookups: lookups.map(summarizeAnalysis),
    latestLookup: lookups[0] ? summarizeAnalysis(lookups[0]) : null,
    bulkJobs: bulkJobs.map(summarizeBulkJob),
    auditLogs,
    apiKeys: listApiKeys(userId),
    sessions: listSessionsForUser(userId, activeSessionId),
    team: listTeam(userId),
    metrics: buildMetrics(lookups, bulkJobs, auditLogs),
  };
}

// Lists only need the headline of an analysis. The full record is served by getLookupById.
function summarizeAnalysis(entry) {
  return {
    id: entry.id,
    email: entry.email,
    trustScore: entry.trustScore,
    verdict: entry.verdict,
    signals: entry.signals || [],
    breachCount: Math.max(entry.xposedornot?.breaches?.length || 0, entry.leakcheck?.breachCount || 0),
    createdAt: entry.createdAt || entry.timestamp,
  };
}

function summarizeBulkJob(job) {
  return {
    id: job.id,
    name: job.name,
    status: job.status,
    progress: job.progress ?? (job.status === "completed" ? 100 : 0),
    summary: job.summary,
    total: job.emails.length,
    results: job.results.map(summarizeAnalysis),
    createdAt: job.createdAt,
  };
}

export function getBulkJobById(userId, jobId) {
  const job = readDatabase().bulkJobs.find((entry) => entry.userId === userId && entry.id === jobId);
  return job ? summarizeBulkJob(job) : null;
}

export function getLegalDocuments() {
  return [
    {
      title: "Master Terms of Service",
      subtitle: "Legally binding agreement for the use of Phyloc Intelligence.",
      points: [
        "1. ACCEPTANCE & SCOPE: By accessing the API or dashboard, you agree to these Master Terms of Service. These terms apply to all global deployments and enterprise licensing tiers.",
        "2. LICENSING & INTELLECTUAL PROPERTY: Phyloc Security Labs retains all intellectual property rights to the threat intelligence algorithms, UI components, and API schema. Customers are granted a non-exclusive, revocable license to utilize the service for internal security operations.",
        "3. LIMITATION OF LIABILITY: Under no circumstances shall Phyloc Security Labs be liable for any indirect, incidental, special, consequential, or punitive damages, including loss of profits, data, or business interruption, exceeding the total fees paid in the trailing 12 months.",
        "4. INDEMNIFICATION: The Customer agrees to indemnify and hold harmless Phyloc Security Labs against any claims arising from the Customer's unauthorized or unlawful use of the provided intelligence data.",
        "5. SERVICE LEVEL AGREEMENT (SLA): Enterprise clients are guaranteed 99.99% uptime. Scheduled maintenance will be announced 72 hours in advance. Breach of SLA guarantees will result in service credits as defined in the Enterprise contract.",
        "6. GOVERNING LAW: These terms shall be governed by the laws of the State of Delaware, USA, and applicable international laws for global entities, without regard to conflict of law principles.",
      ],
    },
    {
      title: "Global Privacy Policy & Data Processing Agreement",
      subtitle: "GDPR, CCPA, and international data handling standards.",
      points: [
        "1. DATA COLLECTION & RETENTION: We store only minimal metadata required for service operations (account details, API usage logs, session tokens). All lookup payloads are processed ephemerally unless explicitly flagged for retention in Customer settings.",
        "2. GDPR & CCPA COMPLIANCE: We fully comply with the General Data Protection Regulation (GDPR) and California Consumer Privacy Act (CCPA). Users retain the right to access, rectify, or request the deletion of their personal data.",
        "3. INTERNATIONAL TRANSFERS: Data transferred across international borders is protected by Standard Contractual Clauses (SCCs) approved by the European Commission, ensuring adequate protection standards globally.",
        "4. THIRD-PARTY SUB-PROCESSORS: Phyloc utilizes certified sub-processors for infrastructure hosting (e.g., AWS, GCP). A full list of active sub-processors is available upon request.",
        "5. COOKIE POLICY: We use strictly necessary cookies for authentication and session management. No third-party tracking or advertising cookies are utilized within the dashboard.",
      ],
    },
    {
      title: "Acceptable Use Policy",
      subtitle: "Strict boundaries on operational conduct.",
      points: [
        "1. AUTHORIZED USE: Customers may only submit emails and domains they are legally authorized to assess for cybersecurity, fraud prevention, or trust-and-safety purposes.",
        "2. PROHIBITED ACTIVITIES: The use of Phyloc Intelligence for stalking, harassment, unauthorized surveillance, discrimination, unlawful profiling, or credential theft is strictly prohibited.",
        "3. API ABUSE & RATE LIMITING: Automation must respect documented quotas and rate limits. Aggressive load testing without prior written coordination is forbidden and will trigger automatic IP blacklisting.",
        "4. CONSEQUENCES OF BREACH: Violations of this Acceptable Use Policy will result in immediate account suspension without refund, preservation of audit logs, and potential escalation to local and international law enforcement authorities.",
      ],
    },
    {
      title: "Security & Compliance Standards",
      subtitle: "How we protect your intelligence streams.",
      points: [
        "1. ENCRYPTION: All data is encrypted in transit using TLS 1.3 or higher, and at rest using AES-256 encryption managed by enterprise-grade Key Management Services (KMS).",
        "2. COMPLIANCE ALIGNMENT: Phyloc infrastructure is built in alignment with SOC2 Type II and ISO 27001 control frameworks. Annual third-party penetration testing reports are available to Enterprise clients under NDA.",
        "3. INCIDENT RESPONSE: In the event of a confirmed data breach impacting Customer data, Phyloc Security Labs will notify the designated administrative contact within 72 hours, in compliance with global breach notification mandates.",
        "4. VULNERABILITY DISCLOSURE: We maintain a responsible disclosure program. Security researchers are encouraged to report findings to security@phyloc.io. Safe harbor is provided for authorized, non-destructive testing.",
      ],
    }
  ];
}

export function createUser(email, password) {
  if (!email || !password || password.length < 10) {
    throw httpError(400, "Enter a valid email and a password of at least 10 characters.");
  }

  const db = readDatabase();
  if (db.users.some((user) => user.email.toLowerCase() === String(email).toLowerCase())) {
    throw httpError(409, "An account already exists for that email.");
  }

  const user = {
    id: createId("usr"),
    email: String(email).toLowerCase(),
    name: String(email).split("@")[0],
    role: "analyst",
    plan: "pro",
    password: hashPassword(password),
    createdAt: now(),
  };
  db.users.push(user);
  db.auditLogs.push({
    id: createId("audit"),
    userId: user.id,
    action: "account_created",
    description: `Created account for ${user.email}.`,
    createdAt: now(),
  });
  writeDatabase(db);
  return user;
}

export function createSession(userId, request) {
  const db = readDatabase();
  const token = randomBytes(24).toString("hex");
  const session = {
    id: createId("sess"),
    userId,
    tokenHash: hashValue(token),
    userAgent: request.headers["user-agent"] || "Unknown",
    ipAddress: request.socket.remoteAddress || "Unknown",
    createdAt: now(),
    lastSeenAt: now(),
  };
  db.sessions.push(session);
  db.auditLogs.push({
    id: createId("audit"),
    userId,
    action: "session_created",
    description: "User signed in and created a new session.",
    createdAt: now(),
  });
  writeDatabase(db);
  return token;
}

export function getUserBySessionToken(token) {
  if (!token) {
    return null;
  }

  const db = readDatabase();
  const session = db.sessions.find((entry) => compareHashes(entry.tokenHash, hashValue(token)));
  if (!session) {
    return null;
  }

  // Saving rewrites the whole file, so record activity once a minute, not on every request.
  if (Date.now() - new Date(session.lastSeenAt).getTime() > SESSION_TOUCH_MS) {
    session.lastSeenAt = now();
    writeDatabase(db);
  }
  return db.users.find((user) => user.id === session.userId) || null;
}

export function getSessionByToken(token) {
  if (!token) {
    return null;
  }

  const db = readDatabase();
  return db.sessions.find((entry) => compareHashes(entry.tokenHash, hashValue(token))) || null;
}

export async function recordLookup(userId, email, options = {}) {
  const analysis = await analyzeEmail(email, options);
  const lookup = enrichLookup(userId, analysis);
  // Read after the analysis: it takes seconds, and saving an older copy would undo anything written meanwhile.
  const db = readDatabase();
  db.lookups.push(lookup);
  const auditEntry = {
    id: createId("audit"),
    userId,
    action: "lookup_created",
    description: `Ran lookup for ${lookup.email} with ${lookup.verdict} verdict.`,
    createdAt: now(),
  };
  db.auditLogs.push(auditEntry);
  writeDatabase(db);

  return {
    lookup,
    auditEntry,
    dashboardMetrics: buildMetrics(
      db.lookups.filter((entry) => entry.userId === userId),
      db.bulkJobs.filter((entry) => entry.userId === userId),
      db.auditLogs.filter((entry) => entry.userId === userId),
    ),
  };
}

export async function createBulkJob(userId, emails) {
  const entries = Array.isArray(emails) ? emails.map(readAddress).filter(Boolean) : [];
  const skipped = entries.filter((entry) => !checkSyntax(entry).valid);
  const filteredEmails = entries.filter((entry) => checkSyntax(entry).valid).slice(0, 250);
  if (!filteredEmails.length) {
    throw httpError(400, skipped.length ? "None of these entries is an email address." : "Provide at least one email address.");
  }

  const job = {
    id: createId("bulk"),
    userId,
    name: `Bulk Scan ${new Date().toLocaleDateString("en-US")}`,
    status: "processing",
    progress: 0,
    summary: `Initializing scan for ${filteredEmails.length} addresses...`,
    emails: filteredEmails,
    results: [],
    createdAt: now(),
  };

  const db = readDatabase();
  db.bulkJobs.push(job);
  
  const auditEntry = {
    id: createId("audit"),
    userId,
    action: "bulk_job_created",
    description: `Started bulk scan with ${filteredEmails.length} addresses.`,
    createdAt: now(),
  };
  db.auditLogs.push(auditEntry);
  writeDatabase(db);

  // Detached background processor
  (async () => {
    try {
      const results = [];
      const total = filteredEmails.length;
      for (let i = 0; i < total; i++) {
        // Small arbitrary delay just to make progress visually pleasant if API is incredibly fast
        await new Promise(resolve => setTimeout(resolve, 200)); 
        
        const res = await analyzeEmail(filteredEmails[i]);
        results.push(res);
        
        // Update job progress
        const currentDb = readDatabase();
        const activeJob = currentDb.bulkJobs.find(j => j.id === job.id);
        if (activeJob) {
          activeJob.results = results;
          activeJob.progress = Math.round(((i + 1) / total) * 100);
          activeJob.summary = `Processing ${i + 1} of ${total} addresses...`;
          writeDatabase(currentDb);
        }
      }
      
      // Finalize job
      const finalDb = readDatabase();
      const finalJob = finalDb.bulkJobs.find(j => j.id === job.id);
      if (finalJob) {
        const highRisk = results.filter((item) => RISKY_VERDICTS.includes(item.verdict)).length;
        const caution = results.filter((item) => item.verdict === "Caution").length;
        
        finalJob.status = "completed";
        finalJob.progress = 100;
        finalJob.summary = `${total} scanned, ${highRisk} high or critical risk, ${caution} caution.`;
        writeDatabase(finalDb);
      }
    } catch (e) {
      console.error(`Background bulk job failed: ${e.message}`);
      const errDb = readDatabase();
      const errJob = errDb.bulkJobs.find(j => j.id === job.id);
      if (errJob) {
        errJob.status = "failed";
        errJob.summary = "Scan failed due to an internal error.";
        writeDatabase(errDb);
      }
    }
  })();

  return { job: summarizeBulkJob(job), skipped, auditEntry };
}

export function createApiKey(userId, name) {
  const db = readDatabase();
  const key = buildApiKeyRecord(userId, name);
  db.apiKeys.push(key.record);
  db.auditLogs.push({
    id: createId("audit"),
    userId,
    action: "api_key_created",
    description: `Created API key ${name}.`,
    createdAt: now(),
  });
  writeDatabase(db);
  return { plaintextKey: key.plaintextKey, apiKeys: listApiKeys(userId) };
}

export function revokeApiKey(userId, keyId) {
  const db = readDatabase();
  const key = db.apiKeys.find((entry) => entry.userId === userId && entry.id === keyId);
  if (!key) {
    throw httpError(404, "API key not found.");
  }

  db.apiKeys = db.apiKeys.filter((entry) => entry !== key);
  const auditEntry = {
    id: createId("audit"),
    userId,
    action: "api_key_revoked",
    description: `Revoked API key ${key.name}.`,
    createdAt: now(),
  };
  db.auditLogs.push(auditEntry);
  writeDatabase(db);
  return auditEntry;
}

export function rotateApiKey(userId) {
  const db = readDatabase();
  db.apiKeys = db.apiKeys.filter((entry) => entry.userId !== userId);
  const key = buildApiKeyRecord(userId, "Primary API Key");
  db.apiKeys.push(key.record);
  const auditEntry = {
    id: createId("audit"),
    userId,
    action: "api_key_rotated",
    description: "Rotated primary API key.",
    createdAt: now(),
  };
  db.auditLogs.push(auditEntry);
  writeDatabase(db);
  return { plaintextKey: key.plaintextKey, auditEntry };
}

export function resolveUserByApiKey(plaintextKey) {
  if (!plaintextKey) {
    return null;
  }

  const db = readDatabase();
  const hashed = hashValue(plaintextKey);
  const apiKey = db.apiKeys.find((entry) => compareHashes(entry.hash, hashed));
  if (!apiKey) {
    return null;
  }

  apiKey.lastUsedAt = now();
  writeDatabase(db);
  return db.users.find((user) => user.id === apiKey.userId) || null;
}

export function revokeSession(userId, sessionId) {
  const db = readDatabase();
  const before = db.sessions.length;
  db.sessions = db.sessions.filter((entry) => !(entry.userId === userId && entry.id === sessionId));
  if (db.sessions.length === before) {
    throw httpError(404, "Session not found.");
  }

  const auditEntry = {
    id: createId("audit"),
    userId,
    action: "session_revoked",
    description: `Revoked session ${sessionId}.`,
    createdAt: now(),
  };
  db.auditLogs.push(auditEntry);
  writeDatabase(db);
  return auditEntry;
}

export function updatePassword(userId, currentPassword, nextPassword) {
  if (!nextPassword || nextPassword.length < 10) {
    throw httpError(400, "New password must be at least 10 characters.");
  }

  const db = readDatabase();
  const user = db.users.find((entry) => entry.id === userId);
  if (!user) {
    throw httpError(404, "User not found.");
  }

  if (!verifyPassword(currentPassword, user.password)) {
    throw httpError(400, "Current password is incorrect.");
  }

  user.password = hashPassword(nextPassword);
  const auditEntry = {
    id: createId("audit"),
    userId,
    action: "password_updated",
    description: "Updated account password.",
    createdAt: now(),
  };
  db.auditLogs.push(auditEntry);
  writeDatabase(db);
  return auditEntry;
}

export function updateProfile(userId, name) {
  const trimmed = String(name || "").trim();
  if (!trimmed) {
    throw httpError(400, "Name is required.");
  }

  const db = readDatabase();
  const user = db.users.find((entry) => entry.id === userId);
  if (!user) {
    throw httpError(404, "User not found.");
  }

  user.name = trimmed;
  const auditEntry = {
    id: createId("audit"),
    userId,
    action: "profile_updated",
    description: `Updated display name to ${trimmed}.`,
    createdAt: now(),
  };
  db.auditLogs.push(auditEntry);
  writeDatabase(db);
  return { user: sanitizeUser(user), auditEntry };
}

export function getLookupById(userId, lookupId) {
  const db = readDatabase();
  const lookup = db.lookups.find((entry) => entry.userId === userId && entry.id === lookupId);
  return lookup ? withBreakdown(lookup) : null;
}

export function listLookups(userId) {
  return readDatabase()
    .lookups.filter((entry) => entry.userId === userId)
    .sort(sortByNewest)
    .map(withBreakdown);
}

// Lookups saved before the engine kept its working get it worked out from their stored answers.
function withBreakdown(lookup) {
  return lookup.breakdown ? lookup : { ...lookup, breakdown: explainSaved(lookup) };
}

export function listApiKeys(userId) {
  const db = readDatabase();
  return db.apiKeys
    .filter((entry) => entry.userId === userId)
    .map((entry) => ({
      id: entry.id,
      name: entry.name,
      preview: entry.preview,
      createdAt: entry.createdAt,
      lastUsedAt: entry.lastUsedAt || null,
    }));
}

export function listSessionsForUser(userId, activeSessionId = null) {
  const db = readDatabase();
  return db.sessions
    .filter((entry) => entry.userId === userId)
    .map((entry) => ({
      id: entry.id,
      userAgent: entry.userAgent,
      ipAddress: entry.ipAddress,
      createdAt: entry.createdAt,
      lastSeenAt: entry.lastSeenAt,
      current: entry.id === activeSessionId,
    }));
}

// Only admins see every account. Anyone can register, so everyone else sees just themselves.
export function listTeam(userId) {
  const db = readDatabase();
  const viewer = db.users.find((user) => user.id === userId);
  const visible = viewer?.role === "admin" ? db.users : db.users.filter((user) => user.id === userId);
  return visible.map(sanitizeUser);
}

export function sanitizeUser(user) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    plan: user.plan,
    createdAt: user.createdAt,
  };
}

export function verifyPassword(password, storedValue) {
  const [salt, hash] = String(storedValue || "").split(":");
  if (!salt || !hash) {
    return false;
  }

  const candidate = pbkdf2Sync(String(password || ""), salt, 310000, 32, "sha256").toString("hex");
  return compareHashes(hash, candidate);
}

function hashPassword(password) {
  const salt = randomBytes(16).toString("hex");
  const hash = pbkdf2Sync(password, salt, 310000, 32, "sha256").toString("hex");
  return `${salt}:${hash}`;
}

function enrichLookup(userId, analysis) {
  return {
    id: createId("lookup"),
    userId,
    createdAt: now(),
    ...analysis,
  };
}

function buildApiKeyRecord(userId, name) {
  const plaintextKey = `tru_${randomBytes(18).toString("hex")}`;
  return {
    plaintextKey,
    record: {
      id: createId("key"),
      userId,
      name,
      hash: hashValue(plaintextKey),
      preview: `${plaintextKey.slice(0, 8)}...${plaintextKey.slice(-4)}`,
      createdAt: now(),
      lastUsedAt: null,
    },
  };
}

function buildMetrics(lookups, bulkJobs, auditLogs) {
  const highRiskCount = lookups.filter((entry) => RISKY_VERDICTS.includes(entry.verdict)).length;
  return [
    { label: "Lookups", value: String(lookups.length), detail: "Persisted single-email analyses" },
    { label: "High Risk", value: String(highRiskCount), detail: "Verdicts requiring extra verification" },
    { label: "Bulk Jobs", value: String(bulkJobs.length), detail: "Stored multi-email scans" },
    { label: "Audit Entries", value: String(auditLogs.length), detail: "Accountable actions captured server-side" },
  ];
}

function ensureDataDirectory() {
  mkdirSync(dirname(dataPath), { recursive: true });
}

function writeDatabase(data) {
  writeFileSync(dataPath, JSON.stringify(data, null, 2));
}

function hashValue(value) {
  return createHash("sha256").update(value).digest("hex");
}

function compareHashes(a, b) {
  const left = Buffer.from(a, "utf-8");
  const right = Buffer.from(b, "utf-8");
  return left.length === right.length && timingSafeEqual(left, right);
}

function sortByNewest(a, b) {
  return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
}

function now() {
  return new Date().toISOString();
}

function createId(prefix) {
  return `${prefix}_${randomBytes(6).toString("hex")}`;
}
