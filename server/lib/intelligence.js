import { analyzeDns } from './enrichers/dns.js';
import { checkDisposable } from './enrichers/disposable.js';
import { queryEmailRep, scoreEmailRep } from './enrichers/emailrep.js';
import { queryLeakCheck } from './enrichers/leakcheck.js';
import { checkLookalike } from './enrichers/lookalike.js';
import { checkRegistration } from './enrichers/registration.js';
import { checkSpamReports } from './enrichers/stopforumspam.js';
import { checkThreatFeeds } from './enrichers/threatfeeds.js';
import { queryXposedOrNot } from './enrichers/xposedornot.js';
import { FREE_MAIL, splitDomain } from './domains.js';
import { analyzePatterns } from './patterns.js';
import { checkSyntax } from './address.js';
import { ENGINE, explainScore, getVerdict } from './scoring.js';
import { explainScoreV1 } from './scoring-v1.js';

const emailRepKey = () => process.env.EMAILREP_API_KEY || '';

const DAY = 24 * 60 * 60 * 1000;
const MAX_CACHE_SIZE = 10000;
const lookupCache = new Map();

/**
 * Checks one address against every source at once.
 * options.bypassCache asks every source again. options.onSource(component) is
 * called with a scored component as soon as its source has answered.
 */
async function analyzeEmail(email, options = {}) {
  const startTime = Date.now();
  const cached = lookupCache.get(email);
  if (!options.bypassCache && cached && Date.now() - cached.cachedAt < DAY) {
    reportAll(cached.result, options.onSource);
    return { ...cached.result, cached: true };
  }

  const result = {
    email,
    engine: ENGINE,
    timestamp: new Date().toISOString(),
    syntax: checkSyntax(email),
    patterns: [],
    dns: null,
    registration: null,
    threatfeeds: null,
    spamreports: null,
    lookalike: null,
    disposable: null,
    leakcheck: null,
    xposedornot: null,
    emailrep: null,
    scores: {},
    trustScore: 0,
    riskLevel: 'Unknown',
    verdict: 'Unknown',
    signals: [],
    details: [],
    executionTimeMs: 0
  };

  if (!result.syntax.valid) {
    result.breakdown = explainScore(result);
    result.riskLevel = result.verdict = getVerdict(0);
    result.signals.push('INVALID_SYNTAX');
    result.details.push(result.syntax.error);
    reportAll(result, options.onSource);
    result.executionTimeMs = Date.now() - startTime;
    return result;
  }

  const { local, domain } = result.syntax;
  const { registrable } = splitDomain(domain);
  const report = (id) => options.onSource?.(explainScore(result).components.find((component) => component.id === id));

  // These need no network.
  result.patterns = analyzePatterns(local, domain);
  result.lookalike = checkLookalike(local, domain);

  // Runs one source. A failure is kept as an error, so the score can leave that source out.
  const ask = async (id, work) => {
    try {
      result[id] = await work();
    } catch (error) {
      result[id] = { error: error.message };
    }
    report(id);
  };
  // Breach and reputation sources return their own success flag, kept under scores.
  const askPeople = async (id, work, score = () => ({})) => {
    const answer = await work();
    result[id] = answer.success && (answer.found ?? true) ? answer.data || answer : null;
    result.scores[id] = answer.success ? score(answer) : { error: answer.error || 'No answer' };
    report(id);
  };

  const mail = ask('dns', () => analyzeDns(email));
  if (FREE_MAIL.has(domain)) report('registration');
  if (!emailRepKey()) {
    result.scores.emailrep = { error: 'No API key set', needsKey: true };
    report('emailrep');
  }
  report('patterns');

  await Promise.all([
    mail,
    FREE_MAIL.has(domain) ? null : ask('registration', () => checkRegistration(registrable)),
    ask('threatfeeds', () => checkThreatFeeds(domain)),
    ask('spamreports', () => checkSpamReports(email)),
    ask('disposable', () => checkDisposable(email, mail.then(() => result.dns?.mx?.mxRecords || []))),
    askPeople('leakcheck', () => queryLeakCheck(email)),
    askPeople('xposedornot', () => queryXposedOrNot(email)),
    emailRepKey() ? askPeople('emailrep', () => queryEmailRep(email, emailRepKey()), scoreEmailRep) : null
  ]);
  // How a lookalike counts depends on the domain's age, so it is reported last.
  report('lookalike');

  result.breakdown = explainScore(result);
  result.trustScore = result.breakdown.score;
  result.riskLevel = result.verdict = getVerdict(result.trustScore);
  result.signals = collectSignals(result);
  result.details = collectDetails(result);
  result.executionTimeMs = Date.now() - startTime;

  // An answer with gaps in it is not kept, so the next check can fill them.
  const complete = result.breakdown.components.every((component) => component.available || component.id === 'emailrep' || (component.id === 'registration' && result.registration?.supported === false));
  if (complete) {
    if (lookupCache.size >= MAX_CACHE_SIZE) lookupCache.delete(lookupCache.keys().next().value);
    lookupCache.set(email, { cachedAt: Date.now(), result });
  }
  return result;
}

// Reports saved before engine 2 are explained with the rules that scored them.
const explainSaved = (lookup) => lookup.breakdown || (lookup.engine ? explainScore(lookup) : explainScoreV1(lookup));

function reportAll(result, onSource) {
  if (onSource) result.breakdown.components.forEach((component) => onSource(component));
}

// ============================================================
// Signals and details
// ============================================================

const PATTERN_SIGNALS = {
  'Role-based email account': 'ROLE_ACCOUNT',
  'Role name at a free mail provider': 'ROLE_AT_FREE_MAIL',
  'Suspicious top-level domain': 'SUSPICIOUS_TLD',
  'Throwaway name': 'HIGH_RISK_PATTERN',
  'Random-looking name': 'RANDOM_NAME',
  'Numeric-heavy local part': 'NUMERIC_HEAVY',
  'Dotted to look different': 'DOTTED_GMAIL'
};

function collectSignals(result) {
  const signals = new Set(result.patterns.map((pattern) => PATTERN_SIGNALS[pattern]).filter(Boolean));
  const add = (when, signal) => when && signals.add(signal);
  const { dns, registration, lookalike, xposedornot, emailrep } = result;

  add(result.threatfeeds?.listed, 'THREAT_LISTED');
  add(result.spamreports?.reported, 'SPAM_REPORTED');
  add(result.disposable?.isDisposable, 'DISPOSABLE_EMAIL');
  add(lookalike?.match && (lookalike.kind !== 'typo' || !(registration?.ageDays > 5 * 365)), lookalike?.strength === 'strong' ? 'LOOKALIKE' : 'LOOKALIKE_POSSIBLE');
  add(registration?.onHold, 'DOMAIN_ON_HOLD');
  if (Number.isFinite(registration?.ageDays)) {
    if (registration.ageDays < 30) signals.add('NEW_DOMAIN');
    else add(registration.ageDays < 365, 'YOUNG_DOMAIN');
  }

  add(dns?.mx?.hasMx, 'HAS_MX_RECORD');
  add(dns?.mx?.hasMx === false, 'NO_MX_RECORD');
  if (dns?.mx?.hasMx) {
    const mailbox = dns.smtp?.mailbox;
    signals.add(mailbox === 'exists' ? 'SMTP_VERIFIED' : mailbox === 'missing' ? 'MAILBOX_MISSING' : 'SMTP_UNVERIFIED');
    add(dns.senderRules?.known && !dns.senderRules.spf && !dns.senderRules.dmarc, 'EASY_TO_FORGE');
  }

  add(emailrep?.details?.credentialsLeaked, 'CREDENTIALS_LEAKED');
  add(emailrep?.details?.maliciousActivity, 'MALICIOUS_ACTIVITY');
  add(emailrep?.details?.spam, 'SPAM_SOURCE');
  add(emailrep?.suspicious, 'SUSPICIOUS_REPUTATION');

  add(result.leakcheck?.found, 'DATA_BREACH_DETECTED');
  add(xposedornot?.found, 'BREACH_CONFIRMED');
  add(xposedornot?.breaches?.some((breach) => breach.passwordRisk === 'plaintext'), 'PLAINTEXT_PASSWORD_EXPOSED');
  return [...signals];
}

// Plain lines for people reading the JSON.
function collectDetails(result) {
  const { dns, registration, threatfeeds, spamreports, lookalike, disposable, leakcheck, xposedornot } = result;
  const lines = result.patterns.map((pattern) => `Address: ${pattern}`);
  if (dns?.error) lines.push(`Mail servers: ${dns.error}`);
  else if (dns) {
    lines.push(dns.mx.hasMx ? `Mail servers: ${dns.mx.mxRecords.map((record) => record.exchange).join(', ')}` : 'Mail servers: none');
    lines.push(`SPF: ${dns.senderRules?.spf ? 'set' : 'missing'}, DMARC: ${dns.senderRules?.dmarc?.policy || 'missing'}`);
  }
  if (registration?.createdAt) lines.push(`Domain registered: ${registration.createdAt.slice(0, 10)}`);
  if (threatfeeds?.asked) lines.push(`Threat feeds: ${threatfeeds.listed ? `listed by ${threatfeeds.listedBy.join(' and ')}` : `not listed by ${threatfeeds.asked.join(' or ')}`}`);
  if (spamreports?.reported) lines.push(`Spam reports: ${spamreports.reports}, last on ${spamreports.lastSeen?.slice(0, 10)}`);
  if (lookalike?.match) lines.push(`Lookalike: resembles ${lookalike.real}`);
  if (disposable?.isDisposable) lines.push(`Disposable provider: ${disposable.source}`);
  if (leakcheck?.found) lines.push(`LeakCheck: in ${leakcheck.breachCount} breach databases`);
  if (xposedornot?.breaches?.length) lines.push(`XposedOrNot: in ${xposedornot.breaches.length} known breaches`);
  return lines;
}

// ============================================================
// Bulk Analysis
// ============================================================

async function analyzeBulk(emails, options = {}) {
  const results = [];
  const errors = [];

  for (const email of emails) {
    try {
      const trimmed = email.trim().toLowerCase();
      if (!trimmed) continue;
      const result = await analyzeEmail(trimmed, options);
      results.push(result);
    } catch (e) {
      errors.push({ email, error: e.message });
    }
  }

  return {
    total: results.length + errors.length,
    analyzed: results.length,
    errors: errors.length,
    results,
    errorDetails: errors.length > 0 ? errors : undefined,
    timestamp: new Date().toISOString()
  };
}

// ============================================================
// Dashboard Metrics
// ============================================================

function computeDashboardMetrics(lookups) {
  if (!lookups || lookups.length === 0) {
    return {
      totalLookups: 0,
      safePercentage: 0,
      cautionPercentage: 0,
      highRiskPercentage: 0,
      criticalRiskPercentage: 0,
      breachRate: 0,
      disposableRate: 0,
      riskDistribution: { safe: 0, lowRisk: 0, caution: 0, highRisk: 0, critical: 0 },
      topThreats: []
    };
  }

  const verdicts = { Safe: 0, 'Low Risk': 0, Caution: 0, 'High Risk': 0, 'Critical Risk': 0 };
  let breachedCount = 0;
  let disposableCount = 0;
  const threatCounts = {};

  for (const l of lookups) {
    const v = l.verdict || l.result || 'Unknown';
    verdicts[v] = (verdicts[v] || 0) + 1;
    if (l.leakcheck?.found || l.xposedornot?.found) breachedCount++;
    if (l.disposable?.isDisposable) disposableCount++;

    // Track threat types
    if (l.signals) {
      for (const s of l.signals) {
        threatCounts[s] = (threatCounts[s] || 0) + 1;
      }
    }
  }

  const total = lookups.length;
  const topThreats = Object.entries(threatCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([signal, count]) => ({ signal, count, percentage: Math.round((count / total) * 100) }));

  return {
    totalLookups: total,
    safePercentage: Math.round(((verdicts.Safe || 0) / total) * 100),
    lowRiskPercentage: Math.round(((verdicts['Low Risk'] || 0) / total) * 100),
    cautionPercentage: Math.round(((verdicts.Caution || 0) / total) * 100),
    highRiskPercentage: Math.round(((verdicts['High Risk'] || 0) / total) * 100),
    criticalRiskPercentage: Math.round(((verdicts['Critical Risk'] || 0) / total) * 100),
    breachRate: Math.round((breachedCount / total) * 100),
    disposableRate: Math.round((disposableCount / total) * 100),
    riskDistribution: verdicts,
    topThreats
  };
}

export function getProviderManifest() {
  return [
    { id: 'dns', name: 'Mail server lookup', status: 'active' },
    { id: 'threatfeeds', name: process.env.SPAMHAUS_DQS_KEY ? 'Cloudflare, Quad9 and Spamhaus' : 'Cloudflare and Quad9', status: 'active' },
    { id: 'registration', name: 'Domain registries', status: 'active' },
    { id: 'spamreports', name: 'StopForumSpam', status: 'active' },
    { id: 'disposable', name: 'Disposable address lists', status: 'active' },
    { id: 'leakcheck', name: 'LeakCheck', status: 'active' },
    { id: 'xposedornot', name: 'XposedOrNot', status: 'active' },
    { id: 'emailrep', name: 'EmailRep', status: emailRepKey() ? 'active' : 'needs_key' }
  ];
}

export {
  analyzeEmail,
  analyzeBulk,
  computeDashboardMetrics,
  explainSaved,
  explainScore,
  getVerdict
};
