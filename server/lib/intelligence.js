import { analyzeDns } from './enrichers/dns.js';
import { checkDisposable } from './enrichers/disposable.js';
import { queryEmailRep, scoreEmailRep } from './enrichers/emailrep.js';
import { queryLeakCheck, scoreLeakCheck } from './enrichers/leakcheck.js';
import { queryXposedOrNot, queryPastes, scoreXposedOrNot } from './enrichers/xposedornot.js';

// All sources are FREE — no API keys needed
const CONFIG = {
  useDisposable: true,
  useDns: true,
  useEmailRep: true,       // free without key
  useLeakCheck: true,       // free, no auth
  useXposedOrNot: true      // free, no auth
};
// Configuration has been updated to use free sources

const lookupCache = new Map();
const MAX_CACHE_SIZE = 10000;

// ============================================================
// Pattern-based heuristics (already present in original code)
// ============================================================
const suspiciousTlds = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'club', 'online',
  'site', 'win', 'bid', 'loan', 'date', 'men', 'click', 'download',
  'review', 'stream', 'trade', 'webcam', 'science', 'party', 'racing',
  'gdn', 'work', 'host', 'wang', 'link', 'live'
]);

const rolePrefixes = [
  'admin', 'support', 'info', 'contact', 'sales', 'help', 'noreply',
  'no-reply', 'postmaster', 'webmaster', 'mailer-daemon', 'abuse',
  'security', 'billing', 'accounts', 'team', 'newsletter'
];

const highRiskPatterns = [
  /^(test|temp|tmp|mail|spam|junk|fake|trash|throw|nada)/i,
  /mailinator/i, /guerrilla/i, /sharklasers/i, /yopmail/i
];

function checkSyntax(email) {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email)) {
    return { valid: false, error: 'Invalid email format' };
  }
  const [local, domain] = email.split('@');
  if (local.length > 64) return { valid: false, error: 'Local part too long (>64 chars)' };
  if (domain.length > 255) return { valid: false, error: 'Domain too long (>255 chars)' };
  return { valid: true, local, domain: domain.toLowerCase() };
}

function analyzePatterns(local, domain) {
  const findings = [];

  // Role-based account detection
  const isRoleAccount = rolePrefixes.some(p => local.startsWith(p));
  if (isRoleAccount) findings.push('Role-based email account');

  // Suspicious TLD
  const tld = domain.split('.').pop();
  const isSuspiciousTld = suspiciousTlds.has(tld);
  if (isSuspiciousTld) findings.push('Suspicious top-level domain');

  // High-risk pattern match
  const matchesHighRisk = highRiskPatterns.some(p => p.test(local) || p.test(domain));
  if (matchesHighRisk) findings.push('Known high-risk pattern detected');

  // Numeric-heavy local part
  const digitRatio = (local.match(/\d/g) || []).length / local.length;
  if (digitRatio > 0.5 && local.length > 6) findings.push('Numeric-heavy local part');

  // Consecutive dots or special chars
  if (/\.{2,}/.test(domain)) findings.push('Consecutive dots in domain');
  if (/[^a-zA-Z0-9._-]/.test(local)) findings.push('Unusual characters in local part');

  return findings;
}

// ============================================================
// Main Analysis Orchestrator
// ============================================================

async function analyzeEmail(email, options = {}) {
  const startTime = Date.now();
  if (!options.bypassCache && lookupCache.has(email)) {
    const cached = lookupCache.get(email);
    if (Date.now() - cached.cachedAt < 24 * 60 * 60 * 1000) {
      return { ...cached.result, cached: true };
    }
  }

  const result = {
    email,
    timestamp: new Date().toISOString(),
    syntax: null,
    patterns: [],
    dns: null,
    disposable: null,
    emailrep: null,
    hibp: null,
    dehashed: null,
    intelx: null,
    scores: {},
    trustScore: 50,       // 0-100 (default neutral)
    riskLevel: 'Unknown',
    verdict: 'Unknown',
    signals: [],
    details: [],
    executionTimeMs: 0
  };

  try {
    // ----------------------------------------------------------
    // 1. Syntax Validation (always runs, synchronous)
    // ----------------------------------------------------------
    result.syntax = checkSyntax(email);
    if (!result.syntax.valid) {
      result.trustScore = 0;
      result.riskLevel = 'High Risk';
      result.verdict = 'High Risk';
      result.signals.push('INVALID_SYNTAX');
      result.details.push(result.syntax.error);
      result.executionTimeMs = Date.now() - startTime;
      return result;
    }

    // ----------------------------------------------------------
    // 2. Pattern Analysis (always runs)
    // ----------------------------------------------------------
    const { local, domain } = result.syntax;
    result.patterns = analyzePatterns(local, domain);

    // ----------------------------------------------------------
    // 3-7. External API Enrichments (Parallel Execution)
    // ----------------------------------------------------------
    const tasks = [];

    // DNS Task
    tasks.push(
      analyzeDns(email)
        .then(res => { result.dns = res; })
        .catch(e => { result.dns = { error: e.message }; })
    );

    // Disposable Task
    tasks.push(
      checkDisposable(email)
        .then(res => { result.disposable = res; })
        .catch(e => { result.disposable = { error: e.message }; })
    );

    // EmailRep Task
    if (CONFIG.useEmailRep) {
      tasks.push(
        queryEmailRep(email, CONFIG.emailrepKey)
          .then(raw => {
            result.emailrep = raw.success ? raw.data : null;
            result.scores.emailrep = scoreEmailRep(raw);
          })
          .catch(e => {
            result.emailrep = null;
            result.scores.emailrep = { score: 0, signals: [], error: e.message };
          })
      );
    }

    // LeakCheck Task
    if (CONFIG.useLeakCheck) {
      tasks.push(
        queryLeakCheck(email)
          .then(async lcData => {
            result.leakcheck = lcData.success && lcData.found ? lcData : null;
            result.scores.leakcheck = scoreLeakCheck(lcData);
            if (result.scores.leakcheck.severity !== 'none') {
              await sleep(1100); // respect rate limit
            }
          })
          .catch(e => {
            result.leakcheck = null;
            result.scores.leakcheck = { score: 0, signals: [], error: e.message };
          })
      );
    }

    // XposedOrNot Task
    if (CONFIG.useXposedOrNot) {
      tasks.push(
        queryXposedOrNot(email)
          .then(xoData => {
            result.xposedornot = xoData.success && xoData.found ? xoData : null;
            result.scores.xposedornot = scoreXposedOrNot(xoData);
            return queryPastes(email);
          })
          .then(pasteData => {
            if (pasteData && pasteData.success && pasteData.found) {
              result.xposedornot = result.xposedornot || {};
              result.xposedornot.pastes = pasteData.pastes;
              result.xposedornot.pasteCount = pasteData.pasteCount;
            }
          })
          .catch(e => {
            result.xposedornot = null;
            result.scores.xposedornot = { score: 0, signals: [], error: e.message };
          })
      );
    }

    await Promise.allSettled(tasks);

    // ----------------------------------------------------------
    // 9. Compute Final Trust Score (Weighted Ensemble)
    // ----------------------------------------------------------
    result.trustScore = computeFinalScore(result, local);

    // ----------------------------------------------------------
    // 10. Generate Verdict
    // ----------------------------------------------------------
    result.verdict = getVerdict(result.trustScore);
    result.riskLevel = result.verdict;

    // ----------------------------------------------------------
    // 11. Collect All Signals & Details
    // ----------------------------------------------------------
    result.signals = collectSignals(result);
    result.details = collectDetails(result);

  } catch (e) {
    result.error = e.message;
    result.trustScore = 0;
    result.riskLevel = 'Error';
    result.verdict = 'Error';
    result.signals.push('ANALYSIS_ERROR');
    result.details.push(`Analysis encountered an error: ${e.message}`);
  }

  result.executionTimeMs = Date.now() - startTime;

  if (lookupCache.size >= MAX_CACHE_SIZE) {
    const firstKey = lookupCache.keys().next().value;
    lookupCache.delete(firstKey);
  }
  lookupCache.set(email, { cachedAt: Date.now(), result });

  return result;
}

// ============================================================
// Scoring Engine — Weighted Ensemble
// ============================================================

function computeFinalScore(result, local) {
  // ---------------------------------------------------------------
  // Weights — only for enrichers that ACTUALLY EXIST in the system.
  // Must sum to 1.0 across all active sources.
  // ---------------------------------------------------------------
  const weights = {
    syntax:      0.05,   //  5%  — basic format validation
    patterns:    0.08,   //  8%  — heuristic pattern flags
    dns:         0.22,   // 22%  — DNS + MX + SMTP verification
    disposable:  0.10,   // 10%  — disposable provider check
    emailrep:    0.15,   // 15%  — EmailRep reputation
    leakcheck:   0.15,   // 15%  — LeakCheck breach data
    xposedornot: 0.15,   // 15%  — XposedOrNot breach data
    domain:      0.10    // 10%  — domain reputation heuristic
  };

  // ---------------------------------------------------------------
  // Domain Reputation — major email providers are inherently safe
  // ---------------------------------------------------------------
  const domain = result.syntax?.domain || '';
  const majorProviders = new Set([
    'gmail.com', 'google.com', 'googlemail.com',
    'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'microsoft.com',
    'yahoo.com', 'ymail.com', 'aol.com',
    'icloud.com', 'me.com', 'mac.com', 'apple.com',
    'protonmail.com', 'proton.me', 'pm.me',
    'zoho.com', 'zohomail.com',
    'fastmail.com', 'tutanota.com', 'tuta.io',
    'hey.com', 'mail.com',
    'amazon.com', 'facebook.com', 'meta.com', 'twitter.com', 'x.com',
    'github.com', 'linkedin.com', 'salesforce.com', 'oracle.com',
    'ibm.com', 'adobe.com', 'cisco.com', 'intel.com', 'nvidia.com',
    'netflix.com', 'spotify.com', 'stripe.com', 'shopify.com'
  ]);

  // Check for well-known corporate/provider domains
  const isMajorProvider = majorProviders.has(domain);
  // Check for domains with established corporate TLDs
  const hasCorpTld = /\.(com|org|net|edu|gov|mil|int)$/i.test(domain);

  let totalWeight = 0;
  let weightedScore = 0;

  // --- 1. Syntax (always available) ---
  weightedScore += (result.syntax?.valid ? 100 : 0) * weights.syntax;
  totalWeight += weights.syntax;

  // --- 2. Pattern Analysis ---
  // Role-based accounts on major providers (support@google.com) are NOT risky.
  // Only penalize role-based addresses on unknown/suspicious domains.
  let patternPenalty = 0;
  if (result.patterns?.length > 0) {
    for (const p of result.patterns) {
      if (p === 'Role-based email account') {
        // Role accounts on major providers: no penalty
        // Role accounts on established domains: small penalty
        // Role accounts on unknown domains: standard penalty
        if (isMajorProvider) patternPenalty += 0;
        else if (hasCorpTld) patternPenalty += 5;
        else patternPenalty += 12;
      } else if (p === 'Suspicious top-level domain') {
        patternPenalty += 20;
      } else if (p === 'Known high-risk pattern detected') {
        patternPenalty += 25;
      } else if (p === 'Numeric-heavy local part') {
        patternPenalty += 10;
      } else {
        patternPenalty += 8;
      }
    }
    patternPenalty = Math.min(patternPenalty, 70);
  }
  weightedScore += (100 - patternPenalty) * weights.patterns;
  totalWeight += weights.patterns;

  // --- 3. DNS ---
  if (result.dns && !result.dns.error) {
    // Recalculate DNS score with better logic:
    // - Has MX records: 50 points (critical — can receive mail)
    // - Domain resolves (A/AAAA): 20 points
    // - SMTP verified mailbox: 30 points bonus
    // Many major servers block SMTP RCPT TO probes; don't punish for timeout
    let dnsScore = 0;
    if (result.dns.mx?.hasMx) dnsScore += 50;
    if (result.dns.dns?.hasARecord || result.dns.dns?.hasAAAARecord) dnsScore += 20;
    if (result.dns.smtp?.valid) {
      dnsScore += 30;
    } else if (result.dns.smtp?.error?.includes('timeout') || result.dns.smtp?.error?.includes('refused')) {
      // SMTP timeout/refused is common on major providers — not a negative signal
      // Give partial credit if MX exists
      if (result.dns.mx?.hasMx) dnsScore += 15;
    }
    // Major providers with MX always get high DNS scores
    if (isMajorProvider && result.dns.mx?.hasMx) dnsScore = Math.max(dnsScore, 90);
    weightedScore += dnsScore * weights.dns;
    totalWeight += weights.dns;
  }

  // --- 4. Disposable ---
  if (result.disposable) {
    const dispScore = result.disposable.isDisposable ? 0 : 100;
    weightedScore += dispScore * weights.disposable;
    totalWeight += weights.disposable;
  }

  // --- 5. EmailRep ---
  if (result.scores.emailrep && !result.scores.emailrep.error) {
    let emailrepTrust = result.scores.emailrep.score;
    // Fix: the free tier often returns "unknown" reputation with no useful data.
    // If reputation is "unknown" and no negative signals were found, treat as neutral (70).
    const rep = result.scores.emailrep;
    if (rep.reputation === 'unknown' && !rep.suspicious && rep.signals?.length <= 1) {
      emailrepTrust = Math.max(emailrepTrust, 70);
    }
    // Major providers with "unknown" rep: trust the provider
    if (isMajorProvider && rep.reputation === 'unknown') {
      emailrepTrust = Math.max(emailrepTrust, 80);
    }
    weightedScore += emailrepTrust * weights.emailrep;
    totalWeight += weights.emailrep;
  }

  // --- 6. LeakCheck ---
  if (result.scores.leakcheck && !result.scores.leakcheck.error) {
    // leakcheck.score is a risk score (0 = clean, 100 = bad)
    // Convert to trust: trust = 100 - risk
    weightedScore += (100 - result.scores.leakcheck.score) * weights.leakcheck;
    totalWeight += weights.leakcheck;
  }

  // --- 7. XposedOrNot ---
  if (result.scores.xposedornot && !result.scores.xposedornot.error) {
    let xonRisk = result.scores.xposedornot.score; // 0 = clean, 100 = very breached

    // Contextual adjustment: mass-scrape datasets (Collection-1, ExploitIN, etc.)
    // contain billions of addresses including entire corporate domains.
    // For major providers, reduce the breach penalty significantly since
    // "support@google.com appears in Collection-1" is meaningless.
    if (isMajorProvider) {
      xonRisk = Math.round(xonRisk * 0.2); // 80% discount for major providers
    } else if (hasCorpTld) {
      xonRisk = Math.round(xonRisk * 0.6); // 40% discount for established domains
    }

    weightedScore += (100 - xonRisk) * weights.xposedornot;
    totalWeight += weights.xposedornot;
  }

  // --- 8. Domain Reputation Bonus ---
  let domainScore = 50; // neutral default
  if (isMajorProvider) domainScore = 100;
  else if (hasCorpTld) domainScore = 70;
  else domainScore = 40;
  weightedScore += domainScore * weights.domain;
  totalWeight += weights.domain;

  // ---------------------------------------------------------------
  // Normalize to 0-100
  // ---------------------------------------------------------------
  const finalScore = totalWeight > 0 ? Math.round(weightedScore / totalWeight) : 50;

  // ---------------------------------------------------------------
  // Hard overrides — these override the weighted score entirely
  // ---------------------------------------------------------------
  if (result.disposable?.isDisposable) return Math.min(finalScore, 15);
  if (result.syntax?.valid === false) return 0;
  if (result.dns?.mx?.hasMx === false && !result.dns?.dns?.hasARecord) return Math.min(finalScore, 25);

  return Math.max(0, Math.min(100, finalScore));
}


function getVerdict(score) {
  if (score >= 80) return 'Safe';
  if (score >= 55) return 'Low Risk';
  if (score >= 35) return 'Caution';
  if (score >= 15) return 'High Risk';
  return 'Critical Risk';
}

// ============================================================
// Signal & Detail Collection
// ============================================================

function collectSignals(result) {
  const signals = new Set();

  // Pattern signals
  if (result.patterns?.includes('Role-based email account')) signals.add('ROLE_ACCOUNT');
  if (result.patterns?.includes('Suspicious top-level domain')) signals.add('SUSPICIOUS_TLD');
  if (result.patterns?.includes('Known high-risk pattern detected')) signals.add('HIGH_RISK_PATTERN');
  if (result.patterns?.includes('Numeric-heavy local part')) signals.add('NUMERIC_HEAVY');

  // DNS signals
  if (result.dns?.mx?.hasMx) signals.add('HAS_MX_RECORD');
  else signals.add('NO_MX_RECORD');
  if (result.dns?.smtp?.valid) signals.add('SMTP_VERIFIED');
  else if (result.dns?.smtp) signals.add('SMTP_UNVERIFIED');

  // Disposable
  if (result.disposable?.isDisposable) signals.add('DISPOSABLE_EMAIL');

  // EmailRep
  if (result.scores.emailrep?.signals) {
    if (result.emailrep?.details?.credentialsLeaked) signals.add('CREDENTIALS_LEAKED');
    if (result.emailrep?.details?.maliciousActivity) signals.add('MALICIOUS_ACTIVITY');
    if (result.emailrep?.details?.spam) signals.add('SPAM_SOURCE');
    if (result.emailrep?.suspicious) signals.add('SUSPICIOUS_REPUTATION');
  }

  // Breach signals
  if (result.leakcheck?.found) signals.add('DATA_BREACH_DETECTED');
  if (result.xposedornot?.found) signals.add('BREACH_CONFIRMED');
  if (result.xposedornot?.pasteCount > 0) signals.add('PASTE_MENTIONED');
  if (result.xposedornot?.breaches?.some(b => b.passwordRisk === 'plaintext')) signals.add('PLAINTEXT_PASSWORD_EXPOSED');

  return [...signals];
}

function collectDetails(result) {
  const details = [];

  if (result.syntax?.valid) {
    details.push(`✓ Valid email syntax`);
    details.push(`  Local part: ${result.syntax.local}`);
    details.push(`  Domain: ${result.syntax.domain}`);
  }

  if (result.patterns?.length > 0) {
    result.patterns.forEach(p => details.push(`! Pattern: ${p}`));
  }

  if (result.dns) {
    if (result.dns.mx?.hasMx) {
      details.push(`✓ MX records found: ${result.dns.mx.mxRecords.map(r => r.exchange).join(', ')}`);
    } else {
      details.push(`✗ No MX records — domain cannot receive email`);
    }
    if (result.dns.dns?.hasARecord) {
      details.push(`✓ Domain resolves to ${result.dns.dns.ipv4?.[0] || 'IP'}`);
    }
    if (result.dns.smtp) {
      details.push(result.dns.smtp.valid ? `✓ SMTP: mailbox exists` : `✗ SMTP: mailbox does not exist`);
    }
  }

  if (result.disposable?.isDisposable) {
    details.push(`✗ ${result.disposable.domain} is a known disposable email provider`);
    details.push(`  Source: ${result.disposable.source}`);
  } else if (result.disposable) {
    details.push(`✓ Not a known disposable email provider`);
  }

  if (result.scores.emailrep?.signals?.length > 0) {
    details.push(`--- EmailRep Reputation ---`);
    result.scores.emailrep.signals.forEach(s => details.push(`  ${s}`));
    if (result.emailrep?.details?.profiles?.length > 0) {
      details.push(`  Online profiles: ${result.emailrep.details.profiles.join(', ')}`);
    }
  }

  // LeakCheck
  if (result.leakcheck?.sources?.length > 0) {
    details.push(`--- Breach Sources (LeakCheck) ---`);
    result.leakcheck.sources.slice(0, 20).forEach(s => {
      details.push(`  • ${s.name}${s.date ? ` (${s.date})` : ''}`);
    });
    if (result.leakcheck.sources.length > 20) {
      details.push(`  ... and ${result.leakcheck.sources.length - 20} more sources`);
    }
  }

  // XposedOrNot
  if (result.xposedornot?.breaches?.length > 0) {
    details.push(`--- Detailed Breach Data (XposedOrNot) ---`);
    result.xposedornot.breaches.slice(0, 10).forEach(b => {
      const date = b.breachedDate ? new Date(b.breachedDate).toLocaleDateString() : 'unknown';
      details.push(`  • ${b.name} (${date})`);
      details.push(`    Domain: ${b.domain} | Records: ${(b.exposedRecords || 0).toLocaleString()}`);
      if (b.exposedData?.length) details.push(`    Data: ${b.exposedData.join(', ')}`);
      if (b.passwordRisk === 'plaintext') details.push(`    ⚠️ PASSWORDS IN PLAINTEXT`);
    });
    if (result.xposedornot.breaches.length > 10) {
      details.push(`  ... and ${result.xposedornot.breaches.length - 10} more breaches`);
    }
  }

  // XposedOrNot Pastes
  if (result.xposedornot?.pastes?.length > 0) {
    details.push(`--- Paste Mentions (${result.xposedornot.pasteCount}) ---`);
    result.xposedornot.pastes.slice(0, 5).forEach(p => {
      details.push(`  • ${p.source} (${p.date || 'unknown date'})`);
    });
  }

  return details;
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
    if (l.hibp?.breached || l.dehashed?.found) breachedCount++;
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

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

export function getProviderManifest() {
  return [
    { id: 'dns', name: 'DNS & SMTP verification', status: 'active' },
    { id: 'disposable', name: 'Disposable Email Detection', status: 'active' },
    { id: 'emailrep', name: 'EmailRep.io', status: 'active' },
    { id: 'leakcheck', name: 'LeakCheck', status: 'active' },
    { id: 'xposedornot', name: 'XposedOrNot', status: 'active' }
  ];
}

export {
  analyzeEmail,
  analyzeBulk,
  computeDashboardMetrics
};