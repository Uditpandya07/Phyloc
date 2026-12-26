/*
 * The scoring used before engine 2. Reports saved back then keep their original
 * score, so they are still explained with the rules that produced it.
 * New checks use scoring.js.
 */
/**
 * Scores a result and keeps the working.
 * Returns { score, uncapped, cap, components } where each component is
 * { id, weight, score, available }. Sources that did not answer are marked
 * unavailable and their weight is left out of the average.
 */
export function explainScoreV1(result) {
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

  const components = Object.keys(weights).map((id) => ({
    id, weight: weights[id], score: null, available: false
  }));
  const add = (id, score) => {
    const component = components.find((c) => c.id === id);
    component.score = Math.round(score);
    component.available = true;
    weightedScore += score * weights[id];
    totalWeight += weights[id];
  };

  let totalWeight = 0;
  let weightedScore = 0;

  // A malformed address stops here: nothing else was checked.
  if (result.syntax && result.syntax.valid === false) {
    add('syntax', 0);
    return { score: 0, uncapped: 0, cap: 'syntax', components };
  }

  // --- 1. Syntax (always available) ---
  add('syntax', result.syntax?.valid ? 100 : 0);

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
  add('patterns', 100 - patternPenalty);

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
    add('dns', dnsScore);
  }

  // --- 4. Disposable ---
  if (result.disposable && !result.disposable.error) {
    add('disposable', result.disposable.isDisposable ? 0 : 100);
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
    add('emailrep', emailrepTrust);
  }

  // --- 6. LeakCheck ---
  if (result.scores.leakcheck && !result.scores.leakcheck.error) {
    // leakcheck.score is a risk score (0 = clean, 100 = bad)
    // Convert to trust: trust = 100 - risk
    add('leakcheck', 100 - result.scores.leakcheck.score);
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

    add('xposedornot', 100 - xonRisk);
  }

  // --- 8. Domain Reputation Bonus ---
  let domainScore = 50; // neutral default
  if (isMajorProvider) domainScore = 100;
  else if (hasCorpTld) domainScore = 70;
  else domainScore = 40;
  add('domain', domainScore);

  // ---------------------------------------------------------------
  // Normalize to 0-100
  // ---------------------------------------------------------------
  const finalScore = totalWeight > 0 ? Math.round(weightedScore / totalWeight) : 50;

  // ---------------------------------------------------------------
  // Hard caps — these override the weighted score entirely
  // ---------------------------------------------------------------
  const uncapped = Math.max(0, Math.min(100, finalScore));
  if (result.disposable?.isDisposable) {
    return { score: Math.min(uncapped, 15), uncapped, cap: 'disposable', components };
  }
  if (result.dns?.mx?.hasMx === false && !result.dns?.dns?.hasARecord) {
    return { score: Math.min(uncapped, 25), uncapped, cap: 'no_mail_server', components };
  }
  return { score: uncapped, uncapped, cap: null, components };
}
