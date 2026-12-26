import { FREE_MAIL } from './domains.js';

export const ENGINE = 2;

/*
 * How much each source counts, heaviest first. They add up to 1. A source that
 * did not answer is left out and the rest are scaled up to fill its place.
 */
export const WEIGHTS = {
  dns: 0.2,
  threatfeeds: 0.17,
  registration: 0.13,
  spamreports: 0.12,
  lookalike: 0.1,
  disposable: 0.1,
  patterns: 0.06,
  leakcheck: 0.04,
  xposedornot: 0.04,
  emailrep: 0.04
};

/*
 * Some findings settle the matter whatever the average says, so each sets a
 * ceiling. The lowest one that applies wins, and the report names it.
 */
export const CEILINGS = {
  syntax: 0,
  threat_listed: 5,
  mailbox_missing: 12,
  spam_reported: 14,
  disposable: 14,
  lookalike: 20,
  no_mail_server: 25,
  new_domain: 34,
  spam_suspected: 45,
  young_domain: 54,
  lookalike_possible: 54
};

export function explainScore(result) {
  const components = Object.entries(WEIGHTS).map(([id, weight]) => ({ id, weight, score: null, available: false }));
  if (result.syntax?.valid === false) return { engine: ENGINE, score: 0, uncapped: 0, cap: 'syntax', components };

  const set = (id, score) => {
    if (score === null || score === undefined) return;
    Object.assign(components.find((component) => component.id === id), { score: Math.max(0, Math.min(100, Math.round(score))), available: true });
  };
  set('dns', scoreMail(result.dns));
  set('threatfeeds', answered(result.threatfeeds) ? (result.threatfeeds.listed ? 0 : 100) : null);
  set('registration', scoreAge(result));
  set('spamreports', answered(result.spamreports) ? (result.spamreports.reported ? Math.max(0, 40 - result.spamreports.confidence) : 100) : null);
  set('lookalike', answered(result.lookalike) ? { strong: 0, weak: 45 }[lookalikeStrength(result)] ?? 100 : null);
  set('disposable', answered(result.disposable) ? (result.disposable.isDisposable ? 0 : 100) : null);
  set('patterns', 100 - patternPenalty(result.patterns));
  set('leakcheck', scoreExposure(result.scores?.leakcheck, result.leakcheck, result.leakcheck?.fields?.includes('password') ? 'unknown' : 'none'));
  set('xposedornot', scoreExposure(result.scores?.xposedornot, result.xposedornot, worstPassword(result.xposedornot?.breaches)));
  set('emailrep', result.scores?.emailrep && !result.scores.emailrep.error ? result.scores.emailrep.score : null);

  const used = components.filter((component) => component.available);
  const total = used.reduce((sum, component) => sum + component.weight, 0);
  const uncapped = total ? Math.round(used.reduce((sum, component) => sum + component.score * component.weight, 0) / total) : 50;
  const cap = ceilingsFor(result).sort((a, b) => CEILINGS[a] - CEILINGS[b])[0] || null;
  const capped = cap !== null && CEILINGS[cap] < uncapped;
  return { engine: ENGINE, score: capped ? CEILINGS[cap] : uncapped, uncapped, cap: capped ? cap : null, components };
}

const answered = (part) => Boolean(part) && !part.error;

function ceilingsFor(result) {
  const found = [];
  const { dns, registration, spamreports } = result;
  if (answered(result.threatfeeds) && result.threatfeeds.listed) found.push('threat_listed');
  if (answered(dns) && dns.smtp?.mailbox === 'missing') found.push('mailbox_missing');
  if (answered(result.disposable) && result.disposable.isDisposable) found.push('disposable');
  if (answered(dns) && dns.mx?.hasMx === false) found.push('no_mail_server');
  if (answered(spamreports) && spamreports.reported) found.push(spamreports.confidence >= 20 || spamreports.reports >= 5 ? 'spam_reported' : 'spam_suspected');
  if (answered(result.lookalike)) {
    const strength = lookalikeStrength(result);
    if (strength === 'strong') found.push('lookalike');
    if (strength === 'weak' && !isEstablished(result)) found.push('lookalike_possible');
  }
  if (answered(registration) && registration.ageDays !== null && registration.ageDays !== undefined) {
    if (registration.ageDays < 30) found.push('new_domain');
    else if (registration.ageDays < 120) found.push('young_domain');
  }
  return found;
}

const isEstablished = (result) => (result.registration?.ageDays ?? 0) > 5 * 365;

// A close spelling of a famous name is only suspicious while the domain is young.
// One that has been around for years is more likely a business with a similar name.
function lookalikeStrength(result) {
  const { match, strength, kind } = result.lookalike || {};
  if (!match) return null;
  if (kind === 'typo' && (isEstablished(result) || (strength === 'weak' && !Number.isFinite(result.registration?.ageDays)))) return null;
  return strength;
}

function scoreMail(dns) {
  if (!answered(dns)) return null;
  if (!dns.mx?.hasMx) return 0;
  if (dns.smtp?.mailbox === 'missing') return 5;
  let score = 62;
  if (dns.senderRules?.spf) score += 10;
  if (dns.senderRules?.dmarc) score += 10;
  if (['quarantine', 'reject'].includes(dns.senderRules?.dmarc?.policy)) score += 10;
  if (dns.smtp?.mailbox === 'exists') score += 8;
  if (dns.senderRules?.known === false) score = Math.max(score, 80);
  return FREE_MAIL.has(dns.domain) ? Math.max(score, 95) : score;
}

function scoreAge({ registration, syntax }) {
  if (FREE_MAIL.has(syntax?.domain)) return 100;
  if (!answered(registration) || registration.ageDays === null || registration.ageDays === undefined) return null;
  if (registration.onHold) return 0;
  const steps = [[7, 0], [30, 10], [120, 30], [365, 55], [730, 72], [1825, 88]];
  return steps.find(([days]) => registration.ageDays < days)?.[1] ?? 100;
}

const PENALTIES = {
  'Suspicious top-level domain': 40,
  'Throwaway name': 40,
  'Random-looking name': 35,
  'Role name at a free mail provider': 35,
  'Numeric-heavy local part': 20,
  'Dotted to look different': 40,
  // Normal at a company, so reported without counting against the address.
  'Role-based email account': 0
};
const patternPenalty = (patterns = []) => Math.min(90, patterns.reduce((sum, pattern) => sum + (PENALTIES[pattern] ?? 10), 0));

/*
 * Being in a breach happened to the owner. It does not make the sender hostile,
 * but it does make a taken-over account more likely, most of all when the
 * password leaked in a readable form.
 */
function scoreExposure(state, found, password) {
  if (!state || state.error) return null;
  if (!found) return 100;
  return { plaintext: 40, easytocrack: 55, unknown: 60, hardtocrack: 68, none: 78 }[password] ?? 65;
}

function worstPassword(breaches = []) {
  const order = ['plaintext', 'easytocrack', 'unknown', 'hardtocrack'];
  const risks = breaches.filter((breach) => breach.exposedData?.some((kind) => kind.toLowerCase().includes('password'))).map((breach) => breach.passwordRisk);
  return order.find((risk) => risks.includes(risk)) || (risks.length ? 'unknown' : 'none');
}

export function getVerdict(score) {
  if (score >= 80) return 'Safe';
  if (score >= 55) return 'Low Risk';
  if (score >= 35) return 'Caution';
  if (score >= 15) return 'High Risk';
  return 'Critical Risk';
}
