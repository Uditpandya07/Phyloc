import { FREE_MAIL } from './domains.js';

const ROLES = new Set([
  'admin', 'administrator', 'support', 'info', 'contact', 'sales', 'help', 'helpdesk', 'noreply', 'no-reply', 'postmaster', 'webmaster',
  'mailer-daemon', 'abuse', 'security', 'billing', 'accounts', 'accounting', 'team', 'newsletter', 'office', 'service', 'hr', 'payroll'
]);
const THROWAWAY = new Set(['test', 'temp', 'tmp', 'spam', 'junk', 'fake', 'trash', 'throwaway', 'nada', 'asdf', 'qwerty', 'none', 'nobody', 'null']);

/*
 * Endings that turn up at least four times as often among 110,000 known phishing
 * domains as among the million most visited sites. Measured in December 2026.
 */
const ABUSED_ENDINGS = new Set([
  'tk', 'gq', 'cf', 'ml', 'ga', 'xin', 'support', 'icu', 'sbs', 'help', 'bond', 'top', 'click', 'cyou', 'vip', 'cfd', 'buzz', 'cc', 'life', 'xyz'
]);

export function analyzePatterns(local, domain) {
  const findings = [];
  const name = local.toLowerCase().split('+')[0];
  const words = name.split(/[._-]+|(?<=\D)(?=\d)/).filter(Boolean);
  const isRole = ROLES.has(name) || ROLES.has(words[0]) || (words.length > 1 && ROLES.has(words.at(-1)));

  if (isRole) findings.push(FREE_MAIL.has(domain) ? 'Role name at a free mail provider' : 'Role-based email account');
  if (ABUSED_ENDINGS.has(domain.split('.').pop())) findings.push('Suspicious top-level domain');
  if (words.some((word) => THROWAWAY.has(word))) findings.push('Throwaway name');
  if (looksRandom(name)) findings.push('Random-looking name');
  const digits = (name.match(/\d/g) || []).length;
  if (name.length > 6 && digits / name.length >= 0.7) findings.push('Numeric-heavy local part');
  // Gmail ignores dots, so scattering them is a way to sign up again and again with one mailbox.
  if (/^(gmail|googlemail)\.com$/.test(domain) && name.split('.').length > 4) findings.push('Dotted to look different');
  return findings;
}

// Letters no language would put together, or letters and digits shuffled into each other.
function looksRandom(name) {
  const letters = name.replace(/[^a-z]/g, '');
  const switches = (name.match(/[a-z](?=\d)|\d(?=[a-z])/g) || []).length;
  if (switches >= 4) return true;
  if (letters.length < 7) return false;
  const vowels = (letters.match(/[aeiouy]/g) || []).length;
  return vowels / letters.length < 0.15 || /[bcdfghjklmnpqrstvwxz]{6,}/.test(letters);
}
