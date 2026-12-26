import crypto from 'node:crypto';
import { fetchJson } from '../http.js';

/**
 * StopForumSpam: addresses that forums and sign-up forms reported for spam.
 * Free, no key. Only an MD5 hash is sent, never the address itself.
 */
export async function checkSpamReports(email) {
  const hash = crypto.createHash('md5').update(email.trim().toLowerCase()).digest('hex');
  const { status, body } = await fetchJson(`https://api.stopforumspam.org/api?json&emailhash=${hash}`);
  if (status !== 200 || body?.success !== 1) throw new Error(`StopForumSpam answered HTTP ${status}`);
  const entry = body.emailhash || {};
  return {
    reported: Boolean(entry.appears),
    reports: entry.frequency || 0,
    // StopForumSpam's own estimate, 0 to 100, that the address belongs to a spammer.
    confidence: entry.confidence || 0,
    lastSeen: entry.lastseen ? `${entry.lastseen.replace(' ', 'T')}Z` : null
  };
}
