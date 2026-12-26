import fs from 'node:fs';
import { fetchJson } from '../http.js';
import { splitDomain } from '../domains.js';

const load = (file) => new Set(JSON.parse(fs.readFileSync(new URL(file, import.meta.url), 'utf8')));
// Known disposable domains, and mail servers that only ever serve such domains.
const DOMAINS = load('./disposable_domains.json');
const MAIL_SERVERS = load('./disposable_mail_servers.json');

// Free lookups for domains newer than our lists. They see the domain, never the name before the @.
// Each returns true, false, or null when it gave no answer. DeBounce refuses after a while, so Kickbox stands in.
const yesOrNo = (value) => (value === undefined ? null : String(value) === 'true');
const SERVICES = [
  ['DeBounce', async (domain) => yesOrNo((await fetchJson(`https://disposable.debounce.io/?email=user@${encodeURIComponent(domain)}`, { timeoutMs: 4000 })).body?.disposable)],
  ['Kickbox', async (domain) => yesOrNo((await fetchJson(`https://open.kickbox.com/v1/disposable/${encodeURIComponent(domain)}`, { timeoutMs: 4000 })).body?.disposable)]
];

/**
 * Whether an address belongs to a throwaway mail provider. New throwaway domains
 * appear daily, but they usually share a mail server with ones already known.
 */
export async function checkDisposable(email, mailServers = []) {
  const domain = email.split('@')[1].toLowerCase();
  const { registrable } = splitDomain(domain);
  if (DOMAINS.has(domain) || DOMAINS.has(registrable)) return { isDisposable: true, domain, source: 'Known provider' };

  const server = (await mailServers).map((record) => record.exchange.toLowerCase().replace(/\.$/, '')).find((exchange) => MAIL_SERVERS.has(exchange));
  if (server) return { isDisposable: true, domain, source: 'Shares a mail server with known providers', server };

  // The lists above have already answered, so a service that is down or over its limit changes nothing.
  for (const [source, askService] of SERVICES) {
    const answer = await askService(domain).catch(() => null);
    if (answer === true) return { isDisposable: true, domain, source };
    if (answer === false) break;
  }
  return { isDisposable: false, domain, source: 'Not on any list' };
}
