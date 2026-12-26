import { fetchJson, remember } from '../http.js';

const DAY = 24 * 60 * 60 * 1000;

// IANA publishes which registry answers for each domain ending.
const loadRegistries = remember(async () => {
  const { status, body } = await fetchJson('https://data.iana.org/rdap/dns.json');
  if (status !== 200 || !body?.services) throw new Error(`IANA answered HTTP ${status}`);
  const registries = new Map();
  for (const [endings, urls] of body.services) {
    const url = urls.find((candidate) => candidate.startsWith('https://')) || urls[0];
    endings.forEach((ending) => registries.set(ending, url.replace(/\/?$/, '/')));
  }
  return registries;
}, { ttlMs: DAY });

const askRegistry = remember(async (domain) => {
  const registry = (await loadRegistries('all')).get(domain.split('.').pop());
  if (!registry) return { supported: false };
  const { status, body } = await fetchJson(`${registry}domain/${encodeURIComponent(domain)}`, {
    timeoutMs: 6000,
    headers: { Accept: 'application/rdap+json' }
  });
  if (status === 404) return { supported: true, registered: false };
  if (status !== 200) throw new Error(`Registry answered HTTP ${status}`);
  const created = body?.events?.find((event) => event.eventAction === 'registration')?.eventDate;
  const statuses = (body?.status || []).map((value) => value.toLowerCase());
  return {
    supported: true,
    registered: true,
    createdAt: created && !Number.isNaN(Date.parse(created)) ? new Date(created).toISOString() : null,
    // The registry or registrar has switched the domain off, usually for abuse or non-payment.
    onHold: statuses.some((value) => value.replaceAll(' ', '') === 'clienthold' || value.replaceAll(' ', '') === 'serverhold')
  };
}, { ttlMs: 7 * DAY });

/**
 * When a domain was registered, from its registry over RDAP. No key needed.
 * Some country endings do not offer RDAP. Those come back as unsupported.
 */
export async function checkRegistration(domain) {
  const answer = await askRegistry(domain);
  const ageDays = answer.createdAt ? Math.max(0, Math.floor((Date.now() - Date.parse(answer.createdAt)) / DAY)) : null;
  return { domain, ...answer, ageDays };
}
