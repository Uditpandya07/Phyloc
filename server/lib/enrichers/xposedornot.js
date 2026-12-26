import { fetchJson, remember } from '../http.js';

const API = 'https://api.xposedornot.com/v1';

const describe = (breach) => ({
  name: breach.breachID,
  domain: breach.domain,
  breachedDate: breach.breachedDate,
  industry: breach.industry,
  verified: breach.verified,
  sensitive: breach.sensitive,
  passwordRisk: breach.passwordRisk,
  exposedData: breach.exposedData || [],
  exposedRecords: breach.exposedRecords || 0,
  description: breach.exposureDescription || ''
});

/** Every breach XposedOrNot knows about, by name. Kept for a day. */
const loadCatalogue = remember(async () => {
  const { status, body } = await fetchJson(`${API}/breaches`, { timeoutMs: 15000 });
  if (status !== 200 || !Array.isArray(body?.exposedBreaches)) throw new Error(`XposedOrNot answered HTTP ${status}`);
  return new Map(body.exposedBreaches.map((breach) => [breach.breachID, describe(breach)]));
}, { ttlMs: 24 * 60 * 60 * 1000 });

export const breachCatalogue = () => loadCatalogue('all');

/** Which known breaches an address appears in. Free, no key. */
async function queryXposedOrNot(email) {
  try {
    const { status, body } = await fetchJson(`${API}/check-email/${encodeURIComponent(email.toLowerCase())}`, { timeoutMs: 12000 });
    // 404 means "in no breach". Anything else but 200 is a refusal, not a clean record.
    if (status !== 200 && status !== 404) return { success: false, error: `XposedOrNot answered HTTP ${status}`, found: false, breaches: [] };
    const names = body?.breaches?.[0] || [];
    if (!names.length) return { success: true, found: false, breachCount: 0, breaches: [] };
    const catalogue = await breachCatalogue();
    // A breach missing from the catalogue still counts. We just know less about it.
    const breaches = names.map((name) => catalogue.get(name) || { name, domain: '', breachedDate: null, passwordRisk: 'unknown', exposedData: [], exposedRecords: 0, description: '' });
    return { success: true, found: true, breachCount: breaches.length, breaches };
  } catch (error) {
    return { success: false, error: error.message, found: false, breaches: [] };
  }
}

export { queryXposedOrNot };
