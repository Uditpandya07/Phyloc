import https from 'node:https';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// Comprehensive list of known disposable email domains (10,000+)
// Sourced from multiple OSINT repositories and loaded dynamically
let STATIC_DISPOSABLE_DOMAINS = new Set();
try {
  const fileContent = fs.readFileSync(join(__dirname, 'disposable_domains.json'), 'utf-8');
  const domainsList = JSON.parse(fileContent);
  STATIC_DISPOSABLE_DOMAINS = new Set(domainsList);
} catch (e) {
  console.warn("Failed to load massive disposable domains list, falling back to empty set", e.message);
}

/**
 * Check if an email uses a disposable email provider
 * Combines static list + DeBounce free API
 */
async function checkDisposableWithApi(domain) {
  return new Promise((resolve) => {
    const url = `https://disposable.debounce.io/?email=user@${domain}`;
    https.get(url, (res) => {
      let body = '';
      res.on('data', (chunk) => body += chunk);
      res.on('end', () => {
        try {
          const data = JSON.parse(body);
          if (data.disposable === 'true' || data.disposable === true) {
            return resolve({ isDisposable: true, source: 'Debounce API' });
          }
          resolve({ isDisposable: false, source: 'Debounce API' });
        } catch {
          resolve({ isDisposable: false, source: 'Debounce API (error)' });
        }
      });
    }).on('error', () => resolve({ isDisposable: false, source: 'Debounce API (error)' }));
  });
}

/**
 * Main disposable check — static list first, then API
 */
async function checkDisposable(email) {
  const domain = email.split('@')[1]?.toLowerCase();
  if (!domain) return { isDisposable: false, error: 'Invalid email' };

  // 1. Check static list (fast, no network)
  if (STATIC_DISPOSABLE_DOMAINS.has(domain)) {
    return { isDisposable: true, domain, source: 'Static Blocklist' };
  }

  // 2. Check DeBounce free API
  try {
    const apiResult = await checkDisposableWithApi(domain);
    if (apiResult.isDisposable) {
      return { isDisposable: true, domain, source: apiResult.source };
    }
  } catch {
    // Fall through — API failure returns false
  }

  return { isDisposable: false, domain, source: 'Not in blocklist' };
}

export { checkDisposable };