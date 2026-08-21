const https = require('node:https');

const DEHASHED_API_BASE = 'https://dehashed.com';

/**
 * Query DeHashed.com for leaked credentials associated with an email
 * 
 * DeHashed indexes breached credentials from databases, paste sites,
 * and dark web sources. Requires paid API access.
 *
 * @param {string} email - Email address to search
 * @param {string} apiKey - DeHashed API key
 * @param {string} apiEmail - Email used to register for DeHashed API
 * @returns {Promise<Object>}
 */
async function queryDehashed(email, apiKey, apiEmail) {
  return new Promise((resolve) => {
    if (!apiKey || !apiEmail) {
      return resolve({ success: false, error: 'DeHashed API credentials not configured', entries: [] });
    }

    const auth = Buffer.from(`${apiEmail}:${apiKey}`).toString('base64');

    const options = {
      hostname: 'dehashed.com',
      path: `/search?query=email:"${encodeURIComponent(email)}"&size=50`,
      method: 'GET',
      headers: {
        'Accept': 'application/json',
        'Authorization': `Basic ${auth}`
      }
    };

    const req = https.request(options, (res) => {
      let body = '';
      res.on('data', (chunk) => body += chunk);
      res.on('end', () => {
        try {
          const data = JSON.parse(body);
          if (!data.success && data.entries?.length === 0) {
            return resolve({ success: true, found: false, entries: [], total: 0 });
          }
          const entries = (data.entries || []).map(e => ({
            email: e.email,
            username: e.username,
            password: e.password,
            hashedPassword: e.hashed_password,
            name: e.name,
            address: e.address,
            ipAddress: e.ip_address,
            phone: e.phone,
            breach: e.obtained_from,
            databaseName: e.database_name,
            id: e.id
          }));

          resolve({
            success: true,
            found: entries.length > 0,
            entries,
            total: data.total || entries.length
          });
        } catch (e) {
          resolve({ success: false, error: `Parse error: ${e.message}`, entries: [] });
        }
      });
    });

    req.on('error', (err) => resolve({ success: false, error: err.message, entries: [] }));
    req.end();
  });
}

function scoreDehashed(dehashedData) {
  if (!dehashedData || !dehashedData.success || !dehashedData.found) {
    return { score: 0, signals: [], severity: 'none' };
  }

  let score = 0;
  const signals = [];
  let severity = 'low';

  const uniqueBreaches = new Set(dehashedData.entries.map(e => e.breach || e.databaseName).filter(Boolean));
  const passwordsExposed = dehashedData.entries.filter(e => e.password || e.hashedPassword);

  score += uniqueBreaches.size * 10;
  score += passwordsExposed.length * 8;

  if (score > 50) severity = 'critical';
  else if (score > 25) severity = 'high';
  else if (score > 10) severity = 'medium';

  if (uniqueBreaches.size > 0) {
    signals.push(`Found in ${uniqueBreaches.size} breach database(s): ${[...uniqueBreaches].join(', ')}`);
  }
  if (passwordsExposed.length > 0) {
    signals.push(`${passwordsExposed.length} plaintext/hashed password(s) exposed`);
  }

  return {
    score: Math.min(100, score),
    signals,
    severity,
    entryCount: dehashedData.entries.length,
    uniqueBreaches: uniqueBreaches.size
  };
}

module.exports = { queryDehashed, scoreDehashed };