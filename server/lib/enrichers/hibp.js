const https = require('node:https');
const crypto = require('node:crypto');

const HIBP_API_BASE = 'https://haveibeenpwned.com/api/v3';

/**
 * Check an email against Have I Been Pwned breach database
 * Uses k-anonymity model for privacy-preserving lookups on the password side,
 * but for email breaches we send the email directly (standard API usage).
 *
 * @param {string} email - The email address to check
 * @param {string} apiKey - HIBP API key ($3.50/month)
 * @returns {Promise<Object>}
 */
async function checkBreaches(email, apiKey) {
  return new Promise((resolve) => {
    if (!apiKey) {
      return resolve({ success: false, error: 'No HIBP API key configured', breached: false, breaches: [] });
    }

    const encodedEmail = encodeURIComponent(email.toLowerCase());
    const url = `${HIBP_API_BASE}/breachedaccount/${encodedEmail}?truncateResponse=false`;

    const options = {
      hostname: 'haveibeenpwned.com',
      path: `/api/v3/breachedaccount/${encodedEmail}?truncateResponse=false`,
      method: 'GET',
      headers: {
        'hibp-api-key': apiKey,
        'User-Agent': 'Truemail/1.0 (Enterprise Email Intelligence)',
        'api-version': '3'
      }
    };

    const req = https.request(options, (res) => {
      let body = '';
      res.on('data', (chunk) => body += chunk);
      res.on('end', () => {
        if (res.statusCode === 404) {
          // Clean — no breaches found
          return resolve({
            success: true,
            breached: false,
            breachCount: 0,
            breaches: [],
            statusCode: 404
          });
        }
        if (res.statusCode === 429) {
          return resolve({
            success: false,
            error: 'Rate limited by HIBP API',
            breached: false,
            breaches: [],
            statusCode: 429
          });
        }
        if (res.statusCode !== 200) {
          return resolve({
            success: false,
            error: `HIBP returned status ${res.statusCode}`,
            breached: false,
            breaches: [],
            statusCode: res.statusCode
          });
        }
        try {
          const data = JSON.parse(body);
          const breaches = data.map(b => ({
            name: b.Name,
            domain: b.Domain,
            breachDate: b.BreachDate,
            addedDate: b.AddedDate,
            pwnCount: b.PwnCount,
            description: b.Description,
            dataClasses: b.DataClasses,
            isVerified: b.IsVerified,
            isFabricated: b.IsFabricated,
            isSensitive: b.IsSensitive,
            isRetired: b.IsRetired,
            isSpamList: b.IsSpamList,
            logoPath: b.LogoPath
          }));

          resolve({
            success: true,
            breached: breaches.length > 0,
            breachCount: breaches.length,
            breaches,
            statusCode: 200
          });
        } catch (e) {
          resolve({ success: false, error: `Parse error: ${e.message}`, breached: false, breaches: [] });
        }
      });
    });

    req.on('error', (err) => {
      resolve({ success: false, error: err.message, breached: false, breaches: [] });
    });

    req.end();
  });
}

/**
 * Check for pastebin mentions of the email
 */
async function checkPastes(email, apiKey) {
  return new Promise((resolve) => {
    if (!apiKey) {
      return resolve({ success: false, error: 'No HIBP API key', pastes: [] });
    }

    const encodedEmail = encodeURIComponent(email.toLowerCase());
    const options = {
      hostname: 'haveibeenpwned.com',
      path: `/api/v3/pasteaccount/${encodedEmail}`,
      method: 'GET',
      headers: {
        'hibp-api-key': apiKey,
        'User-Agent': 'Truemail/1.0 (Enterprise Email Intelligence)',
        'api-version': '3'
      }
    };

    const req = https.request(options, (res) => {
      let body = '';
      res.on('data', (chunk) => body += chunk);
      res.on('end', () => {
        if (res.statusCode === 404 || res.statusCode === 401) {
          return resolve({ success: true, pastes: [], statusCode: res.statusCode });
        }
        if (res.statusCode !== 200) {
          return resolve({ success: false, error: `Status ${res.statusCode}`, pastes: [] });
        }
        try {
          const data = JSON.parse(body);
          resolve({
            success: true,
            pastes: data.map(p => ({
              source: p.Source,
              id: p.Id,
              title: p.Title,
              date: p.Date,
              emailCount: p.EmailCount
            })),
            statusCode: 200
          });
        } catch (e) {
          resolve({ success: false, error: e.message, pastes: [] });
        }
      });
    });

    req.on('error', (err) => resolve({ success: false, error: err.message, pastes: [] }));
    req.end();
  });
}

function scoreHIBP(breachData) {
  if (!breachData || !breachData.success) return { score: 0, signals: [], severity: 'none' };

  const { breached, breachCount, breaches } = breachData;
  if (!breached || breachCount === 0) {
    return { score: 0, signals: ['No breaches found'], severity: 'none' };
  }

  let score = 0;
  const signals = [];
  let highestSeverity = 'low';

  for (const b of breaches) {
    // Each breach adds to risk
    let breachSeverity = 15; // base

    if (b.isVerified) breachSeverity += 10;
    if (b.isSpamList) breachSeverity -= 5; // spam lists are less severe
    if (b.isSensitive) breachSeverity += 15;

    // Check data classes exposed
    if (b.dataClasses) {
      if (b.dataClasses.some(dc => dc.toLowerCase().includes('password'))) breachSeverity += 10;
      if (b.dataClasses.some(dc => dc.toLowerCase().includes('credit card') || dc.toLowerCase().includes('financial'))) breachSeverity += 15;
      if (b.dataClasses.some(dc => dc.toLowerCase().includes('ssn') || dc.toLowerCase().includes('social security'))) breachSeverity += 15;
      if (b.dataClasses.some(dc => dc.toLowerCase().includes('email'))) breachSeverity += 5;
      if (b.dataClasses.some(dc => dc.toLowerCase().includes('name'))) breachSeverity += 3;
    }

    // Larger breaches are more impactful
    if (b.pwnCount > 100000000) breachSeverity += 10;
    else if (b.pwnCount > 10000000) breachSeverity += 7;
    else if (b.pwnCount > 1000000) breachSeverity += 5;

    score += breachSeverity;

    signals.push(`${b.name}: ${b.dataClasses?.join(', ') || 'unknown data'} (${b.pwnCount?.toLocaleString() || 'unknown'} accounts)`);

    if (breachSeverity >= 30) highestSeverity = 'critical';
    else if (breachSeverity >= 20 && highestSeverity !== 'critical') highestSeverity = 'high';
    else if (breachSeverity >= 10 && highestSeverity === 'low') highestSeverity = 'medium';
  }

  return {
    score: Math.min(100, score),
    signals,
    severity: highestSeverity,
    breachCount
  };
}

module.exports = { checkBreaches, checkPastes, scoreHIBP };