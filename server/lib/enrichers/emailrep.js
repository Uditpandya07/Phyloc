import https from 'node:https';

const EMAILREP_BASE = 'https://emailrep.io';

/**
 * Query EmailRep.io for email reputation and threat intelligence
 * 
 * EmailRep crawls social media profiles, dark-web credential leaks,
 * data breaches, phishing kits, spam lists, and deliverability signals.
 *
 * @param {string} email - The email address to look up
 * @param {string|null} apiKey - Optional API key (free tier works without key, but limited)
 * @returns {Promise<Object>}
 */
async function queryEmailRep(email, apiKey = null) {
  return new Promise((resolve) => {
    const url = `${EMAILREP_BASE}/${encodeURIComponent(email)}`;
    const headers = {
      'User-Agent': 'Truemail/1.0 (Enterprise Email Intelligence)',
      'Accept': 'application/json'
    };
    if (apiKey) {
      headers['Key'] = apiKey;
    }

    https.get(url, { headers }, (res) => {
      let body = '';
      res.on('data', (chunk) => body += chunk);
      res.on('end', () => {
        try {
          const data = JSON.parse(body);
          // A refusal (429, 401...) also arrives as JSON. It is not a reputation.
          if (res.statusCode !== 200 || data.status === 'fail') {
            resolve({
              success: false,
              error: data.reason || `EmailRep answered HTTP ${res.statusCode}`,
              statusCode: res.statusCode
            });
            return;
          }
          resolve({
            success: true,
            statusCode: res.statusCode,
            data: {
              email: data.email || email,
              reputation: data.reputation || 'unknown',
              suspicious: data.suspicious || false,
              references: data.references || 0,
              details: {
                blacklisted: data.details?.blacklisted || false,
                maliciousActivity: data.details?.malicious_activity || false,
                maliciousActivityRecent: data.details?.malicious_activity_recent || false,
                credentialsLeaked: data.details?.credentials_leaked || false,
                credentialsLeakedRecent: data.details?.credentials_leaked_recent || false,
                dataBreach: data.details?.data_breach || false,
                firstSeen: data.details?.first_seen || null,
                lastSeen: data.details?.last_seen || null,
                domainExists: data.details?.domain_exists || false,
                domainReputation: data.details?.domain_reputation || 'unknown',
                newDomain: data.details?.new_domain || false,
                daysSinceDomainCreation: data.details?.days_since_domain_creation || null,
                suspiciousTld: data.details?.suspicious_tld || false,
                spam: data.details?.spam || false,
                freeProvider: data.details?.free_provider || false,
                disposable: data.details?.disposable || false,
                deliverable: data.details?.deliverable || false,
                deliverableRecent: data.details?.deliverable_recent || false,
                spoofable: data.details?.spoofable || false,
                spoofableRecent: data.details?.spoofable_recent || false,
                validMx: data.details?.valid_mx || false,
                acceptedEmail: data.details?.accepted_email || false,
                // Social profiles detected
                profiles: data.details?.profiles || []
              }
            }
          });
        } catch (e) {
          resolve({ success: false, error: `Parse error: ${e.message}`, statusCode: res.statusCode });
        }
      });
    }).on('error', (err) => {
      resolve({ success: false, error: err.message });
    });
  });
}

function scoreEmailRep(emailrepData) {
  if (!emailrepData || !emailrepData.success) return { score: 50, signals: [], error: emailrepData?.error };
  const d = emailrepData.data;
  const details = d.details;
  let score = 70; // start neutral-good
  const signals = [];

  // Strong negative signals (only penalize when affirmatively flagged)
  if (details.credentialsLeaked) {
    score -= 30;
    signals.push('Credentials found in leaks');
  }
  if (details.credentialsLeakedRecent) {
    score -= 15;
    signals.push('Credentials leaked recently');
  }
  if (details.maliciousActivity) {
    score -= 35;
    signals.push('Associated with malicious activity');
  }
  if (details.maliciousActivityRecent) {
    score -= 15;
    signals.push('Recent malicious activity detected');
  }
  if (details.dataBreach) {
    score -= 20;
    signals.push('Appears in known data breaches');
  }
  if (details.spam) {
    score -= 20;
    signals.push('Flagged as spam source');
  }
  if (details.blacklisted) {
    score -= 25;
    signals.push('Blacklisted by reputation systems');
  }
  if (details.disposable) {
    score -= 30;
    signals.push('Disposable email provider');
  }

  // Reputation quality
  if (d.reputation === 'high') {
    score += 20;
    signals.push('High reputation score');
  } else if (d.reputation === 'medium') {
    score += 5;
    signals.push('Medium reputation');
  } else if (d.reputation === 'low') {
    score -= 25;
    signals.push('Low reputation');
  } else if (d.reputation === 'none') {
    // "none" means no activity data — slightly negative but not catastrophic
    score -= 10;
    signals.push('No reputation data available');
  }
  // "unknown" reputation: free tier often returns this — treat as neutral, no penalty

  if (d.suspicious) {
    score -= 20;
    signals.push('Flagged as suspicious');
  }

  // Domain signals — only penalize when affirmatively negative
  if (details.newDomain) {
    score -= 10;
    signals.push('Recently registered domain');
  }
  if (details.suspiciousTld) {
    score -= 15;
    signals.push('Suspicious TLD');
  }
  // NOTE: Free tier returns validMx=false by default for most lookups.
  // Only penalize if domainExists is true but validMx is explicitly false,
  // since that means the API actually checked and found no MX.
  if (details.domainExists && !details.validMx) {
    score -= 10;
    signals.push('Domain exists but MX records not confirmed by EmailRep');
  }

  // Profile signals (more profiles = more legitimate typically)
  const profileCount = details.profiles?.length || 0;
  if (profileCount > 5) {
    score += 15;
    signals.push(`${profileCount} online profiles found (legitimacy signal)`);
  } else if (profileCount > 0) {
    score += 5;
    signals.push(`${profileCount} online profiles found`);
  }

  // Domain reputation from EmailRep
  if (details.domainReputation === 'high') {
    score += 10;
    signals.push('Domain has high reputation');
  } else if (details.domainReputation === 'low') {
    score -= 15;
    signals.push('Domain has low reputation');
  }

  return {
    score: Math.max(0, Math.min(100, score)),
    signals,
    reputation: d.reputation,
    suspicious: d.suspicious,
    profileCount
  };
}


export { queryEmailRep, scoreEmailRep };