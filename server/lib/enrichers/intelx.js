const https = require('node:https');

const INTELX_BASE = 'https://2.intelx.io'; // Paid tier endpoint

/**
 * Query Intelligence X for dark web / deep web intelligence
 *
 * IntelX indexes:
 * - Darknet (Tor .onion, I2P .i2p)
 * - Paste sites
 * - Data leaks (stealer logs, private/public leaks, WikiLeaks)
 * - Historical WHOIS/DNS snapshots
 * - Surface web archives
 *
 * @param {string} email - Email to search
 * @param {string} apiKey - Intelligence X API key
 * @returns {Promise<Object>}
 */
async function queryIntelX(email, apiKey) {
  return new Promise((resolve) => {
    if (!apiKey) {
      return resolve({ success: false, error: 'No IntelX API key configured', records: [] });
    }

    // Step 1: Submit search
    const postData = JSON.stringify({
      term: email,
      maxresults: 100,
      media: 0, // 0 = all media types
      sort: 2   // 2 = date descending
    });

    const options = {
      hostname: '2.intelx.io',
      path: '/intelligent/search',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-key': apiKey,
        'User-Agent': 'Truemail/1.0 (Enterprise Email Intelligence)',
        'Content-Length': Buffer.byteLength(postData)
      }
    };

    const req = https.request(options, (res) => {
      let body = '';
      res.on('data', (chunk) => body += chunk);
      res.on('end', () => {
        try {
          const searchResult = JSON.parse(body);
          const searchId = searchResult.id;
          if (!searchId) {
            return resolve({ success: false, error: 'No search ID returned', records: [] });
          }

          // Step 2: Wait briefly then fetch results
          setTimeout(() => fetchResults(searchId, apiKey, resolve), 1500);
        } catch (e) {
          resolve({ success: false, error: `Search submission error: ${e.message}`, records: [] });
        }
      });
    });

    req.on('error', (err) => resolve({ success: false, error: err.message, records: [] }));
    req.write(postData);
    req.end();
  });
}

function fetchResults(searchId, apiKey, resolve, attempt = 0) {
  if (attempt > 5) {
    terminateSearch(searchId, apiKey);
    return resolve({ success: true, records: [], truncated: true, note: 'Max retry attempts reached' });
  }

  const options = {
    hostname: '2.intelx.io',
    path: `/intelligent/search/result?id=${searchId}&limit=100`,
    method: 'GET',
    headers: {
      'x-key': apiKey,
      'User-Agent': 'Truemail/1.0 (Enterprise Email Intelligence)'
    }
  };

  const req = https.request(options, (res) => {
    let body = '';
    res.on('data', (chunk) => body += chunk);
    res.on('end', () => {
      try {
        const data = JSON.parse(body);

        // Status 0 = success with results, 3 = no results yet
        if (data.status === 0 && data.records?.length > 0) {
          const records = data.records.map(r => ({
            systemId: r.systemId,
            name: r.name,
            date: r.date,
            mediaType: r.mediaType,
            bucket: r.bucket,
            mediaTypeName: getMediaTypeName(r.mediaType),
            sourceCategory: getBucketCategory(r.bucket)
          }));

          // Terminate search to free resources
          terminateSearch(searchId, apiKey);

          return resolve({
            success: true,
            records,
            total: records.length,
            darknetRecords: records.filter(r => r.sourceCategory === 'darknet').length,
            leakRecords: records.filter(r => r.sourceCategory === 'leak').length,
            pasteRecords: records.filter(r => r.sourceCategory === 'paste').length,
            webRecords: records.filter(r => r.sourceCategory === 'web').length
          });
        } else if (data.status === 3 || data.status === 0) {
          // No results yet or no results at all
          setTimeout(() => fetchResults(searchId, apiKey, resolve, attempt + 1), 1000);
        } else {
          terminateSearch(searchId, apiKey);
          resolve({ success: true, records: [], total: 0 });
        }
      } catch (e) {
        terminateSearch(searchId, apiKey);
        resolve({ success: false, error: `Result fetch error: ${e.message}`, records: [] });
      }
    });
  });

  req.on('error', (err) => resolve({ success: false, error: err.message, records: [] }));
  req.end();
}

function terminateSearch(searchId, apiKey) {
  const postData = JSON.stringify({ id: searchId });
  const options = {
    hostname: '2.intelx.io',
    path: '/intelligent/search/terminate',
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-key': apiKey,
      'Content-Length': Buffer.byteLength(postData)
    }
  };
  const req = https.request(options);
  req.write(postData);
  req.end();
}

function getMediaTypeName(type) {
  const types = {
    0: 'Unknown', 1: 'Document', 2: 'Image', 3: 'Code/Source',
    4: 'Database/Leak', 5: 'Paste', 6: 'Configuration', 7: 'Log',
    8: 'Email', 9: 'Chat', 10: 'Forum Post', 11: 'Social Media',
    12: 'Cryptocurrency', 13: 'Credential', 14: 'Personal Data'
  };
  return types[type] || `Type ${type}`;
}

function getBucketCategory(bucket) {
  if (!bucket) return 'unknown';
  if (bucket.includes('darknet') || bucket.includes('.onion')) return 'darknet';
  if (bucket.includes('leaks')) return 'leak';
  if (bucket.includes('paste')) return 'paste';
  if (bucket.includes('web')) return 'web';
  return bucket;
}

function scoreIntelX(intelxData) {
  if (!intelxData || !intelxData.success) return { score: 0, signals: [], severity: 'none' };

  const { records, total, darknetRecords, leakRecords, pasteRecords } = intelxData;
  if (!records || total === 0) {
    return { score: 0, signals: ['No dark web / deep web records found'], severity: 'none' };
  }

  let score = 0;
  const signals = [];

  // Darknet mentions are very high risk
  if (darknetRecords > 0) {
    score += darknetRecords * 15;
    signals.push(`${darknetRecords} darknet (.onion/I2P) references found`);
  }

  // Data leaks are high risk
  if (leakRecords > 0) {
    score += leakRecords * 12;
    signals.push(`${leakRecords} data leak references found`);
  }

  // Paste mentions are moderate risk
  if (pasteRecords > 0) {
    score += pasteRecords * 8;
    signals.push(`${pasteRecords} paste site references found`);
  }

  // General surface web mentions (low signal)
  const webOnly = (intelxData.webRecords || 0);
  if (webOnly > 0) {
    score += Math.min(webOnly * 2, 10);
  }

  let severity = 'low';
  if (score > 60) severity = 'critical';
  else if (score > 30) severity = 'high';
  else if (score > 10) severity = 'medium';

  return {
    score: Math.min(100, score),
    signals,
    severity,
    totalRecords: total,
    darknetRecords,
    leakRecords,
    pasteRecords
  };
}

module.exports = { queryIntelX, scoreIntelX };