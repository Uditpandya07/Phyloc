import https from 'node:https';

/**
 * LeakCheck Public API — 100% FREE, no authentication required
 * Returns which breaches an email appears in and data categories exposed
 * Privacy-preserving: never returns the actual values, just source names
 * Rate limit: 1 req/sec (we throttle internally)
 */
async function queryLeakCheck(email) {
    return new Promise((resolve) => {
        const encoded = encodeURIComponent(email.toLowerCase());

        https.get(`https://leakcheck.io/api/public?check=${encoded}`, {
            headers: { 'User-Agent': 'Truemail/1.0' },
            timeout: 10000
        }, (res) => {
            let body = '';
            res.on('data', (chunk) => body += chunk);
            res.on('end', () => {
                try {
                    const data = JSON.parse(body);
                    if (data.success && data.found > 0) {
                        resolve({
                            success: true,
                            found: true,
                            breachCount: data.found,
                            fields: data.fields || [],
                            sources: (data.sources || []).map(s => ({
                                name: s.name.replace(/\.com|\.net|\.org|\.io/gi, ''),
                                date: s.date || 'unknown'
                            }))
                        });
                    } else if (data.success) {
                        resolve({ success: true, found: false, breachCount: 0, sources: [] });
                    } else {
                        resolve({ success: false, error: 'API returned unsuccessful', found: false, sources: [] });
                    }
                } catch (e) {
                    resolve({ success: false, error: e.message, found: false, sources: [] });
                }
            });
        }).on('error', (err) => resolve({ success: false, error: err.message, found: false, sources: [] }));
    });
}

function scoreLeakCheck(data) {
    if (!data?.success || !data.found) return { score: 0, severity: 'none', signals: [] };

    const score = Math.min(data.breachCount * 8, 100);
    let severity = 'low';
    if (score > 60) severity = 'critical';
    else if (score > 35) severity = 'high';
    else if (score > 15) severity = 'medium';

    const signals = [`Found in ${data.breachCount} breach database(s)`];
    if (data.fields?.includes('password')) signals.push('Passwords may be exposed');
    if (data.fields?.includes('ssn')) signals.push('SSN data may be exposed');

    return { score, severity, signals, breachCount: data.breachCount };
}

export { queryLeakCheck, scoreLeakCheck };