import https from 'node:https';

/**
 * XposedOrNot API — 100% FREE, no authentication required
 * 12B+ breach records with full metadata (breach name, date, domain,
 * exposed data classes, record count, description)
 * No rate limit published — we use 1 sec throttle to be safe
 */
async function queryXposedOrNot(email) {
    return new Promise((resolve) => {
        const encoded = encodeURIComponent(email.toLowerCase());

        // Step 1: Check if the email is actually breached
        https.get(`https://api.xposedornot.com/v1/check-email/${encoded}`, {
            headers: { 'User-Agent': 'Truemail/1.0' },
            timeout: 15000
        }, (resCheck) => {
            let checkBody = '';
            resCheck.on('data', (chunk) => checkBody += chunk);
            resCheck.on('end', () => {
                try {
                    const checkData = JSON.parse(checkBody);
                    // If not found, return clean
                    if (checkData.Error === 'Not found' || !checkData.breaches || !checkData.breaches[0]) {
                        return resolve({ success: true, found: false, breachCount: 0, breaches: [] });
                    }

                    const breachNames = checkData.breaches[0]; // e.g. ["Breach1", "Breach2"]

                    // Step 2: Fetch breach details and filter to match the actual breaches for this email
                    https.get(`https://api.xposedornot.com/v1/breaches`, {
                        headers: { 'User-Agent': 'Truemail/1.0' },
                        timeout: 15000
                    }, (resBreaches) => {
                        let breachesBody = '';
                        resBreaches.on('data', (chunk) => breachesBody += chunk);
                        resBreaches.on('end', () => {
                            try {
                                const breachesData = JSON.parse(breachesBody);
                                if (breachesData.status === 'success' && breachesData.exposedBreaches) {
                                    // Filter the global breaches dump to only the ones this email is involved in
                                    const matchedBreaches = breachesData.exposedBreaches.filter(b => breachNames.includes(b.breachID));
                                    resolve({
                                        success: true,
                                        found: true,
                                        breachCount: matchedBreaches.length,
                                        breaches: matchedBreaches.map(b => ({
                                            name: b.breachID,
                                            domain: b.domain,
                                            breachedDate: b.breachedDate,
                                            industry: b.industry,
                                            verified: b.verified,
                                            sensitive: b.sensitive,
                                            passwordRisk: b.passwordRisk,
                                            exposedData: b.exposedData || [],
                                            exposedRecords: b.exposedRecords || 0,
                                            description: b.exposureDescription || ''
                                        }))
                                    });
                                } else {
                                    resolve({ success: false, error: 'Unexpected response from breaches endpoint', found: false, breaches: [] });
                                }
                            } catch (e) {
                                resolve({ success: false, error: e.message, found: false, breaches: [] });
                            }
                        });
                    }).on('error', (err) => resolve({ success: false, error: err.message, found: false, breaches: [] }));
                } catch (e) {
                    resolve({ success: false, error: e.message, found: false, breaches: [] });
                }
            });
        }).on('error', (err) => resolve({ success: false, error: err.message, found: false, breaches: [] }));
    });
}

/**
 * Check for paste mentions via XposedOrNot
 */
async function queryPastes(email) {
    return new Promise((resolve) => {
        const encoded = encodeURIComponent(email.toLowerCase());

        https.get(`https://api.xposedornot.com/v1/pastes?email=${encoded}`, {
            headers: { 'User-Agent': 'Truemail/1.0' },
            timeout: 10000
        }, (res) => {
            let body = '';
            res.on('data', (chunk) => body += chunk);
            res.on('end', () => {
                try {
                    const data = JSON.parse(body);
                    if (data.status === 'success' && data.exposedPastes?.length > 0) {
                        resolve({
                            success: true,
                            found: true,
                            pasteCount: data.exposedPastes.length,
                            pastes: data.exposedPastes.map(p => ({
                                source: p.source || 'unknown',
                                date: p.date || 'unknown'
                            }))
                        });
                    } else {
                        resolve({ success: true, found: false, pasteCount: 0, pastes: [] });
                    }
                } catch (e) {
                    resolve({ success: false, error: e.message, pastes: [] });
                }
            });
        }).on('error', (err) => resolve({ success: false, error: err.message, pastes: [] }));
    });
}

function scoreXposedOrNot(data) {
    if (!data?.success || !data.found) return { score: 0, severity: 'none', signals: [] };

    let score = 0;
    const signals = [];

    for (const b of data.breaches) {
        let severity = 7;
        if (b.verified) severity += 5;
        if (b.passwordRisk === 'plaintext') severity += 15;
        else if (b.passwordRisk === 'easytocrack') severity += 10;
        if (b.sensitive) severity += 10;
        if (b.exposedRecords > 100_000_000) severity += 8;
        else if (b.exposedRecords > 1_000_000) severity += 4;
        if (b.exposedData?.some(d => d.toLowerCase().includes('password'))) severity += 8;
        if (b.exposedData?.some(d => d.toLowerCase().includes('credit'))) severity += 12;

        score += severity;
        const dataTypes = b.exposedData?.slice(0, 4).join(', ') || 'unknown data';
        signals.push(`${b.name}: ${dataTypes} (${(b.exposedRecords || 0).toLocaleString()} records)`);
    }

    score = Math.min(score, 100);
    let severity = 'low';
    if (score > 50) severity = 'critical';
    else if (score > 30) severity = 'high';
    else if (score > 12) severity = 'medium';

    return { score, severity, signals, breachCount: data.breachCount };
}

export { queryXposedOrNot, queryPastes, scoreXposedOrNot };