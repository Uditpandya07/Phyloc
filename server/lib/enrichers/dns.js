import dns from 'node:dns';
import net from 'node:net';

/**
 * DNS MX Record Lookup
 * Checks if the domain can receive email
 */
async function checkMx(domain) {
  return new Promise((resolve) => {
    dns.resolveMx(domain, (err, addresses) => {
      if (err || !addresses || addresses.length === 0) {
        return resolve({ hasMx: false, mxRecords: [], error: err?.message || null });
      }
      const sorted = addresses.sort((a, b) => a.priority - b.priority);
      resolve({
        hasMx: true,
        mxRecords: sorted.map(r => ({ exchange: r.exchange, priority: r.priority }))
      });
    });
  });
}

/**
 * DNS A/AAAA Record Lookup
 * Checks if the domain resolves at all
 */
async function checkDomain(domain) {
  return new Promise((resolve) => {
    dns.resolve4(domain, (err4, addresses4) => {
      dns.resolve6(domain, (err6, addresses6) => {
        resolve({
          hasARecord: !err4 && addresses4?.length > 0,
          hasAAAARecord: !err6 && addresses6?.length > 0,
          ipv4: addresses4 || [],
          ipv6: addresses6 || []
        });
      });
    });
  });
}

/**
 * SMTP Handshake — Mailbox Existence Verification
 * Connects to the mail server and checks if the mailbox exists
 * Uses RCPT TO probe (non-delivery, just verification)
 */
async function verifyMailboxSmtp(email, mxHost, timeoutMs = 2000) {
  return new Promise((resolve) => {
    if (!mxHost) return resolve({ valid: false, error: 'No MX host provided', code: null });

    const socket = new net.Socket();
    let step = 0;
    let responseData = '';

    const cleanup = () => {
      socket.removeAllListeners();
      socket.destroy();
    };

    const timer = setTimeout(() => {
      cleanup();
      resolve({ valid: false, error: 'SMTP timeout', code: null });
    }, timeoutMs);

    socket.connect(25, mxHost, () => {
      socket.write('EHLO truemail.local\r\n');
      step = 1;
    });

    socket.on('data', (data) => {
      responseData += data.toString();

      if (step === 1 && responseData.includes('220')) {
        // Server greeted us
        responseData = '';
        socket.write('EHLO truemail.local\r\n');
        step = 2;
      } else if (step === 2 && (responseData.includes('250') || responseData.includes('220'))) {
        responseData = '';
        // MAIL FROM using a plausible but non-existent sender
        socket.write('MAIL FROM:<verify@truemail.local>\r\n');
        step = 3;
      } else if (step === 3 && (responseData.includes('250') || responseData.includes('220'))) {
        responseData = '';
        // RCPT TO — the actual verification
        socket.write(`RCPT TO:<${email}>\r\n`);
        step = 4;
      } else if (step === 4) {
        clearTimeout(timer);
        const valid = responseData.includes('250') || responseData.includes('251');
        const code = parseInt(responseData.substring(0, 3), 10);
        socket.write('QUIT\r\n');
        cleanup();
        resolve({ valid, code, error: valid ? null : `SMTP refused: ${responseData.substring(0, 60)}` });
      }
    });

    socket.on('error', (err) => {
      clearTimeout(timer);
      cleanup();
      resolve({ valid: false, error: `Socket error: ${err.message}`, code: null });
    });

    socket.on('timeout', () => {
      clearTimeout(timer);
      cleanup();
      resolve({ valid: false, error: 'Socket timeout', code: null });
    });
  });
}

/**
 * Full DNS + SMTP Check
 */
async function analyzeDns(email) {
  const domain = email.split('@')[1]?.toLowerCase();
  if (!domain) return { error: 'Invalid email format' };

  const mx = await checkMx(domain);
  const dnsRecords = await checkDomain(domain);

  let smtp = null;
  if (mx.hasMx && mx.mxRecords.length > 0) {
    smtp = await verifyMailboxSmtp(email, mx.mxRecords[0].exchange);
  }

  return {
    domain,
    dns: dnsRecords,
    mx,
    smtp,
    score: calculateDnsScore(mx, smtp)
  };
}

function calculateDnsScore(mx, smtp) {
  let score = 0;
  if (mx?.hasMx) score += 35;
  if (smtp?.valid) score += 40;
  if (smtp?.code === 250) score += 25;
  return score;
}

export { analyzeDns, checkMx, checkDomain, verifyMailboxSmtp };