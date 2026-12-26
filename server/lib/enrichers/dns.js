import { Resolver } from 'node:dns/promises';
import net from 'node:net';
import { splitDomain } from '../domains.js';

const NO_SUCH_RECORD = new Set(['ENODATA', 'ENOTFOUND']);
const system = new Resolver({ timeout: 2500, tries: 2 });
const backup = new Resolver({ timeout: 2500, tries: 2 });
backup.setServers(['1.1.1.1', '8.8.8.8']);

/**
 * Asks for a record. "No such record" is an answer. A timeout or server failure
 * is not, so it is put to a second resolver before giving up.
 */
async function ask(method, name) {
  for (const resolver of [system, backup]) {
    try {
      return { known: true, records: await resolver[method](name), error: null };
    } catch (error) {
      if (NO_SUCH_RECORD.has(error.code)) return { known: true, records: [], missing: error.code === 'ENOTFOUND', error: error.code };
      if (resolver === backup) return { known: false, records: [], error: error.code || error.message };
    }
  }
  return { known: false, records: [], error: 'No answer' };
}

// hasMx is null when nobody could tell us, which is not the same as having none.
async function checkMx(domain) {
  const { known, records, missing, error } = await ask('resolveMx', domain);
  if (!known) return { hasMx: null, mxRecords: [], error };
  const usable = records.filter((record) => record.exchange && record.exchange !== '.').sort((a, b) => a.priority - b.priority);
  return {
    hasMx: usable.length > 0,
    mxRecords: usable.map(({ exchange, priority }) => ({ exchange, priority })),
    // A single empty record is how a domain says it never accepts mail (RFC 7505).
    refusesMail: records.length > 0 && usable.length === 0,
    domainExists: !missing,
    error
  };
}

async function checkDomain(domain) {
  const [v4, v6] = await Promise.all([ask('resolve4', domain), ask('resolve6', domain)]);
  return { hasARecord: v4.records.length > 0, hasAAAARecord: v6.records.length > 0, ipv4: v4.records, ipv6: v6.records };
}

/**
 * SPF lists who may send for a domain. DMARC says what to do with mail that fails.
 * Together they decide how easily someone else could forge this sender.
 */
async function checkSenderRules(domain) {
  const { registrable } = splitDomain(domain);
  const [txt, own, parent] = await Promise.all([
    ask('resolveTxt', domain),
    ask('resolveTxt', `_dmarc.${domain}`),
    registrable === domain ? null : ask('resolveTxt', `_dmarc.${registrable}`)
  ]);
  const join = (answer) => (answer?.records || []).map((parts) => parts.join(''));
  const spf = join(txt).find((record) => /^v=spf1(\s|$)/i.test(record));
  const dmarc = [...join(own), ...join(parent)].find((record) => /^v=DMARC1/i.test(record));
  return {
    known: txt.known && own.known,
    spf: spf ? { ending: spf.match(/([-~?+]?)all\b/i)?.[0].toLowerCase() || null } : null,
    dmarc: dmarc ? { policy: (dmarc.match(/;\s*p\s*=\s*(\w+)/i)?.[1] || 'none').toLowerCase() } : null
  };
}

const NOT_THERE = /5\.1\.1|5\.1\.10|user unknown|unknown user|no such (user|recipient|mailbox|person|address)|does not exist|doesn't exist|mailbox (not found|unavailable|does not)|recipient (not found|rejected: user)|invalid (recipient|mailbox)/i;
const BLOCKED_US = /5\.7\.|spamhaus|block(ed|list)|blacklist|reputation|policy|dynamic|dnsbl|not authorized|access denied/i;

/**
 * Asks the mail server whether it would accept mail for this address, without sending any.
 * A server that also accepts a made-up address tells us nothing, so that counts as unknown.
 */
async function verifyMailboxSmtp(email, host, { timeoutMs = 3500, port = 25 } = {}) {
  const unknown = (error, code = null) => ({ valid: false, mailbox: 'unknown', code, error });
  if (!host) return unknown('No mail server to ask');
  const madeUp = `no-such-box-${Math.random().toString(36).slice(2, 12)}@${email.split('@')[1]}`;
  const commands = ['EHLO phyloc.local', 'MAIL FROM:<>', `RCPT TO:<${email}>`, `RCPT TO:<${madeUp}>`];

  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    let step = 0;
    let buffer = '';
    let accepted = null;
    const finish = (answer) => {
      clearTimeout(timer);
      if (!socket.destroyed) socket.end('QUIT\r\n');
      socket.destroySoon?.();
      resolve(answer);
    };
    const timer = setTimeout(() => {
      socket.destroy();
      resolve(accepted || unknown('SMTP timeout'));
    }, timeoutMs);

    socket.on('error', (error) => finish(accepted || unknown(`SMTP error: ${error.code || error.message}`)));
    socket.on('data', (chunk) => {
      buffer += chunk.toString();
      // A reply ends at the first line that has a space, not a dash, after its code.
      const end = buffer.match(/^(\d{3}) .*\r?\n/m);
      if (!end) return;
      const reply = buffer.trim();
      const code = Number(end[1]);
      buffer = '';

      // Replies arrive in order: greeting, EHLO, MAIL FROM, the address, the made-up address.
      if (step === 3) {
        if (code === 550 || code === 551 || code === 553) {
          const missing = NOT_THERE.test(reply) && !BLOCKED_US.test(reply);
          return finish(missing ? { valid: false, mailbox: 'missing', code, error: 'The mail server says this mailbox does not exist' } : unknown('SMTP refused to say', code));
        }
        if (code !== 250 && code !== 251) return finish(unknown('SMTP refused to say', code));
        accepted = unknown('SMTP accepted it, but may accept anything', code);
      } else if (step === 4) {
        return finish(code >= 500 ? { valid: true, mailbox: 'exists', code: 250, error: null } : { ...unknown('The mail server accepts every address', 250), catchAll: code === 250 || code === 251 });
      } else if (code >= 400) {
        return finish(unknown('SMTP refused to say', code));
      }
      socket.write(`${commands[step]}\r\n`);
      step += 1;
    });
  });
}

async function analyzeDns(email) {
  const domain = email.split('@')[1]?.toLowerCase();
  if (!domain) return { error: 'Invalid email format' };
  const [mx, records, senderRules] = await Promise.all([checkMx(domain), checkDomain(domain), checkSenderRules(domain)]);
  if (mx.hasMx === null) return { domain, dns: records, mx, senderRules, smtp: null, error: `DNS did not answer: ${mx.error}` };
  const smtp = mx.hasMx ? await verifyMailboxSmtp(email, mx.mxRecords[0].exchange) : null;
  return { domain, dns: records, mx, senderRules, smtp };
}

export { analyzeDns, checkMx, checkDomain, checkSenderRules, verifyMailboxSmtp };
