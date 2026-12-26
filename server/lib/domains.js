// Second-level labels that registries sell names under, as in example.co.uk or example.ac.in.
const SHARED_SECOND_LEVEL = new Set(['co', 'com', 'net', 'org', 'ac', 'edu', 'gov', 'gob', 'nic', 'or', 'ne', 'go', 'gen', 'ind', 'firm']);

// mail.example.co.uk -> { registrable: example.co.uk, name: example, tld: uk, sub: [mail] }
export function splitDomain(domain) {
  const labels = domain.toLowerCase().replace(/\.$/, '').split('.');
  const tld = labels[labels.length - 1];
  const wide = labels.length > 2 && tld.length === 2 && SHARED_SECOND_LEVEL.has(labels[labels.length - 2]);
  const keep = Math.min(labels.length, wide ? 3 : 2);
  const registrable = labels.slice(-keep).join('.');
  return { registrable, name: labels[labels.length - keep], tld, sub: labels.slice(0, -keep) };
}

// Mail providers anyone can open an account at. Being here says nothing about the person.
export const FREE_MAIL = new Set([
  'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'hotmail.co.uk', 'hotmail.fr', 'outlook.fr', 'outlook.de',
  'yahoo.com', 'ymail.com', 'rocketmail.com', 'yahoo.co.uk', 'yahoo.co.in', 'yahoo.fr', 'yahoo.co.jp', 'aol.com',
  'icloud.com', 'me.com', 'mac.com', 'proton.me', 'protonmail.com', 'pm.me', 'zoho.com', 'zohomail.com', 'fastmail.com',
  'tuta.io', 'tutanota.com', 'hey.com', 'mail.com', 'gmx.com', 'gmx.de', 'gmx.net', 'web.de', 't-online.de', 'mail.ru', 'yandex.ru', 'yandex.com',
  'qq.com', '163.com', '126.com', 'naver.com', 'daum.net', 'rediffmail.com', 'orange.fr', 'free.fr', 'laposte.net', 'libero.it', 'comcast.net', 'verizon.net', 'att.net'
]);
