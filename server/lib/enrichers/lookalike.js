import { domainToUnicode } from 'node:url';
import { FREE_MAIL, splitDomain } from '../domains.js';

// Names that phishing most often borrows, with the domains their owners really use.
const BRANDS = {
  paypal: ['paypal.com', 'paypal.me'], microsoft: ['microsoft.com', 'microsoftonline.com'], office365: ['office365.com', 'office.com'], outlook: ['outlook.com'],
  onedrive: ['onedrive.com'], sharepoint: ['sharepoint.com'], google: ['google.com', 'googlemail.com'], gmail: ['gmail.com'], apple: ['apple.com'], icloud: ['icloud.com'],
  amazon: ['amazon.com', 'amazon.co.uk', 'amazon.in', 'amazon.de', 'amazon.co.jp', 'amazon.fr'], facebook: ['facebook.com', 'facebookmail.com'], instagram: ['instagram.com'],
  whatsapp: ['whatsapp.com'], telegram: ['telegram.org'], linkedin: ['linkedin.com'], twitter: ['twitter.com'], tiktok: ['tiktok.com'], snapchat: ['snapchat.com'],
  netflix: ['netflix.com'], spotify: ['spotify.com'], dropbox: ['dropbox.com', 'dropboxmail.com'], docusign: ['docusign.com', 'docusign.net'], adobe: ['adobe.com'],
  steam: ['steampowered.com', 'steamcommunity.com'], steamcommunity: ['steamcommunity.com'], roblox: ['roblox.com'], discord: ['discord.com', 'discordapp.com'], twitch: ['twitch.tv'],
  coinbase: ['coinbase.com'], binance: ['binance.com'], metamask: ['metamask.io'], blockchain: ['blockchain.com'], kraken: ['kraken.com'], ledger: ['ledger.com'], trezor: ['trezor.io'],
  trustwallet: ['trustwallet.com'], opensea: ['opensea.io'], chase: ['chase.com'], wellsfargo: ['wellsfargo.com'], bankofamerica: ['bankofamerica.com'], citibank: ['citibank.com', 'citi.com'],
  capitalone: ['capitalone.com'], americanexpress: ['americanexpress.com'], mastercard: ['mastercard.com'], hsbc: ['hsbc.com', 'hsbc.co.uk'], barclays: ['barclays.co.uk', 'barclays.com'],
  santander: ['santander.com', 'santander.co.uk'], lloydsbank: ['lloydsbank.com', 'lloydsbank.co.uk'], natwest: ['natwest.com'], revolut: ['revolut.com'], monzo: ['monzo.com'],
  creditagricole: ['credit-agricole.fr'], societegenerale: ['societegenerale.fr', 'societegenerale.com'], bnpparibas: ['bnpparibas.com', 'bnpparibas.net'], ing: ['ing.com', 'ing.nl', 'ing.de'],
  rabobank: ['rabobank.nl', 'rabobank.com'], commerzbank: ['commerzbank.de', 'commerzbank.com'], sparkasse: ['sparkasse.de'], volksbank: ['volksbank.de'], postbank: ['postbank.de'],
  sbi: ['sbi.co.in', 'onlinesbi.sbi'], hdfcbank: ['hdfcbank.com', 'hdfcbank.net'], icicibank: ['icicibank.com'], axisbank: ['axisbank.com'], paytm: ['paytm.com'], phonepe: ['phonepe.com'],
  flipkart: ['flipkart.com'], razorpay: ['razorpay.com'], irctc: ['irctc.co.in'], aadhaar: ['uidai.gov.in'], stripe: ['stripe.com'], shopify: ['shopify.com'], ebay: ['ebay.com', 'ebay.co.uk', 'ebay.de'],
  walmart: ['walmart.com'], alibaba: ['alibaba.com'], aliexpress: ['aliexpress.com'], booking: ['booking.com'], airbnb: ['airbnb.com'], uber: ['uber.com'],
  dhl: ['dhl.com', 'dhl.de'], fedex: ['fedex.com'], usps: ['usps.com'], royalmail: ['royalmail.com'], hermes: ['hermesworld.com'], correos: ['correos.es'], laposte: ['laposte.fr', 'laposte.net'],
  swisspost: ['post.ch'], auspost: ['auspost.com.au'], vodafone: ['vodafone.com', 'vodafone.co.uk', 'vodafone.de'], verizon: ['verizon.com', 'verizon.net'], tmobile: ['t-mobile.com'],
  comcast: ['comcast.com', 'comcast.net'], xfinity: ['xfinity.com'], github: ['github.com'], gitlab: ['gitlab.com'], slack: ['slack.com'], zoom: ['zoom.us', 'zoom.com'], godaddy: ['godaddy.com'],
  namecheap: ['namecheap.com'], cloudflare: ['cloudflare.com'], oracle: ['oracle.com'], salesforce: ['salesforce.com'], openai: ['openai.com'], chatgpt: ['chatgpt.com', 'openai.com'],
  norton: ['norton.com'], mcafee: ['mcafee.com'], samsung: ['samsung.com'], allegro: ['allegro.pl'], kleinanzeigen: ['kleinanzeigen.de'], olx: ['olx.com', 'olx.pl', 'olx.in'], vinted: ['vinted.com', 'vinted.fr']
};

// Words phishing puts next to a borrowed name.
const LURES = new Set([
  'account', 'accounts', 'alert', 'alerts', 'auth', 'billing', 'bonus', 'case', 'center', 'claim', 'client', 'confirm', 'customer', 'delivery', 'desk', 'gift', 'help', 'helpdesk', 'id', 'info',
  'invoice', 'limited', 'live', 'locked', 'login', 'logon', 'mail', 'members', 'message', 'my', 'notice', 'notification', 'official', 'online', 'order', 'parcel', 'pay', 'payment', 'payments', 'portal',
  'recover', 'recovery', 'refund', 'restore', 'review', 'reward', 'rewards', 'secure', 'security', 'service', 'services', 'sign', 'signin', 'sso', 'suspended', 'support', 'team', 'track', 'tracking',
  'unlock', 'update', 'updates', 'user', 'validate', 'validation', 'verification', 'verify', 'wallet', 'web', 'webmail'
]);
const LONG_LURES = [...LURES].filter((word) => word.length > 3);

// Letters from other alphabets that look like Latin ones.
const CONFUSABLES = { а: 'a', ɑ: 'a', α: 'a', в: 'b', с: 'c', ϲ: 'c', ԁ: 'd', е: 'e', ё: 'e', һ: 'h', і: 'i', ι: 'i', ı: 'i', ј: 'j', к: 'k', κ: 'k', ⅼ: 'l', м: 'm', п: 'n', о: 'o', ο: 'o', σ: 'o', р: 'p', ρ: 'p', ԛ: 'q', г: 'r', ѕ: 's', т: 't', τ: 't', υ: 'u', ν: 'v', ԝ: 'w', х: 'x', χ: 'x', у: 'y', ү: 'y', ᴢ: 'z' };
const DIGITS = { 0: 'o', 1: 'l', 3: 'e', 4: 'a', 5: 's', 7: 't', 8: 'b' };

// What a name looks like at a glance: paypa1, pаypal and paypal all come out the same.
export function skeleton(text) {
  return [...text.normalize('NFKD').replace(/[\u0300-\u036f]/g, '')]
    .map((letter) => CONFUSABLES[letter] || DIGITS[letter] || letter)
    .join('')
    .replaceAll('rn', 'm')
    .replaceAll('vv', 'w')
    .replaceAll('i', 'l');
}

// One letter added, dropped, changed or swapped with its neighbour.
function oneSlipApart(a, b) {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let start = 0;
  while (start < Math.min(a.length, b.length) && a[start] === b[start]) start += 1;
  let endA = a.length;
  let endB = b.length;
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) [endA, endB] = [endA - 1, endB - 1];
  const [left, right] = [a.slice(start, endA), b.slice(start, endB)];
  return (left.length <= 1 && right.length <= 1) || (left.length === 2 && right.length === 2 && left[0] === right[1] && left[1] === right[0]);
}

const brands = Object.entries(BRANDS).map(([name, domains]) => ({ name, domains, look: skeleton(name) }));
const officialDomains = new Set(Object.values(BRANDS).flat());

/**
 * Whether an address borrows a well-known name it has no right to.
 * strength: "strong" when nothing innocent explains it, "weak" when something might.
 */
export function checkLookalike(local, domain) {
  const { registrable, name, sub } = splitDomain(domain);
  const official = officialDomains.has(registrable);
  // Anyone can open an account at gmail.com, so being there proves nothing about the name before the @.
  if (official && !FREE_MAIL.has(registrable)) return { match: null, official };

  const shown = domainToUnicode(domain) || domain;
  const shownName = splitDomain(shown).name;
  const words = shownName.split('-').filter(Boolean);
  const spelled = shownName.replaceAll('-', '');
  const found = (brand, kind, strength) => ({ match: brand.name, real: brand.domains[0], kind, strength, official: false });
  let weak = null;

  for (const brand of FREE_MAIL.has(registrable) ? [] : brands) {
    const others = words.filter((word) => word !== brand.name && skeleton(word) !== brand.look);
    const named = others.length < words.length;

    if (sub.length && `${sub.join('.')}.`.includes(`${brand.domains[0]}.`)) return found(brand, 'subdomain', 'strong');
    if (shownName !== brand.name && skeleton(spelled) === brand.look && brand.name.length > 3) return found(brand, spelled === brand.name ? 'hyphenated' : 'lettering', 'strong');
    if (named && others.some((word) => LURES.has(word) || /^\d+$/.test(word))) return found(brand, 'name_with_bait', 'strong');
    if (brand.name.length >= 6 && spelled.length > brand.name.length) {
      const look = skeleton(spelled);
      const at = look.indexOf(brand.look);
      if (at >= 0) {
        const rest = [look.slice(0, at), look.slice(at + brand.look.length)].filter(Boolean);
        if (rest.some((part) => LONG_LURES.some((word) => part.includes(skeleton(word))))) return found(brand, 'name_with_bait', 'strong');
        weak ||= found(brand, 'name_inside', 'weak');
      }
    }
    if (brand.name.length >= 6 && oneSlipApart(spelled, brand.name)) {
      // Short names sit one letter away from ordinary words, as stripe does from stripes.
      if (brand.name.length >= 8) return found(brand, 'typo', 'strong');
      weak ||= found(brand, 'typo', 'weak');
    }
    if (shownName === brand.name) weak ||= found(brand, 'other_ending', 'weak');
    else if (named) weak ||= found(brand, 'name_inside', 'weak');
  }
  if (weak) return weak;

  // The name can also sit before the @, as in paypal-support@gmail.com.
  const localWords = local.toLowerCase().split(/[._+-]+/).filter(Boolean);
  for (const brand of brands) {
    if (brand.name.length < 4) continue;
    const at = localWords.findIndex((word) => skeleton(word) === brand.look);
    if (at >= 0 && localWords.some((word, index) => index !== at && LURES.has(word))) return found(brand, 'before_the_at', 'strong');
  }
  return { match: null, official };
}
