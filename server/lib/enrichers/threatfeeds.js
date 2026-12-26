import { Resolver } from 'node:dns/promises';

/*
 * Two public resolvers refuse to resolve domains known for phishing or malware.
 * Asking them, and comparing with a resolver that filters nothing, tells us
 * whether a domain is on their threat lists. No key needed.
 */
const resolverAt = (address) => {
  const resolver = new Resolver({ timeout: 2500, tries: 2 });
  resolver.setServers([address]);
  return resolver;
};
const cloudflare = resolverAt('1.1.1.2');
const quad9 = resolverAt('9.9.9.9');
const unfiltered = resolverAt('9.9.9.10');

async function lookUp(resolver, domain) {
  try {
    return { found: true, addresses: await resolver.resolve4(domain) };
  } catch (error) {
    if (error.code === 'ENOTFOUND') return { found: false, missing: true, addresses: [] };
    if (error.code === 'ENODATA') return { found: true, addresses: [] };
    throw error;
  }
}

async function askCloudflare(domain) {
  const { addresses } = await lookUp(cloudflare, domain);
  return addresses.includes('0.0.0.0');
}

async function askQuad9(domain) {
  const filtered = await lookUp(quad9, domain);
  if (!filtered.missing) return false;
  // Quad9 says "no such domain" both for blocked names and for names that do not exist.
  return (await lookUp(unfiltered, domain)).found;
}

// Spamhaus needs a free Data Query Service key for this kind of use.
async function askSpamhaus(domain, key) {
  const { addresses } = await lookUp(unfiltered, `${domain}.${key}.dbl.dq.spamhaus.net`);
  if (addresses.some((address) => address.startsWith('127.255.255.'))) throw new Error('Spamhaus refused the key');
  return addresses.some((address) => /^127\.0\.1\.\d+$/.test(address) && address !== '127.0.1.255');
}

export async function checkThreatFeeds(domain, spamhausKey = process.env.SPAMHAUS_DQS_KEY) {
  const feeds = [['Cloudflare', askCloudflare(domain)], ['Quad9', askQuad9(domain)]];
  if (spamhausKey) feeds.push(['Spamhaus', askSpamhaus(domain, spamhausKey)]);
  const answers = await Promise.allSettled(feeds.map(([, answer]) => answer));
  const asked = feeds.map(([name]) => name).filter((_, index) => answers[index].status === 'fulfilled');
  if (!asked.length) throw new Error('No threat feed answered');
  const listedBy = feeds.map(([name]) => name).filter((_, index) => answers[index].value === true);
  return { domain, asked, listedBy, listed: listedBy.length > 0 };
}
