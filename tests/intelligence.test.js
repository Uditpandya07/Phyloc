import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { verifyMailboxSmtp } from "../server/lib/enrichers/dns.js";
import { checkLookalike } from "../server/lib/enrichers/lookalike.js";
import { analyzeEmail, explainSaved } from "../server/lib/intelligence.js";
import { analyzePatterns } from "../server/lib/patterns.js";
import { checkSyntax, findAddresses, readAddress } from "../server/lib/address.js";
import { CEILINGS, WEIGHTS, explainScore, getVerdict } from "../server/lib/scoring.js";
import { splitDomain } from "../server/lib/domains.js";
import { findBreach, leaksOf } from "../server/lib/breaches.js";

// A result in which every source answered and none had anything against the address.
function clean(domain = "company.com", changes = {}) {
  return {
    syntax: { valid: true, local: "maria", domain },
    patterns: [],
    dns: {
      domain,
      dns: { hasARecord: true },
      mx: { hasMx: true, mxRecords: [{ exchange: `mx.${domain}`, priority: 10 }] },
      senderRules: { known: true, spf: { ending: "-" }, dmarc: { policy: "reject" } },
      smtp: { valid: false, mailbox: "unknown" },
    },
    registration: { supported: true, registered: true, createdAt: "2001-01-01T00:00:00.000Z", ageDays: 9000 },
    threatfeeds: { asked: ["Cloudflare", "Quad9"], listedBy: [], listed: false },
    spamreports: { reported: false, reports: 0, confidence: 0 },
    lookalike: { match: null, official: false },
    disposable: { isDisposable: false, domain },
    leakcheck: null,
    xposedornot: null,
    emailrep: null,
    scores: { leakcheck: {}, xposedornot: {}, emailrep: { error: "No API key set", needsKey: true } },
    ...changes,
  };
}

test("weights add up to one", () => {
  const sum = Object.values(WEIGHTS).reduce((total, weight) => total + weight, 0);
  assert.ok(Math.abs(sum - 1) < 1e-9);
});

test("an ordinary address scores safe", () => {
  const { score, cap } = explainScore(clean());
  assert.equal(getVerdict(score), "Safe");
  assert.equal(cap, null);
});

test("each decisive finding holds the score down and is named", () => {
  const cases = {
    threat_listed: { threatfeeds: { asked: ["Quad9"], listedBy: ["Quad9"], listed: true } },
    spam_reported: { spamreports: { reported: true, reports: 12, confidence: 80 } },
    disposable: { disposable: { isDisposable: true } },
    lookalike: { lookalike: { match: "paypal", real: "paypal.com", kind: "name_with_bait", strength: "strong" } },
    no_mail_server: { dns: { dns: { hasARecord: true }, mx: { hasMx: false, mxRecords: [] } } },
    new_domain: { registration: { ageDays: 6 } },
    young_domain: { registration: { ageDays: 70 } },
  };
  for (const [cap, changes] of Object.entries(cases)) {
    const answer = explainScore(clean("company.com", changes));
    assert.equal(answer.cap, cap);
    assert.equal(answer.score, CEILINGS[cap]);
  }
});

test("a source that failed is left out, not counted against the address", () => {
  const all = explainScore(clean());
  const some = explainScore(clean("company.com", { dns: { error: "DNS did not answer" }, threatfeeds: { error: "No threat feed answered" }, spamreports: { error: "HTTP 503" } }));
  assert.equal(some.components.find(({ id }) => id === "dns").available, false);
  assert.equal(some.cap, null);
  assert.ok(Math.abs(some.score - all.score) <= 5);
});

test("a breach alone does not make an address look hostile", () => {
  const leaked = clean("company.com", {
    leakcheck: { found: true, breachCount: 9, sources: [], fields: ["password"] },
    xposedornot: { found: true, breaches: [{ name: "Adobe", exposedData: ["Passwords"], passwordRisk: "plaintext" }] },
  });
  assert.ok(explainScore(leaked).score >= 80);
  assert.ok(explainScore(leaked).score < explainScore(clean()).score);
});

test("an old domain with a similar name is not called a typo", () => {
  const near = { match: "facebook", real: "facebook.com", kind: "typo", strength: "strong" };
  assert.equal(explainScore(clean("facebooc.com", { lookalike: near })).cap, null);
  assert.equal(explainScore(clean("facebooc.com", { lookalike: near, registration: { ageDays: 200 } })).cap, "lookalike");
});

test("lookalikes of well-known names are recognised", () => {
  const kinds = {
    "billing@paypa1.com": "lettering",
    "billing@paypal-secure.com": "name_with_bait",
    "billing@paypal.com.account-check.net": "subdomain",
    "billing@microsfot.com": "typo",
    "paypal.support@gmail.com": "before_the_at",
  };
  for (const [email, kind] of Object.entries(kinds)) assert.equal(checkLookalike(...email.split("@")).kind, kind, email);
});

test("real and unrelated domains are not lookalikes", () => {
  for (const email of ["service@paypal.com", "maria.chase@gmail.com", "info@pineapple.com", "hello@stripes.co", "maria@gmail.com"]) {
    assert.notEqual(checkLookalike(...email.split("@")).strength, "strong", email);
  }
});

test("name patterns match whole words only", () => {
  assert.deepEqual(analyzePatterns("templeton", "company.com"), []);
  assert.deepEqual(analyzePatterns("information.desk", "company.com"), []);
  assert.deepEqual(analyzePatterns("maria+news", "gmail.com"), []);
  assert.deepEqual(analyzePatterns("temp", "company.com"), ["Throwaway name"]);
  assert.deepEqual(analyzePatterns("support", "company.com"), ["Role-based email account"]);
  assert.deepEqual(analyzePatterns("support", "gmail.com"), ["Role name at a free mail provider"]);
  assert.ok(analyzePatterns("xk4jq9z2v", "gmail.com").includes("Random-looking name"));
});

test("words, sentences and broken addresses are not addresses", () => {
  for (const email of ["maria+news@mail.example.co.uk", "o'neil@example.com", "josé@example.com", "info@bücher.de", "a@xn--bcher-kva.example"]) {
    assert.equal(checkSyntax(email).valid, true, email);
  }
  for (const email of ["", "hello", "is this address safe", "mail me at maria@example.com", "www.example.com", "@example.com", "maria@", "a@b.c", "<b>x@example.com", "no-at-sign", "a@b", "two@@signs.com", ".dot@example.com", "a b@example.com", "a@-bad.com", "a@1.2.3.4"]) {
    assert.equal(checkSyntax(email).valid, false, email);
  }
});

test("an address copied from a mail app is read", () => {
  assert.equal(readAddress(" Maria Lopez <maria@example.com> "), "maria@example.com");
  assert.equal(readAddress("mailto:maria@example.com"), "maria@example.com");
  assert.equal(readAddress("hello there"), "hello there");
});

test("addresses are picked out of running text and the rest is counted", () => {
  const found = findAddresses("Write to maria@example.com, or (bob@example.org). Not foo@bar; MARIA@example.com again.");
  assert.deepEqual(found.addresses, ["maria@example.com", "bob@example.org"]);
  assert.deepEqual(found.invalid, ["foo@bar"]);
  assert.equal(found.repeats, 1);
  assert.equal(found.words, 5);
});

test("the registrable part of a domain is found", () => {
  assert.equal(splitDomain("mail.example.co.uk").registrable, "example.co.uk");
  assert.equal(splitDomain("a.b.example.com").registrable, "example.com");
});

test("an invalid address is answered without asking anyone", async () => {
  const answers = [];
  const result = await analyzeEmail("not-an-address", { onSource: (component) => answers.push(component) });
  assert.equal(result.trustScore, 0);
  assert.equal(result.verdict, "Critical Risk");
  assert.deepEqual(result.signals, ["INVALID_SYNTAX"]);
  assert.equal(answers.length, Object.keys(WEIGHTS).length);
});

test("reports saved before this engine keep the rules that scored them", () => {
  const saved = { syntax: { valid: true, domain: "example.com" }, patterns: [], dns: null, disposable: { isDisposable: true }, scores: {} };
  assert.equal(explainSaved(saved).cap, "disposable");
  assert.ok(explainSaved(saved).components.some(({ id }) => id === "domain"));
});

// A mail server that answers each command with the next line it was given.
async function mailServer(replies, run) {
  const server = net.createServer((socket) => {
    const left = [...replies];
    socket.write(left.shift());
    socket.on("data", () => left.length && socket.write(left.shift()));
    socket.on("error", () => {});
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    return await run(server.address().port);
  } finally {
    server.close();
  }
}
const probe = (replies) => mailServer(replies, (port) => verifyMailboxSmtp("maria@example.com", "127.0.0.1", { port, timeoutMs: 1000 }));
const HELLO = ["220 mx\r\n", "250-mx\r\n250 SIZE\r\n", "250 ok\r\n"];

test("a mailbox is confirmed only if the server refuses a made-up one", async () => {
  assert.equal((await probe([...HELLO, "250 ok\r\n", "550 5.1.1 no such user\r\n"])).mailbox, "exists");
  const accepting = await probe([...HELLO, "250 ok\r\n", "250 ok\r\n"]);
  assert.equal(accepting.mailbox, "unknown");
  assert.equal(accepting.catchAll, true);
});

test("a missing mailbox is told apart from a server that blocks us", async () => {
  assert.equal((await probe([...HELLO, "550 5.1.1 user unknown\r\n"])).mailbox, "missing");
  assert.equal((await probe([...HELLO, "550 5.7.1 blocked by Spamhaus\r\n"])).mailbox, "unknown");
  assert.equal((await probe(["220 mx\r\n"])).mailbox, "unknown");
});

const leaked = {
  xposedornot: { breaches: [{ name: "Adobe", domain: "adobe.com", breachedDate: "2013-10-04T00:00:00Z", exposedData: ["Passwords"], passwordRisk: "easytocrack" }] },
  leakcheck: { sources: [{ name: "Adobe", date: "2013-10" }, { name: "Canva", date: "2019-05" }, { name: "Stealer Logs", date: "unknown" }] },
};

test("both breach sources become one list without repeats", () => {
  const leaks = leaksOf(leaked);
  assert.deepEqual(leaks.map(({ name }) => name), ["Canva", "Adobe", "Stealer Logs"]);
  assert.deepEqual(leaks[1].from, ["XposedOrNot", "LeakCheck"]);
  assert.equal(leaks[2].stolenByMalware, true);
});

test("a breach is found by name or website", () => {
  const leaks = leaksOf(leaked);
  assert.equal(findBreach(leaks, "adobe.com")?.name, "Adobe");
  assert.equal(findBreach(leaks, "CANVA")?.name, "Canva");
  assert.equal(findBreach(leaks, "linkedin"), null);
  assert.equal(findBreach(leaks, ""), null);
});
