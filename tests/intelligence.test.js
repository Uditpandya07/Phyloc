import test from "node:test";
import assert from "node:assert/strict";
import { analyzeEmail, getProviderManifest } from "../server/lib/intelligence.js";

test("flags disposable infrastructure as risky", () => {
  const result = analyzeEmail("support@mail-temp.cc");
  assert.equal(result.verdict, "High Risk");
  assert.equal(result.confidence, "low");
  assert.ok(result.categories.some((category) => category.name === "Mailbox Checks" && category.score < 40));
});

test("scores trusted providers higher than suspicious domains", () => {
  const trusted = analyzeEmail("person@gmail.com");
  const suspicious = analyzeEmail("billing@vendor-alert.zip");
  assert.ok(trusted.score > suspicious.score);
  assert.equal(trusted.verdict, "Caution");
  assert.equal(suspicious.verdict, "High Risk");
});

test("raises confidence when live providers are declared", () => {
  const result = analyzeEmail("security@company.com", {
    providers: { dns: true, breach: true, smtp: false },
  });
  assert.equal(result.confidence, "high");
});

test("provider manifest advertises current engine composition", () => {
  const manifest = getProviderManifest();
  assert.ok(manifest.some((provider) => provider.id === "dns"));
  assert.ok(manifest.some((provider) => provider.id === "abuse" && provider.enabled));
});
