import { Resolver } from "node:dns/promises";

// Loaded into the server under test. Every outside service fails and every domain
// has no records, so checks are quick, repeatable and private.
globalThis.fetch = async () => {
  throw new Error("No network in tests");
};
for (const method of ["resolve4", "resolve6", "resolveMx", "resolveTxt"]) {
  Resolver.prototype[method] = async () => {
    throw Object.assign(new Error("No record"), { code: "ENODATA" });
  };
}
