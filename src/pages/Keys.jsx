import { useState } from "react";
import { Plus, RefreshCcw } from "lucide-react";
import { useSession } from "../lib/session";
import { formatDay, formatDayTime } from "../lib/format";
import { Button, Choice, Confirm, CopyButton, Empty, Field, TableFrame } from "../components/ui";
import { Page } from "../components/Shell";

const endpoint = `${window.location.origin}/api/lookups`;
const SAMPLES = {
  curl: `curl -X POST ${endpoint} \\
  -H "Content-Type: application/json" \\
  -H "X-API-Key: YOUR_API_KEY" \\
  -d '{"email": "name@example.com"}'`,
  node: `const response = await fetch("${endpoint}", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-API-Key": process.env.PHYLOC_API_KEY,
  },
  body: JSON.stringify({ email: "name@example.com" }),
});

const { lookup } = await response.json();
console.log(lookup.trustScore, lookup.verdict);`,
  python: `import os, requests

response = requests.post(
    "${endpoint}",
    headers={"X-API-Key": os.environ["PHYLOC_API_KEY"]},
    json={"email": "name@example.com"},
)
lookup = response.json()["lookup"]
print(lookup["trustScore"], lookup["verdict"])`,
};

export default function Keys() {
  const { dashboard, api, setDashboard, notify, refresh } = useSession();
  const [name, setName] = useState("");
  const [fresh, setFresh] = useState("");
  const [busy, setBusy] = useState("");
  const [asking, setAsking] = useState(null);
  const [sample, setSample] = useState("curl");
  const keys = dashboard.apiKeys;

  const run = async (label, work) => {
    setBusy(label);
    try {
      const answer = await work();
      setDashboard((current) => ({ ...current, apiKeys: answer.apiKeys }));
      refresh().catch(() => {});
      return answer;
    } catch (error) {
      notify(error.message, { tone: "error" });
      return null;
    } finally {
      setBusy("");
      setAsking(null);
    }
  };

  const create = async (event) => {
    event.preventDefault();
    const answer = await run("create", () => api("/api/api-keys", { method: "POST", body: { name: name.trim() } }));
    if (answer) {
      setFresh(answer.plaintextKey);
      setName("");
    }
  };
  const confirm = async () => {
    if (asking.replace) {
      const answer = await run("confirm", () => api("/api/api-keys/rotate", { method: "POST" }));
      if (answer) setFresh(answer.plaintextKey);
      return;
    }
    if (await run("confirm", () => api(`/api/api-keys/${asking.id}`, { method: "DELETE" }))) notify(`Revoked ${asking.name}`);
  };

  return (
    <Page title="API keys" intro="Run the same checks from your own code">
      <section>
        <form className="inline-form" onSubmit={create}>
          <Field label="Name for a new key" hint="Say where it will be used, so you know which one to revoke later">
            {(props) => <input {...props} className="input" type="text" maxLength={60} placeholder="Signup form" required value={name} onChange={(event) => setName(event.target.value)} />}
          </Field>
          <Button type="submit" icon={Plus} busy={busy === "create"}>
            Create key
          </Button>
        </form>
        {fresh && (
          <div className="new-key" role="status">
            <h3>Copy your new key now</h3>
            <p>Phyloc keeps only a fingerprint of it, so it cannot be shown again.</p>
            <div>
              <code>{fresh}</code>
              <CopyButton text={fresh} label="Copy key" variant="primary" />
              <Button variant="quiet" onClick={() => setFresh("")}>
                Done
              </Button>
            </div>
          </div>
        )}
        {keys.length === 0 ? (
          <Empty title="No keys yet">Create one to call Phyloc from your own code.</Empty>
        ) : (
          <>
            <TableFrame label="API keys">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Name</th>
                    <th scope="col">Key</th>
                    <th scope="col">Created</th>
                    <th scope="col">Last used</th>
                    <th scope="col">
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {keys.map((key) => (
                    <tr key={key.id}>
                      <td>{key.name}</td>
                      <td>
                        <code>{key.preview}</code>
                      </td>
                      <td className="nowrap">{formatDay(key.createdAt)}</td>
                      <td className="nowrap">{key.lastUsedAt ? formatDayTime(key.lastUsedAt) : "Never"}</td>
                      <td className="is-number">
                        <button type="button" className="link link-danger" onClick={() => setAsking(key)}>
                          Revoke<span className="sr-only"> {key.name}</span>
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableFrame>
            <Button variant="secondary" icon={RefreshCcw} onClick={() => setAsking({ replace: true })}>
              Replace all keys
            </Button>
          </>
        )}
      </section>
      <section>
        <div className="section-head">
          <h2>Check an address from code</h2>
          <CopyButton text={SAMPLES[sample]} label="Copy code" />
        </div>
        <Choice
          label="Language"
          hideLabel
          options={[
            { value: "curl", label: "curl" },
            { value: "node", label: "Node.js" },
            { value: "python", label: "Python" },
          ]}
          value={sample}
          onChange={setSample}
        />
        <pre tabIndex={0}>{SAMPLES[sample]}</pre>
        <p className="quiet">
          Up to 60 checks a minute. Add <code>Accept: application/x-ndjson</code> to get each source's answer as it arrives.
        </p>
      </section>
      <Confirm
        open={Boolean(asking)}
        title={asking?.replace ? "Replace all keys?" : `Revoke ${asking?.name || "key"}?`}
        confirmLabel={asking?.replace ? "Replace all keys" : "Revoke key"}
        busy={busy === "confirm"}
        onConfirm={confirm}
        onClose={() => setAsking(null)}
      >
        {asking?.replace
          ? "Every existing key stops working at once and you get one new key. Anything still using an old key will fail until you update it."
          : "Anything using this key stops working at once. This cannot be undone."}
      </Confirm>
    </Page>
  );
}
