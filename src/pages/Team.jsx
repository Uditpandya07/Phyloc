import { useMemo, useState } from "react";
import { useSession } from "../lib/session";
import { formatDay, formatDayTime, plural } from "../lib/format";
import { Button, Empty, Field, TableFrame } from "../components/ui";
import { Page } from "../components/Shell";

const STEP = 40;
const sentence = (code) => code.charAt(0).toUpperCase() + code.slice(1).replaceAll("_", " ").replace("api", "API");

export default function Team() {
  const { dashboard, user } = useSession();
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(STEP);
  const logs = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return dashboard.auditLogs.filter((log) => !needle || `${sentence(log.action)} ${log.description}`.toLowerCase().includes(needle));
  }, [dashboard.auditLogs, query]);
  const admin = user.role === "admin";

  return (
    <Page title="Team and audit" intro="Who has access, and what was done from your account">
      <section>
        <h2>{admin ? plural(dashboard.team.length, "account") : "Your account"}</h2>
        <TableFrame label="Accounts">
          <table>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Email</th>
                <th scope="col">Role</th>
                <th scope="col">Plan</th>
                <th scope="col">Joined</th>
              </tr>
            </thead>
            <tbody>
              {dashboard.team.map((member) => (
                <tr key={member.id}>
                  <td>
                    {member.name}
                    {member.id === user.id && <span className="quiet"> (you)</span>}
                  </td>
                  <td>{member.email}</td>
                  <td className="capital">{member.role}</td>
                  <td className="capital">{member.plan}</td>
                  <td className="nowrap">{formatDay(member.createdAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableFrame>
        {!admin && <p className="quiet">Only an admin can see the other accounts.</p>}
      </section>
      <section>
        <div className="section-head">
          <h2>Audit log</h2>
          <Field label="Find in the log">
            {(props) => <input {...props} className="input" type="search" value={query} onChange={(event) => setQuery(event.target.value)} />}
          </Field>
        </div>
        {logs.length === 0 ? (
          <Empty title="Nothing in the log matches">Try another word.</Empty>
        ) : (
          <>
            <TableFrame label="Audit log">
              <table>
                <thead>
                  <tr>
                    <th scope="col">When</th>
                    <th scope="col">Action</th>
                    <th scope="col">Details</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.slice(0, limit).map((log) => (
                    <tr key={log.id}>
                      <td className="nowrap">{formatDayTime(log.createdAt)}</td>
                      <td className="nowrap">{sentence(log.action)}</td>
                      <td>{log.description}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableFrame>
            {logs.length > limit && (
              <Button variant="secondary" onClick={() => setLimit(limit + STEP)}>
                Show {Math.min(STEP, logs.length - limit)} more
              </Button>
            )}
          </>
        )}
      </section>
    </Page>
  );
}
