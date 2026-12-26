import { useEffect, useState } from "react";
import { useSession } from "../lib/session";
import { describeDevice, formatDay, formatDayTime } from "../lib/format";
import { applyTheme, readTheme } from "../lib/hooks";
import { request } from "../lib/api";
import { Button, Choice, Field } from "../components/ui";
import { Page } from "../components/Shell";

const LOCAL = ["127.0.0.1", "::1", "::ffff:127.0.0.1"];

export default function Settings() {
  return (
    <Page title="Settings">
      <Profile />
      <Password />
      <Appearance />
      <Sessions />
      <Sources />
    </Page>
  );
}

function Row({ title, note, children }) {
  return (
    <section className="setting">
      <div>
        <h2>{title}</h2>
        {note && <p className="quiet">{note}</p>}
      </div>
      <div>{children}</div>
    </section>
  );
}

function Profile() {
  const { user, api, setUser, notify, refresh } = useSession();
  const [name, setName] = useState(user.name);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const save = async (event) => {
    event.preventDefault();
    setBusy(true);
    try {
      const answer = await api("/api/auth/profile", { method: "POST", body: { name } });
      setUser(answer.user);
      setName(answer.user.name);
      notify("Name saved");
      refresh().catch(() => {});
    } catch (failure) {
      setError(failure.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Row title="Profile" note={`Signed in as ${user.email}`}>
      <form onSubmit={save}>
        <Field label="Name" error={error}>
          {(props) => (
            <input
              {...props}
              className="input"
              type="text"
              autoComplete="name"
              required
              value={name}
              onChange={(event) => {
                setName(event.target.value);
                setError("");
              }}
            />
          )}
        </Field>
        <Button type="submit" busy={busy} disabled={!name.trim() || name.trim() === user.name}>
          Save name
        </Button>
      </form>
    </Row>
  );
}

function Password() {
  const { api, notify } = useSession();
  const [form, setForm] = useState({ current: "", next: "" });
  const [error, setError] = useState({});
  const [busy, setBusy] = useState(false);
  const change = (key) => (event) => {
    setForm({ ...form, [key]: event.target.value });
    setError({});
  };
  const save = async (event) => {
    event.preventDefault();
    if (form.next.length < 10) {
      setError({ next: "Use at least 10 characters." });
      return;
    }
    setBusy(true);
    try {
      await api("/api/auth/password", { method: "POST", body: { currentPassword: form.current, nextPassword: form.next } });
      setForm({ current: "", next: "" });
      notify("Password changed");
    } catch (failure) {
      setError({ current: failure.message });
    } finally {
      setBusy(false);
    }
  };
  return (
    <Row title="Password" note="Other devices stay signed in. End their sessions below if you need to.">
      <form onSubmit={save}>
        <Field label="Current password" error={error.current}>
          {(props) => <input {...props} className="input" type="password" autoComplete="current-password" required value={form.current} onChange={change("current")} />}
        </Field>
        <Field label="New password" hint="At least 10 characters" error={error.next}>
          {(props) => <input {...props} className="input" type="password" autoComplete="new-password" required value={form.next} onChange={change("next")} />}
        </Field>
        <Button type="submit" busy={busy} disabled={!form.current || !form.next}>
          Change password
        </Button>
      </form>
    </Row>
  );
}

function Appearance() {
  const [theme, setTheme] = useState(readTheme);
  return (
    <Row title="Appearance" note="Saved in this browser">
      <Choice
        label="Theme"
        hideLabel
        options={[
          { value: "dark", label: "Dark" },
          { value: "light", label: "Light" },
          { value: "system", label: "Match system" },
        ]}
        value={theme}
        onChange={(value) => {
          applyTheme(value);
          setTheme(value);
        }}
      />
    </Row>
  );
}

function Sessions() {
  const { dashboard, api, setDashboard, notify, signOut } = useSession();
  const [busy, setBusy] = useState("");
  const sessions = [...dashboard.sessions].sort((a, b) => Number(b.current) - Number(a.current) || new Date(b.lastSeenAt) - new Date(a.lastSeenAt));
  const end = async (session) => {
    setBusy(session.id);
    try {
      const answer = await api(`/api/sessions/${session.id}`, { method: "DELETE" });
      setDashboard((current) => ({ ...current, sessions: answer.sessions }));
      notify("Session ended");
    } catch (error) {
      notify(error.message, { tone: "error" });
    } finally {
      setBusy("");
    }
  };
  return (
    <Row title="Where you are signed in" note="End any session you do not recognise, then change your password.">
      <ul className="lines">
        {sessions.map((session) => (
          <li key={session.id}>
            <span>
              <strong>{describeDevice(session.userAgent)}</strong>
              <span className="quiet">
                {session.current ? "This browser" : `Last seen ${formatDayTime(session.lastSeenAt)}`}, signed in {formatDay(session.createdAt)}
                {LOCAL.includes(session.ipAddress) ? " on this computer" : ` from ${session.ipAddress}`}
              </span>
            </span>
            {session.current ? (
              <Button variant="quiet" onClick={signOut}>
                Sign out
              </Button>
            ) : (
              <Button variant="quiet" busy={busy === session.id} onClick={() => end(session)}>
                End session
              </Button>
            )}
          </li>
        ))}
      </ul>
    </Row>
  );
}

function Sources() {
  const [sources, setSources] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => {
    request("/api/providers")
      .then((answer) => setSources(answer.providers))
      .catch((failure) => setError(failure.message));
  }, []);
  return (
    <Row title="Sources" note="LeakCheck, XposedOrNot and EmailRep receive the address you check. StopForumSpam receives a fingerprint of it, and the rest see only its domain.">
      {error && <p className="quiet">{error}</p>}
      <ul className="lines">
        {(sources || []).map((source) => (
          <li key={source.id}>
            <span>
              <strong>{source.name}</strong>
              <span className="quiet">
                {source.status === "active"
                  ? "Connected"
                  : "Not connected. It needs a key: set EMAILREP_API_KEY on the server and restart it."}
              </span>
            </span>
          </li>
        ))}
      </ul>
    </Row>
  );
}
