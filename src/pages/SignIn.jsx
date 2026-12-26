import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { request } from "../lib/api";
import { useSession } from "../lib/session";
import { useTitle } from "../lib/hooks";
import { crystalsOfChecks, sampleRecords } from "../lib/crystal";
import ByPhishX from "../components/ByPhishX";
import FacetEdge from "../components/FacetEdge";
import Lattice from "../components/Lattice";
import PhylocLogo from "../components/PhylocLogo";
import { Button, Field } from "../components/ui";

const EMPTY = { email: "", password: "" };
const MIN_PASSWORD = 10;

export default function SignIn() {
  const { signIn } = useSession();
  const [params, setParams] = useSearchParams();
  const register = params.get("mode") === "register";
  const [form, setForm] = useState(EMPTY);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [sources, setSources] = useState([]);
  const [gemSize] = useState(() => Math.min(88, Math.max(48, (window.innerHeight - 470) / 6)));
  const sample = useMemo(() => crystalsOfChecks(sampleRecords(121)), []);
  useTitle(register ? "Create an account" : "Sign in");

  useEffect(() => {
    request("/api/providers")
      .then((answer) => setSources(answer.providers.filter((provider) => ["leakcheck", "xposedornot"].includes(provider.id) && provider.status === "active")))
      .catch(() => {});
  }, []);

  const change = (key) => (event) => {
    setError("");
    setForm({ ...form, [key]: event.target.value });
  };

  const switchMode = () => {
    setError("");
    setForm(EMPTY);
    setParams(register ? {} : { mode: "register" }, { replace: true });
  };

  const onSubmit = async (event) => {
    event.preventDefault();
    if (register && form.password.length < MIN_PASSWORD) {
      setError(`Use at least ${MIN_PASSWORD} characters for the password.`);
      return;
    }
    setBusy(true);
    try {
      await signIn(register ? "register" : "login", { email: form.email.trim(), password: form.password });
    } catch (failure) {
      setError(failure.status === 401 ? "That email and password do not match an account." : failure.message);
      setBusy(false);
    }
  };

  return (
    <main className="door">
      <section className="door-print on-ground">
        <div className="door-words">
          <div className="lockup">
            <PhylocLogo size={44} motion="loop" />
            <ByPhishX />
          </div>
          <h1>Find out if an email address can be trusted</h1>
          <p>
            Phyloc checks the domain, its mail servers, threat and spam lists and every known breach, then scores the address
            from 0 to 100.
          </p>
          {sources.length > 0 && <p className="door-sources">Breach data from {listNames(sources.map((source) => source.name))}</p>}
        </div>
        <Lattice crystals={sample} largest={gemSize} decorative />
        <FacetEdge vertical />
      </section>
      <section className="door-form">
        <form onSubmit={onSubmit} noValidate={false}>
          <h2>{register ? "Create an account" : "Sign in"}</h2>
          <Field label="Email">
            {(props) => <input {...props} className="input" type="email" autoComplete="username" required value={form.email} onChange={change("email")} />}
          </Field>
          <Field label="Password" hint={register ? `At least ${MIN_PASSWORD} characters` : undefined} error={error}>
            {(props) => (
              <input
                {...props}
                className="input"
                type="password"
                autoComplete={register ? "new-password" : "current-password"}
                required
                value={form.password}
                onChange={change("password")}
              />
            )}
          </Field>
          <Button type="submit" busy={busy} className="button-wide">
            {register ? "Create account" : "Sign in"}
          </Button>
          <p className="door-switch">
            {register ? "Already have an account?" : "New to Phyloc?"}{" "}
            <button type="button" className="link" onClick={switchMode}>
              {register ? "Sign in" : "Create an account"}
            </button>
          </p>
        </form>
        <p className="door-foot">
          <Link to="/pricing">Pricing</Link>
          <Link to="/legal">Legal</Link>
        </p>
      </section>
    </main>
  );
}

const listNames = (names) => new Intl.ListFormat("en", { type: "conjunction" }).format(names);
