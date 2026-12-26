import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { request, streamLookup, tokenStore } from "./api";
import { verdictByName } from "./verdict";

const SessionContext = createContext(null);
export const useSession = () => useContext(SessionContext);

const POLL_MS = 1200;

export function SessionProvider({ children }) {
  const [token, setToken] = useState(tokenStore.get);
  const [status, setStatus] = useState(token ? "loading" : "signed-out");
  const [user, setUser] = useState(null);
  const [dashboard, setDashboard] = useState(null);
  const [scan, setScan] = useState(null);
  const [toasts, setToasts] = useState([]);
  const toastId = useRef(0);
  const tokenRef = useRef(token);

  const dismiss = useCallback((id) => setToasts((list) => list.filter((toast) => toast.id !== id)), []);
  const notify = useCallback((message, options = {}) => {
    toastId.current += 1;
    const id = toastId.current;
    setToasts((list) => [...list.slice(-2), { id, message, tone: "info", ...options }]);
  }, []);

  const forget = useCallback(() => {
    tokenStore.clear();
    tokenRef.current = "";
    setToken("");
    setUser(null);
    setDashboard(null);
    setScan(null);
    setStatus("signed-out");
  }, []);

  // Every signed-in call goes through here, so an expired session is handled in one place.
  const guard = useCallback(
    async (work) => {
      const usedToken = tokenRef.current;
      try {
        return await work(usedToken);
      } catch (error) {
        if (error.status === 401 && usedToken && usedToken === tokenRef.current) {
          forget();
          notify("Your session ended. Sign in again.");
        }
        throw error;
      }
    },
    [forget, notify],
  );
  const api = useCallback((path, options) => guard((used) => request(path, { ...options, token: used })), [guard]);

  const refresh = useCallback(async () => {
    const [me, data] = await Promise.all([api("/api/auth/me"), api("/api/dashboard")]);
    setUser(me.user);
    setDashboard(data);
    setStatus("ready");
  }, [api]);

  const load = useCallback(() => {
    setStatus("loading");
    // Only a 401 signs you out. A server that is down keeps your session and offers a retry.
    refresh().catch((error) => {
      if (error.status !== 401) setStatus("unreachable");
    });
  }, [refresh]);

  useEffect(() => {
    if (token) load();
  }, [token, load]);

  const signIn = useCallback(async (mode, credentials) => {
    const response = await request(`/api/auth/${mode === "register" ? "register" : "login"}`, {
      method: "POST",
      body: credentials,
    });
    tokenStore.set(response.token);
    tokenRef.current = response.token;
    setStatus("loading");
    setToken(response.token);
  }, []);

  const signOut = useCallback(() => {
    // End the session on the server too. The browser forgets it either way.
    request("/api/auth/logout", { method: "POST", token: tokenRef.current }).catch(() => {});
    forget();
  }, [forget]);

  const startCheck = useCallback(
    async (email, { fresh = false } = {}) => {
      const key = Date.now();
      const update = (change) => setScan((current) => (current?.key === key ? { ...current, ...change(current) } : current));
      setScan({ key, email, components: {}, status: "running", startedAt: key, lookup: null, error: null });
      try {
        const lookup = await guard((used) =>
          streamLookup({
            email,
            fresh,
            token: used,
            onSource: (component) =>
              update((current) => ({ components: { ...current.components, [component.id]: component } })),
          }),
        );
        update(() => ({ status: "done", lookup }));
        refresh().catch(() => {});
        if (!window.location.pathname.startsWith("/lookups/")) {
          notify(`${lookup.email} scored ${lookup.trustScore}, ${verdictByName(lookup.verdict).label.toLowerCase()}`, {
            action: { label: "Open report", to: `/lookups/${lookup.id}` },
          });
        }
      } catch (error) {
        update(() => ({ status: "failed", error: error.message }));
      }
    },
    [guard, notify, refresh],
  );

  // Follow running bulk jobs from any page, and say so when one ends.
  const runningIds = (dashboard?.bulkJobs || []).filter((job) => job.status === "processing").map((job) => job.id).join(",");
  useEffect(() => {
    if (!runningIds) return undefined;
    let stopped = false;
    const timer = window.setInterval(async () => {
      try {
        const answers = await Promise.all(runningIds.split(",").map((id) => api(`/api/bulk-jobs/${id}`)));
        if (stopped) return;
        const fresh = new Map(answers.map(({ job }) => [job.id, job]));
        setDashboard((current) =>
          current ? { ...current, bulkJobs: current.bulkJobs.map((job) => fresh.get(job.id) || job) } : current,
        );
        answers
          .filter(({ job }) => job.status !== "processing")
          .forEach(({ job }) => {
            notify(job.status === "completed" ? `Bulk check finished: ${job.summary}` : job.summary, {
              tone: job.status === "completed" ? "info" : "error",
              action: { label: "See results", to: `/bulk/${job.id}` },
            });
          });
      } catch {
        // A missed poll is harmless: the next one catches up.
      }
    }, POLL_MS);
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, [runningIds, api, notify]);

  const value = useMemo(
    () => ({ status, user, dashboard, scan, toasts, api, refresh, load, signIn, signOut, forget, startCheck, notify, dismiss, setDashboard, setUser }),
    [status, user, dashboard, scan, toasts, api, refresh, load, signIn, signOut, forget, startCheck, notify, dismiss],
  );
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}
