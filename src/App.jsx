import { useEffect, useState } from "react";
import Navigation from "./components/Navigation";
import HeroSearch from "./components/HeroSearch";
import DashboardCharts from "./components/DashboardCharts";
import ResultsView from "./components/ResultsView";
import BulkView from "./components/BulkView";
import ApiView from "./components/ApiView";
import AdminView from "./components/AdminView";
import SettingsView from "./components/SettingsView";
import LegalPricingView from "./components/LegalPricingView";
import ThreatFeedView from "./components/ThreatFeedView";
import ExportView from "./components/ExportView";
import PhylocLogo from "./components/PhylocLogo";
import LiquidBackground from "./components/LiquidBackground";
import { Loader2 } from "lucide-react";
import { motion } from "framer-motion";

async function fetchJson(path, options = {}) {
  const response = await fetch(path, options);
  if (!response.ok) {
    const errorBody = await response.text();
    let errorMessage = "Unknown error";
    try {
      const parsed = JSON.parse(errorBody);
      errorMessage = parsed.error || errorBody;
    } catch {
      errorMessage = errorBody;
    }
    throw new Error(errorMessage || response.statusText);
  }
  return response.json();
}

function authHeaders(token) {
  return { Authorization: `Bearer ${token}` };
}

const initialCredentials = { email: "admin@phyloc.io", password: "ChangeMe123!" };

export default function App() {
  const [showSplash, setShowSplash] = useState(true);
  const [token, setToken] = useState(localStorage.getItem("phyloc_token") || "");
  const [session, setSession] = useState(null);
  const [dashboard, setDashboard] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const t = setTimeout(() => setShowSplash(false), 2500);
    return () => clearTimeout(t);
  }, []);
  const [activeView, setActiveView] = useState("dashboard");
  const [lookupEmail, setLookupEmail] = useState("");
  const [lookupResult, setLookupResult] = useState(null);
  const [lookupLoading, setLookupLoading] = useState(false);
  const [toast, setToast] = useState("");
  const [authMode, setAuthMode] = useState("login");
  const [credentials, setCredentials] = useState(initialCredentials);
  const [profileName, setProfileName] = useState("");

  useEffect(() => {
    if (!token) {
      setSession(null);
      setDashboard(null);
      setLoading(false);
      return;
    }

    Promise.all([
      fetchJson("/api/auth/me", { headers: authHeaders(token) }),
      fetchJson("/api/dashboard", { headers: authHeaders(token) }),
    ])
      .then(([sessionResponse, dashboardResponse]) => {
        setSession(sessionResponse);
        setDashboard(dashboardResponse);
        if (dashboardResponse.latestLookup) {
          setLookupResult(dashboardResponse.latestLookup);
        }
        setProfileName(sessionResponse.user.name);
      })
      .catch(() => {
        localStorage.removeItem("phyloc_token");
        setToken("");
        setToast("Session expired. Please sign in again.");
      })
      .finally(() => setLoading(false));
  }, [token]);

  useEffect(() => {
    if (!toast) return undefined;
    const timer = window.setTimeout(() => setToast(""), 3200);
    return () => window.clearTimeout(timer);
  }, [toast]);

  async function handleLogin(event) {
    event.preventDefault();
    setLoading(true);
    try {
      const path = authMode === "login" ? "/api/auth/login" : "/api/auth/register";
      const response = await fetchJson(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(credentials),
      });

      localStorage.setItem("phyloc_token", response.token);
      setToken(response.token);
      setToast(authMode === "login" ? "Signed in." : "Account created.");
    } catch (error) {
      setToast(error.message);
      setLoading(false);
    }
  }

  async function handleAnalyze(e) {
    if (e) e.preventDefault();
    if (!lookupEmail) return;

    setLookupLoading(true);
    setLookupResult(null);
    try {
      const data = await fetchJson(`/api/lookups`, {
        method: "POST",
        headers: {
          ...authHeaders(token),
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ email: lookupEmail })
      });
      setLookupResult(data.lookup);
      setActiveView("results");
      
      // Refresh dashboard background silently
      fetchJson("/api/dashboard", { headers: authHeaders(token) })
        .then(res => setDashboard(res))
        .catch(() => {});
        
    } catch (error) {
      setToast(error.message);
    } finally {
      setLookupLoading(false);
    }
  }

  function onSignOut() {
    localStorage.removeItem("phyloc_token");
    setToken("");
    setSession(null);
    setDashboard(null);
    setToast("Signed out.");
  }

  if (showSplash) {
    return (
      <>
        <LiquidBackground />
        <div style={{
          position: 'fixed', inset: 0, 
          backgroundColor: '#000000',
          display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center',
          zIndex: 9999
        }}>
          <motion.div
            initial={{ opacity: 0, scale: 0.95, y: 10 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            transition={{ duration: 1.2, ease: "easeOut" }}
          >
            <PhylocLogo size={100} showText={true} />
          </motion.div>
        </div>
      </>
    );
  }

  if (loading) {
    return (
      <>
        <LiquidBackground />
        <div className="login-container">
          <PhylocLogo size={64} showText={false} />
        </div>
      </>
    );
  }

  if (!session) {
    return (
      <>
        <LiquidBackground />
        <div className="login-container">
          <PhylocLogo size={48} showText={true} />
          <motion.div 
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            className="glass-panel login-card"
          >
            <form onSubmit={handleLogin} style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
              <div className="form-group">
                <label>Work Email</label>
                <input
                  type="email"
                  className="form-input"
                  value={credentials.email}
                  onChange={(e) => setCredentials({ ...credentials, email: e.target.value })}
                  required
                />
              </div>
              <div className="form-group">
                <label>Password</label>
                <input
                  type="password"
                  className="form-input"
                  value={credentials.password}
                  onChange={(e) => setCredentials({ ...credentials, password: e.target.value })}
                  required
                />
              </div>
              <button type="submit" className="btn-primary" disabled={loading}>
                {authMode === "login" ? "Sign In to Console" : "Create Account"}
              </button>
            </form>
          </motion.div>
          {toast && <div className="toast">{toast}</div>}
        </div>
      </>
    );
  }

  return (
    <>
      <LiquidBackground />
      <div className="app-shell">
        <Navigation 
          profileName={profileName}
          activeView={activeView}
          setActiveView={setActiveView}
          onSignOut={onSignOut}
        />
        
        <main className="page-shell">
          {(activeView === "dashboard" || activeView === "results") && (
            <HeroSearch 
              lookupEmail={lookupEmail} 
              setLookupEmail={setLookupEmail} 
              handleAnalyze={handleAnalyze} 
              lookupLoading={lookupLoading} 
            />
          )}

          {activeView === "dashboard" && (
            <DashboardCharts dashboard={dashboard} />
          )}

          {activeView === "results" && (
            <ResultsView result={lookupResult} />
          )}

          {activeView === "threat-feed" && (
            <ThreatFeedView dashboard={dashboard} />
          )}

          {activeView === "export" && (
            <ExportView dashboard={dashboard} />
          )}

          {activeView === "bulk" && (
            <BulkView dashboard={dashboard} token={token} fetchJson={fetchJson} refreshDashboard={() => {
              fetchJson("/api/dashboard", { headers: authHeaders(token) })
                .then(res => setDashboard(res))
                .catch(() => {});
            }} />
          )}

          {activeView === "api" && (
            <ApiView dashboard={dashboard} token={token} fetchJson={fetchJson} />
          )}

          {activeView === "admin" && (
            <AdminView dashboard={dashboard} />
          )}

          {activeView === "settings" && (
            <SettingsView dashboard={dashboard} token={token} fetchJson={fetchJson} />
          )}

          {(activeView === "legal" || activeView === "pricing") && (
            <LegalPricingView fetchJson={fetchJson} activeView={activeView} />
          )}
        </main>
        
        <footer className="site-footer">
          <div className="footer-column" style={{ alignItems: 'flex-start' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px' }}>
              <PhylocLogo size={24} showText={true} />
            </div>
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: 0, lineHeight: 1.5, maxWidth: '250px' }}>
              Enterprise-grade email threat intelligence for modern security operations.
            </p>
          </div>
          
          <div className="footer-nav">
            <button className="footer-link" onClick={() => setActiveView('dashboard')}>Dashboard</button>
            <button className="footer-link" onClick={() => setActiveView('threat-feed')}>Threat Feed</button>
            <button className="footer-link" onClick={() => setActiveView('pricing')}>Pricing</button>
            <button className="footer-link" onClick={() => setActiveView('legal')}>Legal & Privacy</button>
          </div>
          
          <div className="footer-column" style={{ alignItems: 'flex-end', justifyContent: 'space-between' }}>
            <div className="footer-status">
              <div className="footer-status-dot"></div>
              All Systems Operational
            </div>
            <div style={{ textAlign: 'right' }}>
              <div style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>© 2026 Phyloc Security Labs.</div>
              <div style={{ color: 'var(--text-tertiary)', fontSize: '0.75rem', marginTop: '4px' }}>SOC 2 Type II Compliant</div>
            </div>
          </div>
        </footer>

        {toast && <div className="toast">{toast}</div>}
      </div>
    </>
  );
}
