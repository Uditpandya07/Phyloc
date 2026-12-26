import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { useSession } from "./lib/session";
import Shell from "./components/Shell";
import PublicShell from "./components/PublicShell";
import Toasts from "./components/Toasts";
import PhylocLogo from "./components/PhylocLogo";
import { Button } from "./components/ui";
import SignIn from "./pages/SignIn";
import Overview from "./pages/Overview";
import Lookup from "./pages/Lookup";
import History from "./pages/History";

const Bulk = lazy(() => import("./pages/Bulk"));
const BulkJob = lazy(() => import("./pages/BulkJob"));
const Export = lazy(() => import("./pages/Export"));
const Keys = lazy(() => import("./pages/Keys"));
const Team = lazy(() => import("./pages/Team"));
const Settings = lazy(() => import("./pages/Settings"));
const Pricing = lazy(() => import("./pages/Pricing"));
const Legal = lazy(() => import("./pages/Legal"));
const NotFound = lazy(() => import("./pages/NotFound"));

function Waiting() {
  const { status, load, signOut } = useSession();
  return (
    <div className="splash on-ground">
      <PhylocLogo size={96} showText={false} motion="loop" />
      {status === "unreachable" ? (
        <>
          <h1>Phyloc's server is not answering</h1>
          <p>You are still signed in. Start the server, or check your connection, then try again.</p>
          <div className="actions">
            <Button onClick={load}>Try again</Button>
            <Button variant="quiet" onClick={signOut}>
              Sign out
            </Button>
          </div>
        </>
      ) : (
        <p role="status">Opening your workspace</p>
      )}
    </div>
  );
}

export default function App() {
  const { status } = useSession();
  return (
    <>
      <Suspense fallback={null}>
        <Routes>
          {status === "signed-out" ? (
            <>
              <Route element={<PublicShell />}>
                <Route path="/pricing" element={<Pricing />} />
                <Route path="/legal" element={<Legal />} />
              </Route>
              <Route path="*" element={<SignIn />} />
            </>
          ) : status === "ready" ? (
            <Route element={<Shell />}>
              <Route path="/" element={<Overview />} />
              <Route path="/lookups/:id" element={<Lookup />} />
              <Route path="/history" element={<History />} />
              <Route path="/bulk" element={<Bulk />} />
              <Route path="/bulk/:id" element={<BulkJob />} />
              <Route path="/export" element={<Export />} />
              <Route path="/keys" element={<Keys />} />
              <Route path="/team" element={<Team />} />
              <Route path="/settings" element={<Settings />} />
              <Route path="/pricing" element={<Pricing />} />
              <Route path="/legal" element={<Legal />} />
              <Route path="/lookups" element={<Navigate to="/history" replace />} />
              <Route path="*" element={<NotFound />} />
            </Route>
          ) : (
            <Route path="*" element={<Waiting />} />
          )}
        </Routes>
      </Suspense>
      <Toasts />
    </>
  );
}
