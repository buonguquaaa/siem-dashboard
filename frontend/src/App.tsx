import { lazy, Suspense } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { Layout } from "@/components/Layout";
import { useAuth } from "@/store/auth";
import LoginPage from "@/pages/LoginPage";

const OverviewPage = lazy(() => import("@/pages/OverviewPage"));
const AlertsPage = lazy(() => import("@/pages/AlertsPage"));
const LogsPage = lazy(() => import("@/pages/LogsPage"));
const RulesPage = lazy(() => import("@/pages/RulesPage"));
const ScenariosPage = lazy(() => import("@/pages/ScenariosPage"));

function RequireAuth({ children }: { children: React.ReactNode }) {
  const token = useAuth((s) => s.token);
  const location = useLocation();
  if (!token) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  return <>{children}</>;
}

const Loading = () => <div className="skeleton" style={{ height: 200 }} />;

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        element={
          <RequireAuth>
            <Layout />
          </RequireAuth>
        }
      >
        <Route index element={<Suspense fallback={<Loading />}><OverviewPage /></Suspense>} />
        <Route path="alerts" element={<Suspense fallback={<Loading />}><AlertsPage /></Suspense>} />
        <Route path="logs" element={<Suspense fallback={<Loading />}><LogsPage /></Suspense>} />
        <Route path="rules" element={<Suspense fallback={<Loading />}><RulesPage /></Suspense>} />
        <Route path="scenarios" element={<Suspense fallback={<Loading />}><ScenariosPage /></Suspense>} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
