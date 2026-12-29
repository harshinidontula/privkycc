import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./context/AuthContext";
import ProtectedRoute from "./components/ProtectedRoute";
import { ROLES, getDashboardPath } from "./lib/roles";
import LandingPage from "./pages/LandingPage";
import LoginPage from "./pages/LoginPage";
import RegisterPage from "./pages/RegisterPage";
import UserDashboard from "./pages/UserDashboard";
import IssuerDashboard from "./pages/IssuerDashboard";
import CredentialDetailPage from "./pages/CredentialDetailPage";
import BankDashboard from "./pages/BankDashboard";

function DashboardRedirect() {
  const { user, isAuthenticated, loading } = useAuth();
  if (loading) return null;
  if (!isAuthenticated || !user) return <Navigate to="/login" replace />;
  return <Navigate to={getDashboardPath(user.role)} replace />;
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/dashboard" element={<DashboardRedirect />} />

          <Route
            path="/dashboard/user"
            element={
              <ProtectedRoute allowedRoles={[ROLES.USER]}>
                <UserDashboard />
              </ProtectedRoute>
            }
          />
          <Route
            path="/dashboard/issuer"
            element={
              <ProtectedRoute allowedRoles={[ROLES.IDENTITY_ISSUER]}>
                <IssuerDashboard />
              </ProtectedRoute>
            }
          />
          <Route
            path="/dashboard/issuer/credentials/:credentialId"
            element={
              <ProtectedRoute allowedRoles={[ROLES.IDENTITY_ISSUER]}>
                <CredentialDetailPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/dashboard/bank"
            element={
              <ProtectedRoute allowedRoles={[ROLES.BANK]}>
                <BankDashboard />
              </ProtectedRoute>
            }
          />

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
