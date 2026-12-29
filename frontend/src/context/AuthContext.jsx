import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { ApiError, authApi, getStoredToken, setStoredToken } from "../lib/api";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [token, setToken] = useState(() => getStoredToken());
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(Boolean(getStoredToken()));

  useEffect(() => {
    let active = true;
    const stored = getStoredToken();
    if (!stored) {
      setLoading(false);
      return undefined;
    }

    authApi
      .me(stored)
      .then((profile) => {
        if (!active) return;
        setUser(profile);
        setToken(stored);
      })
      .catch((err) => {
        if (!active) return;
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          setStoredToken(null);
          setToken(null);
          setUser(null);
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, []);

  const persistSession = useCallback((authResponse) => {
    setStoredToken(authResponse.access_token);
    setToken(authResponse.access_token);
    setUser(authResponse.user);
    return authResponse.user;
  }, []);

  const login = useCallback(
    async (credentials) => {
      const response = await authApi.login(credentials);
      return persistSession(response);
    },
    [persistSession]
  );

  const register = useCallback(
    async (payload) => {
      const response = await authApi.register(payload);
      return persistSession(response);
    },
    [persistSession]
  );

  const logout = useCallback(async () => {
    const current = getStoredToken();
    if (current) {
      try {
        await authApi.logout();
      } catch {
        // Proceed with local sign-out even if the server cannot be reached.
      }
    }
    setStoredToken(null);
    setToken(null);
    setUser(null);
  }, []);

  const value = useMemo(
    () => ({
      user,
      token,
      loading,
      isAuthenticated: Boolean(user && token),
      login,
      register,
      logout,
    }),
    [user, token, loading, login, register, logout]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside an AuthProvider.");
  }
  return ctx;
}
