import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

import { getApi, postApi } from "./api";
import {
  getAccessToken,
  getSelectedApplicationId,
  setAuthSession,
  setSelectedApplicationId,
} from "./auth-session";

export interface AuthUser {
  id: string;
  email: string;
  created_at: string;
}

export interface UserApplication {
  id: string;
  name: string;
  repository_url: string | null;
  created_at: string;
}

interface LoginResponse {
  access_token: string;
  token_type: "bearer";
  expires_in: number;
  user: AuthUser;
}

interface AuthContextValue {
  token: string | null;
  user: AuthUser | null;
  applications: UserApplication[];
  selectedApplication: UserApplication | null;
  selectedApplicationId: string | null;
  loading: boolean;
  error: string | null;
  scopeVersion: number;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, password: string) => Promise<void>;
  logout: () => void;
  selectApplication: (applicationId: string) => void;
  createApplication: (name: string, repositoryUrl?: string) => Promise<UserApplication>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [applications, setApplications] = useState<UserApplication[]>([]);
  const [selectedApplicationId, setApplicationId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [scopeVersion, setScopeVersion] = useState(0);

  const loadAccount = useCallback(
    async (currentToken: string, preferredApplicationId: string | null) => {
      try {
        const [currentUser, currentApplications] = await Promise.all([
          getApi<AuthUser>("/auth/me"),
          getApi<UserApplication[]>("/applications"),
        ]);
        const selected =
          currentApplications.find((item) => item.id === preferredApplicationId) ??
          currentApplications[0] ??
          null;
        setToken(currentToken);
        setUser(currentUser);
        setApplications(currentApplications);
        setApplicationId(selected?.id ?? null);
        setSelectedApplicationId(selected?.id ?? null);
        setError(null);
      } catch (cause) {
        setAuthSession(null, null);
        setToken(null);
        setUser(null);
        setApplications([]);
        setApplicationId(null);
        setError(cause instanceof Error ? cause.message : "Could not load the account");
      } finally {
        setLoading(false);
        setScopeVersion((value) => value + 1);
      }
    },
    [],
  );

  useEffect(() => {
    const savedToken = getAccessToken();
    if (!savedToken) {
      setLoading(false);
      return;
    }
    void loadAccount(savedToken, getSelectedApplicationId());
  }, [loadAccount]);

  const logout = useCallback(() => {
    setAuthSession(null, null);
    setToken(null);
    setUser(null);
    setApplications([]);
    setApplicationId(null);
    setError(null);
    setLoading(false);
    setScopeVersion((value) => value + 1);
  }, []);

  useEffect(() => {
    const expireSession = () => logout();
    window.addEventListener("securegate:auth-expired", expireSession);
    return () => window.removeEventListener("securegate:auth-expired", expireSession);
  }, [logout]);

  const login = useCallback(
    async (email: string, password: string) => {
      const result = await postApi<LoginResponse, { email: string; password: string }>(
        "/auth/login",
        { email, password },
      );
      setAuthSession(result.access_token, null);
      setLoading(true);
      await loadAccount(result.access_token, null);
    },
    [loadAccount],
  );

  const register = useCallback(
    async (email: string, password: string) => {
      await postApi<AuthUser, { email: string; password: string }>("/auth/register", {
        email,
        password,
      });
      await login(email, password);
    },
    [login],
  );

  const selectApplication = useCallback(
    (applicationId: string) => {
      if (!applications.some((application) => application.id === applicationId)) return;
      setSelectedApplicationId(applicationId);
      setApplicationId(applicationId);
      setScopeVersion((value) => value + 1);
    },
    [applications],
  );

  const createApplication = useCallback(
    async (name: string, repositoryUrl?: string) => {
      const application = await postApi<UserApplication, { name: string; repository_url?: string }>(
        "/applications",
        { name, ...(repositoryUrl ? { repository_url: repositoryUrl } : {}) },
      );
      const updatedApplications = [...applications, application];
      setApplications(updatedApplications);
      setApplicationId(application.id);
      setSelectedApplicationId(application.id);
      setScopeVersion((value) => value + 1);
      return application;
    },
    [applications],
  );

  const selectedApplication =
    applications.find((item) => item.id === selectedApplicationId) ?? null;
  const contextValue = useMemo<AuthContextValue>(
    () => ({
      token,
      user,
      applications,
      selectedApplication,
      selectedApplicationId,
      loading,
      error,
      scopeVersion,
      login,
      register,
      logout,
      selectApplication,
      createApplication,
    }),
    [
      token,
      user,
      applications,
      selectedApplication,
      selectedApplicationId,
      loading,
      error,
      scopeVersion,
      login,
      register,
      logout,
      selectApplication,
      createApplication,
    ],
  );

  return <AuthContext.Provider value={contextValue}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used within AuthProvider");
  return context;
}
