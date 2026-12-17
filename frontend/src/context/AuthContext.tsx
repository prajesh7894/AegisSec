import React, { createContext, useContext, useState, useEffect, useCallback } from "react";
import { clearTokens, fetchCurrentUser, logoutUser, saveTokens } from "../api/client";
import type { UserProfile } from "../types/api";

interface AuthContextType {
  token: string | null;
  login: (accessToken: string, refreshToken?: string | null) => void;
  logout: () => Promise<void>;
  refreshProfile: () => Promise<void>;
  isAuthenticated: boolean;
  user: UserProfile | null;
}

const AuthContext = createContext<AuthContextType | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [token, setToken] = useState<string | null>(localStorage.getItem("aegis_access_token"));
  const [user, setUser] = useState<UserProfile | null>(null);

  const refreshProfile = useCallback(async () => {
    if (!localStorage.getItem("aegis_access_token")) {
      setUser(null);
      return;
    }
    try {
      const profile = await fetchCurrentUser();
      setUser(profile);
    } catch {
      setUser(null);
    }
  }, []);

  useEffect(() => {
    if (!token) {
      setUser(null);
      return;
    }
    refreshProfile();
  }, [token, refreshProfile]);

  const login = (accessToken: string, refreshToken?: string | null) => {
    saveTokens(accessToken, refreshToken);
    setToken(accessToken);
  };

  const logout = async () => {
    await logoutUser();
    clearTokens();
    setToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ token, login, logout, refreshProfile, isAuthenticated: !!token, user }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
}
