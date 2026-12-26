// Stores the logged-in user and token, shared by every component (React Context).
import { createContext, useContext, useState } from "react";
import { authApi } from "../services/api.js";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    const saved = localStorage.getItem("cs_user");
    return saved ? JSON.parse(saved) : null;
  });

  async function login(username, password, demoIp) {
    const { data } = await authApi.login(username, password, demoIp);
    localStorage.setItem("cs_token", data.access_token);
    localStorage.setItem("cs_user", JSON.stringify(data.user));
    setUser(data.user);
    return data.user;
  }

  // JWT is stateless: logging out = forgetting the token on this browser
  function logout() {
    localStorage.removeItem("cs_token");
    localStorage.removeItem("cs_user");
    setUser(null);
  }

  const isAdmin = user?.role?.name === "admin";

  return (
    <AuthContext.Provider value={{ user, isAdmin, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
