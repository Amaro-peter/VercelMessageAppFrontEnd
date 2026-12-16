import { useState } from 'react';

// Prototype app without login: the visitor picks which demo user they are.
export interface SessionUser {
  username: string;
}

const STORAGE_KEY = 'user';

const readStoredUser = (): SessionUser | null => {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    return saved ? JSON.parse(saved) as SessionUser : null;
  } catch {
    localStorage.removeItem(STORAGE_KEY);
    return null;
  }
};

const useSession = () => {
  const [user, setUser] = useState<SessionUser | null>(readStoredUser);

  const selectUser = (username: string) => {
    const selected = { username };
    localStorage.setItem(STORAGE_KEY, JSON.stringify(selected));
    setUser(selected);
  };

  const logout = () => {
    localStorage.removeItem(STORAGE_KEY);
    setUser(null);
  };

  return { user, selectUser, logout };
};

export default useSession;
