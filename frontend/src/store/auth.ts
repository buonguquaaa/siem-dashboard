import { create } from "zustand";
import { persist } from "zustand/middleware";
import type { User } from "@/api/types";

interface AuthState {
  token: string | null;
  user: User | null;
  notice: string | null;
  login: (token: string, user: User) => void;
  logout: (notice?: string) => void;
  clearNotice: () => void;
}

/** JWT lives in sessionStorage (cleared when the tab closes) rather than localStorage. */
export const useAuth = create<AuthState>()(
  persist(
    (set) => ({
      token: null,
      user: null,
      notice: null,
      login: (token, user) => set({ token, user, notice: null }),
      logout: (notice) => set({ token: null, user: null, notice: notice ?? null }),
      clearNotice: () => set({ notice: null }),
    }),
    {
      name: "siem-auth",
      storage: {
        getItem: (k) => {
          try {
            const v = sessionStorage.getItem(k);
            return v ? JSON.parse(v) : null;
          } catch {
            return null;
          }
        },
        setItem: (k, v) => {
          try {
            sessionStorage.setItem(k, JSON.stringify(v));
          } catch {
            /* storage unavailable */
          }
        },
        removeItem: (k) => {
          try {
            sessionStorage.removeItem(k);
          } catch {
            /* ignore */
          }
        },
      },
      partialize: (s) => ({ token: s.token, user: s.user }) as AuthState,
    },
  ),
);
