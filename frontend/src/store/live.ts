import { create } from "zustand";
import type { Alert } from "@/api/types";

export type StreamState = "connecting" | "live" | "reconnecting" | "offline";

export interface Toast {
  id: number;
  alert: Alert;
}

interface LiveState {
  stream: StreamState;
  /** Alerts received over SSE during this session (newest first). */
  feed: Alert[];
  toasts: Toast[];
  unseen: number;
  muted: boolean;
  setStream: (s: StreamState) => void;
  push: (a: Alert) => void;
  dismiss: (id: number) => void;
  markSeen: () => void;
  toggleMute: () => void;
}

let nextId = 1;

export const useLive = create<LiveState>((set) => ({
  stream: "offline",
  feed: [],
  toasts: [],
  unseen: 0,
  muted: false,
  setStream: (stream) => set({ stream }),
  push: (a) =>
    set((s) => ({
      feed: [a, ...s.feed.filter((x) => x.id !== a.id)].slice(0, 200),
      unseen: s.unseen + 1,
      toasts: s.muted ? s.toasts : [{ id: nextId++, alert: a }, ...s.toasts].slice(0, 4),
    })),
  dismiss: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
  markSeen: () => set({ unseen: 0 }),
  toggleMute: () => set((s) => ({ muted: !s.muted })),
}));
