import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "@/api/client";
import type { Alert } from "@/api/types";
import { useAuth } from "@/store/auth";
import { useLive } from "@/store/live";

/**
 * Subscribes to GET /api/v1/stream/alerts (Server-Sent Events).
 * EventSource cannot send Authorization headers, so we first exchange the JWT
 * for a 60-second single-purpose "stream ticket". On disconnect we fetch a new
 * ticket and resume from the last stream ID (no missed alerts).
 */
export function useAlertStream() {
  const token = useAuth((s) => s.token);
  const qc = useQueryClient();

  useEffect(() => {
    if (!token) return;
    const { setStream, push } = useLive.getState();
    let es: EventSource | null = null;
    let lastId: string | null = null;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let attempts = 0;
    let closed = false;

    const invalidate = () => {
      qc.invalidateQueries({ queryKey: ["alerts"] });
      qc.invalidateQueries({ queryKey: ["dashboard"] });
    };

    const connect = async () => {
      setStream(attempts ? "reconnecting" : "connecting");
      try {
        const { ticket } = await api.post<{ ticket: string }>("/stream/ticket");
        if (closed) return;
        const params = new URLSearchParams({ ticket });
        if (lastId) params.set("last_id", lastId);
        es = new EventSource(`/api/v1/stream/alerts?${params}`);
        es.addEventListener("hello", () => {
          attempts = 0;
          setStream("live");
        });
        es.addEventListener("alert.created", (ev) => {
          const msg = ev as MessageEvent<string>;
          lastId = msg.lastEventId || lastId;
          push(JSON.parse(msg.data) as Alert);
          invalidate();
        });
        es.addEventListener("alert.updated", (ev) => {
          const msg = ev as MessageEvent<string>;
          lastId = msg.lastEventId || lastId;
          const a = JSON.parse(msg.data) as Alert;
          qc.setQueryData(["alert", a.id], (old: Alert | undefined) => (old ? { ...old, ...a } : old));
          invalidate();
        });
        es.onerror = () => {
          es?.close();
          schedule();
        };
      } catch {
        schedule();
      }
    };

    const schedule = () => {
      if (closed) return;
      attempts += 1;
      setStream("reconnecting");
      retry = setTimeout(connect, Math.min(30_000, 1000 * 2 ** Math.min(attempts, 5)));
    };

    connect();
    return () => {
      closed = true;
      clearTimeout(retry);
      es?.close();
      setStream("offline");
    };
  }, [token, qc]);
}
