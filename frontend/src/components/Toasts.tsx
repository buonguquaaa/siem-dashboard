import { useEffect, useRef } from "react";
import { useNavigate } from "react-router-dom";
import { useLive } from "@/store/live";
import { SEVERITY_COLOR } from "@/utils/format";
import { SeverityBadge } from "./Badges";
import styles from "./Toasts.module.css";

function ToastTimer({ onClose }: { onClose: () => void }) {
  const ref = useRef(onClose);
  ref.current = onClose;
  useEffect(() => {
    const t = setTimeout(() => ref.current(), 8000);
    return () => clearTimeout(t);
  }, []);
  return null;
}

/** Pop-up notifications for alerts arriving over SSE. */
export function Toasts() {
  const toasts = useLive((s) => s.toasts);
  const dismiss = useLive((s) => s.dismiss);
  const navigate = useNavigate();
  return (
    <div className={styles.stack} aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={styles.toast} style={{ borderLeftColor: SEVERITY_COLOR[t.alert.severity] }}>
          <ToastTimer onClose={() => dismiss(t.id)} />
          <div className="row" style={{ justifyContent: "space-between" }}>
            <SeverityBadge severity={t.alert.severity} />
            <button className="btn btn-ghost btn-sm" onClick={() => dismiss(t.id)} aria-label="Tắt thông báo">
              ✕
            </button>
          </div>
          <button
            className={styles.body}
            onClick={() => {
              dismiss(t.id);
              navigate(`/alerts?id=${t.alert.id}`);
            }}
          >
            <strong>{t.alert.rule_name}</strong>
            <span className="mono faint">{t.alert.group_value}</span>
          </button>
        </div>
      ))}
    </div>
  );
}
