import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { api } from "@/api/client";
import type { PipelineStatus } from "@/api/types";
import { useAlertStream } from "@/hooks/useAlertStream";
import { useAuth } from "@/store/auth";
import { useLive } from "@/store/live";
import { fmtNumber } from "@/utils/format";
import { Toasts } from "./Toasts";
import styles from "./Layout.module.css";

const NAV = [
  { to: "/", label: "Tổng quan", icon: "▦" },
  { to: "/alerts", label: "Cảnh báo & Xử lý", icon: "⚠" },
  { to: "/logs", label: "Tra cứu log", icon: "☰" },
  { to: "/rules", label: "Luật tương quan", icon: "⚙" },
  { to: "/scenarios", label: "Mô phỏng tấn công", icon: "▶" },
];

const STREAM_LABEL = { live: "Trực tiếp", connecting: "Đang kết nối", reconnecting: "Đang kết nối lại", offline: "Mất kết nối" };

export function Layout() {
  useAlertStream();
  const user = useAuth((s) => s.user);
  const logout = useAuth((s) => s.logout);
  const stream = useLive((s) => s.stream);
  const unseen = useLive((s) => s.unseen);
  const muted = useLive((s) => s.muted);
  const toggleMute = useLive((s) => s.toggleMute);
  const [menuOpen, setMenuOpen] = useState(false);
  const location = useLocation();

  const pipeline = useQuery({
    queryKey: ["pipeline"],
    queryFn: () => api.get<PipelineStatus>("/pipeline/status"),
    refetchInterval: 10_000,
  });

  return (
    <div className={styles.shell}>
      <aside className={`${styles.sidebar} ${menuOpen ? styles.open : ""}`}>
        <div className={styles.brand}>
          <img src="/shield.svg" alt="" width={26} height={26} />
          <div>
            <strong>SIEM</strong>
            <span>Bảng điều khiển SOC</span>
          </div>
        </div>
        <nav className={styles.nav} onClick={() => setMenuOpen(false)}>
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.to === "/"} className={({ isActive }) => (isActive ? styles.active : "")}>
              <span className={styles.icon}>{n.icon}</span>
              {n.label}
              {n.to === "/alerts" && unseen > 0 && location.pathname !== "/alerts" && <span className={styles.count}>{unseen}</span>}
            </NavLink>
          ))}
        </nav>
        <div className={styles.pipeline}>
          <div className={styles.pipeTitle}>Trạng thái hệ thống</div>
          <div className={styles.pipeRow}>
            <span className={`${styles.dot} ${styles[stream]}`} /> Luồng cảnh báo <b>{STREAM_LABEL[stream]}</b>
          </div>
          <div className={styles.pipeRow}>
            <span className={`${styles.dot} ${pipeline.data?.worker_online ? styles.live : styles.offline}`} /> Bộ tương quan{" "}
            <b>{pipeline.data ? (pipeline.data.worker_online ? "Hoạt động" : "Ngừng") : "…"}</b>
          </div>
          {pipeline.data && (
            <div className={styles.pipeStats}>
              <span title="Số sự kiện trong hàng đợi Redis Stream">hàng đợi {fmtNumber(pipeline.data.log_stream.length)}</span>
              <span title="Số sự kiện chưa được xử lý (lag)">chưa xử lý {fmtNumber(pipeline.data.log_stream.lag ?? 0)}</span>
              <span title="Sự kiện lỗi không xử lý được (dead-letter queue)">lỗi {fmtNumber(pipeline.data.dlq.length)}</span>
            </div>
          )}
        </div>
        <div className={styles.user}>
          <div className={styles.avatar}>{user?.username.slice(0, 2).toUpperCase()}</div>
          <div className={styles.userInfo}>
            <strong className="truncate">{user?.username}</strong>
            <span>{user?.role === "admin" ? "Quản trị viên" : "Analyst"}</span>
          </div>
          <button className="btn btn-ghost btn-sm" onClick={toggleMute} title={muted ? "Bật thông báo bật lên" : "Tắt thông báo bật lên"}>
            {muted ? "🔕" : "🔔"}
          </button>
          <button className="btn btn-ghost btn-sm" onClick={() => logout()} title="Đăng xuất">
            ⎋
          </button>
        </div>
      </aside>
      <div className={styles.mainCol}>
        <header className={styles.mobileBar}>
          <button className="btn btn-ghost" onClick={() => setMenuOpen((o) => !o)} aria-label="Mở menu">
            ☰
          </button>
          <strong>SIEM · SOC</strong>
          <span className={`${styles.dot} ${styles[stream]}`} />
        </header>
        <main className={styles.main}>
          <Outlet />
        </main>
      </div>
      {menuOpen && <div className={styles.scrim} onClick={() => setMenuOpen(false)} />}
      <Toasts />
    </div>
  );
}

export function PageHeader({ title, subtitle, children }: { title: string; subtitle?: string; children?: React.ReactNode }) {
  return (
    <div className={styles.pageHeader}>
      <div>
        <h1>{title}</h1>
        {subtitle && <p>{subtitle}</p>}
      </div>
      <div className="row">{children}</div>
    </div>
  );
}
