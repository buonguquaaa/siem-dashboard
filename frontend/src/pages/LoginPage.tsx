import { useEffect, useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { api, errorMessage } from "@/api/client";
import type { User } from "@/api/types";
import { useAuth } from "@/store/auth";
import styles from "./LoginPage.module.css";

const DEMO = [
  { label: "Analyst Tier 1", email: "analyst@siem.local", password: "Analyst@12345" },
  { label: "Quản trị SOC", email: "admin@siem.local", password: "Admin@12345" },
];

export default function LoginPage() {
  const { token, login, notice, clearNotice } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [registrationOpen, setRegistrationOpen] = useState(false);

  useEffect(() => {
    api
      .get<{ registration_open: boolean }>("/auth/options")
      .then((r) => setRegistrationOpen(r.registration_open))
      .catch(() => setRegistrationOpen(false));
  }, []);

  if (token) return <Navigate to={(location.state as { from?: string })?.from ?? "/"} replace />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    clearNotice();
    setBusy(true);
    try {
      const path = mode === "login" ? "/auth/login" : "/auth/register";
      const body = mode === "login" ? { email, password } : { email, username, password };
      const res = await api.post<{ access_token: string; user: User }>(path, body);
      login(res.access_token, res.user);
      navigate((location.state as { from?: string })?.from ?? "/", { replace: true });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className={styles.page}>
      <div className={styles.hero}>
        <img src="/shield.svg" width={44} height={44} alt="" />
        <h1>SIEM Dashboard</h1>
        <p>
          Hệ thống giám sát an ninh: thu thập và chuẩn hóa log, phát hiện tấn công bằng luật tương quan (ngưỡng / chuỗi /
          tổng hợp), gắn mã MITRE ATT&amp;CK và cảnh báo theo thời gian thực cho đội SOC.
        </p>
      </div>
      <form className={`panel ${styles.card}`} onSubmit={submit}>
        <div className={styles.tabs} role="tablist">
          <button type="button" role="tab" aria-selected={mode === "login"} className={mode === "login" ? styles.on : ""} onClick={() => setMode("login")}>
            Đăng nhập
          </button>
          {registrationOpen && (
            <button type="button" role="tab" aria-selected={mode === "register"} className={mode === "register" ? styles.on : ""} onClick={() => setMode("register")}>
              Đăng ký
            </button>
          )}
        </div>
        {notice && <div className={styles.notice}>{notice}</div>}
        <label className="field">
          <span>Email</span>
          <input className="input" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required />
        </label>
        {mode === "register" && (
          <label className="field">
            <span>Tên người dùng</span>
            <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} required minLength={3} pattern="[A-Za-z0-9_.\-]+" />
          </label>
        )}
        <label className="field">
          <span>Mật khẩu</span>
          <input
            className="input"
            type="password"
            autoComplete={mode === "login" ? "current-password" : "new-password"}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            minLength={mode === "register" ? 10 : 1}
          />
          {mode === "register" && <span className="hint">Ít nhất 10 ký tự, gồm 3 trong 4 loại: chữ thường, chữ hoa, số, ký tự đặc biệt.</span>}
        </label>
        {error && <div className="error-text">{error}</div>}
        <button className="btn btn-primary" type="submit" disabled={busy}>
          {busy ? "…" : mode === "login" ? "Đăng nhập" : "Tạo tài khoản analyst"}
        </button>
        {mode === "login" && (
          <div className={styles.demo}>
            <span className="faint">Tài khoản dùng thử</span>
            {DEMO.map((d) => (
              <button
                key={d.email}
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setEmail(d.email);
                  setPassword(d.password);
                }}
              >
                {d.label}
              </button>
            ))}
          </div>
        )}
      </form>
    </div>
  );
}
