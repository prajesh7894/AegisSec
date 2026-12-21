import React, { useEffect, useState } from "react";
import { useAuth } from "../context/AuthContext";
import { useTheme } from "../context/ThemeContext";
import { loginUser, registerUser, wakeBackend } from "../api/client";
import { PasswordChecklist, isPasswordStrong } from "../components/PasswordChecklist";
import { BrandLogo } from "../components/BrandLogo";
import {
  Lock,
  Mail,
  User,
  ArrowRight,
  Eye,
  EyeOff,
  Moon,
  Sun,
  Activity,
  Globe,
  FileCheck2,
  Shield,
  CheckCircle2,
  AlertCircle,
  Sparkles,
} from "lucide-react";

const CAPABILITIES = [
  {
    icon: Activity,
    title: "36-Port & Service Banner Probing",
    desc: "Concurrent TCP scans with SSH, MySQL, FTP, Redis & NIST NVD CVE matching.",
  },
  {
    icon: Globe,
    title: "TLS, DNS, RDAP & Subdomain Intel",
    desc: "Live TLSv1.3/SAN/SHA-256 audits, SPF/DMARC, RDAP expiry, and CT log discovery.",
  },
  {
    icon: FileCheck2,
    title: "OWASP Readiness & Stack-Aware Fixes",
    desc: "5-axis posture radar, persistent triage, and copy-paste Vercel/Nginx/Apache fixes.",
  },
  {
    icon: Shield,
    title: "Hardened Auth & Governance",
    desc: "Bcrypt passwords, JWT refresh rotation, brute-force lockout, and audit logs.",
  },
];

const PIPELINE_BADGES = ["36 TCP Ports", "TLS 1.3", "NIST NVD CVE", "OWASP Top 10"];

export function Auth() {
  const { login } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [isLogin, setIsLogin] = useState(true);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [slowWarmupNotice, setSlowWarmupNotice] = useState(false);
  const [engineStatus, setEngineStatus] = useState<"waking" | "ready" | "offline">("waking");

  useEffect(() => {
    let active = true;
    wakeBackend().then((ok) => {
      if (active) setEngineStatus(ok ? "ready" : "offline");
    });
    return () => {
      active = false;
    };
  }, []);

  const switchMode = (loginMode: boolean) => {
    setIsLogin(loginMode);
    setError("");
    setConfirmPassword("");
  };

  const passwordsMatch = !confirmPassword || password === confirmPassword;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");

    if (!isLogin) {
      if (!isPasswordStrong(password)) {
        setError("Please satisfy all password security requirements below.");
        return;
      }
      if (password !== confirmPassword) {
        setError("Passwords do not match.");
        return;
      }
    }

    setLoading(true);
    setSlowWarmupNotice(false);
    const warmupTimer = window.setTimeout(() => setSlowWarmupNotice(true), 3200);
    try {
      if (!isLogin) {
        await registerUser(email.trim(), fullName.trim(), password);
      }
      const tokens = await loginUser(email.trim(), password);
      login(tokens.access_token, tokens.refresh_token);
    } catch (err: any) {
      setError(err?.message || "Unable to connect to authentication server");
    } finally {
      window.clearTimeout(warmupTimer);
      setSlowWarmupNotice(false);
      setLoading(false);
    }
  };

  const handleDemoLogin = async () => {
    const demoEmail = "demo@aegissec.com";
    const demoPass = "DemoPass123!";
    setIsLogin(true);
    setEmail(demoEmail);
    setPassword(demoPass);
    setError("");
    setLoading(true);
    setSlowWarmupNotice(false);
    const warmupTimer = window.setTimeout(() => setSlowWarmupNotice(true), 3200);
    try {
      const tokens = await loginUser(demoEmail, demoPass);
      login(tokens.access_token, tokens.refresh_token);
    } catch (err: any) {
      setError(err?.message || "Demo workspace login failed. Cloud backend may still be starting up.");
    } finally {
      window.clearTimeout(warmupTimer);
      setSlowWarmupNotice(false);
      setLoading(false);
    }
  };

  return (
    <div className="relative min-h-screen supports-[min-height:100dvh]:min-h-dvh bg-[#f7f8fa] dark:bg-[#070709] flex flex-col lg:grid lg:grid-cols-[1.08fr_1fr]">
      {/* Left Enterprise Showcase Panel */}
      <div className="hidden lg:flex flex-col justify-between bg-[#09090d] text-zinc-100 p-12 border-r border-zinc-800/80 relative overflow-hidden">
        <div
          className="pointer-events-none absolute inset-0 opacity-45"
          style={{
            backgroundImage:
              "radial-gradient(at 18% 18%, rgba(2, 132, 199, 0.35) 0px, transparent 52%), radial-gradient(at 88% 82%, rgba(16, 185, 129, 0.22) 0px, transparent 48%)",
          }}
        />
        <div
          className="pointer-events-none absolute inset-0 opacity-[0.06]"
          style={{
            backgroundImage:
              "linear-gradient(to right, #ffffff 1px, transparent 1px), linear-gradient(to bottom, #ffffff 1px, transparent 1px)",
            backgroundSize: "36px 36px",
          }}
        />

        <div className="relative z-10 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <BrandLogo size="lg" />
            <div>
              <div className="flex items-center gap-2">
                <span className="text-base font-semibold tracking-tight text-white">AegisSec</span>
                <span className="rounded-md border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-sky-300">
                  Enterprise v2.0
                </span>
              </div>
              <p className="text-[11px] text-zinc-400">Attack Surface &amp; Assessment Console</p>
            </div>
          </div>
        </div>

        <div className="relative z-10 max-w-lg space-y-7 my-auto py-8">
          <div className="space-y-3">
            <div className="flex flex-wrap gap-1.5">
              {PIPELINE_BADGES.map((badge) => (
                <span
                  key={badge}
                  className="inline-flex items-center rounded-full border border-zinc-800 bg-zinc-900/90 px-2.5 py-0.5 text-[11px] font-medium text-zinc-300"
                >
                  {badge}
                </span>
              ))}
            </div>
            <h2 className="text-3xl font-semibold tracking-tight leading-tight text-white">
              Continuous attack surface visibility &amp; real-time vulnerability assessment.
            </h2>
            <p className="text-sm text-zinc-400 leading-relaxed">
              Execute concurrent port, TLS, HTTP header, DNS, RDAP, and CVE checks with instant executive reporting and triage.
            </p>
          </div>

          <div className="grid gap-3">
            {CAPABILITIES.map((cap) => (
              <div
                key={cap.title}
                className="flex items-start gap-3.5 rounded-xl border border-zinc-800/80 bg-zinc-900/55 backdrop-blur-sm p-3.5 transition-colors hover:border-zinc-700/80"
              >
                <div className="rounded-lg bg-sky-500/10 border border-sky-500/20 p-2 shrink-0">
                  <cap.icon className="h-4 w-4 text-sky-400" />
                </div>
                <div>
                  <h3 className="text-xs font-semibold text-zinc-100">{cap.title}</h3>
                  <p className="text-xs text-zinc-400 mt-0.5 leading-relaxed">{cap.desc}</p>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="relative z-10 flex items-center justify-between border-t border-zinc-800/70 pt-5 text-xs text-zinc-400">
          <span>Authorized Security Assessments Only</span>
          <span className="inline-flex items-center gap-1.5 text-emerald-400 font-medium">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
            JWT Rotation &amp; Lockout Protected
          </span>
        </div>
      </div>

      {/* Right Auth Form Panel */}
      <main className="relative flex flex-1 flex-col items-center justify-center px-4 pt-16 pb-10 sm:py-12 sm:px-8">
        <button type="button" onClick={toggleTheme} className="absolute right-4 top-4 sm:right-5 sm:top-5 btn-secondary min-h-[36px]">
          {theme === "dark" ? <Sun className="h-3.5 w-3.5 text-amber-400" /> : <Moon className="h-3.5 w-3.5 text-sky-600" />}
          <span>{theme === "dark" ? "Light" : "Dark"}</span>
        </button>

        <div className="w-full max-w-[410px] space-y-6 animate-page-in">
          <div className="flex flex-col items-center text-center lg:items-start lg:text-left">
            <BrandLogo size="lg" className="lg:hidden mb-3" />
            <h1 className="text-2xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
              {isLogin ? "Sign in to AegisSec" : "Create operator account"}
            </h1>
            <p className="mt-1 text-xs text-zinc-600 dark:text-zinc-400">
              {isLogin
                ? "Enter your credentials to access your security workspace."
                : "Register with a strong 10+ character password to begin assessments."}
            </p>
          </div>

          <div className="surface-card rounded-2xl p-6 space-y-5">
            <div className="grid grid-cols-2 rounded-xl bg-zinc-100 p-1 dark:bg-zinc-900 border border-zinc-200/70 dark:border-zinc-800">
              <button
                type="button"
                onClick={() => switchMode(true)}
                className={`rounded-lg py-1.5 text-xs font-semibold transition-all ${
                  isLogin
                    ? "bg-white text-zinc-900 shadow-sm dark:bg-zinc-800 dark:text-zinc-100"
                    : "text-zinc-700 hover:text-zinc-900 dark:text-zinc-300 dark:hover:text-zinc-100"
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => switchMode(false)}
                className={`rounded-lg py-1.5 text-xs font-semibold transition-all ${
                  !isLogin
                    ? "bg-white text-zinc-900 shadow-sm dark:bg-zinc-800 dark:text-zinc-100"
                    : "text-zinc-700 hover:text-zinc-900 dark:text-zinc-300 dark:hover:text-zinc-100"
                }`}
              >
                Create Account
              </button>
            </div>

            <form className="space-y-4" onSubmit={handleSubmit}>
              {error && (
                <div className="flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2.5 text-xs font-medium text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-400">
                  <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                  <span>{error}</span>
                </div>
              )}

              {!isLogin && (
                <div>
                  <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1.5">
                    Full Name
                  </label>
                  <div className="relative">
                    <User className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-400" />
                    <input
                      type="text"
                      required
                      minLength={2}
                      autoComplete="name"
                      className="input-base pl-9"
                      placeholder="Alex Mercer"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      disabled={loading}
                    />
                  </div>
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1.5">
                  Email Address
                </label>
                <div className="relative">
                  <Mail className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-400" />
                  <input
                    type="email"
                    required
                    autoComplete="email"
                    className="input-base pl-9"
                    placeholder="operator@organization.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    disabled={loading}
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1.5">
                  Password
                </label>
                <div className="relative">
                  <Lock className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-400" />
                  <input
                    type={showPassword ? "text" : "password"}
                    required
                    minLength={isLogin ? 1 : 10}
                    autoComplete={isLogin ? "current-password" : "new-password"}
                    className="input-base pl-9 pr-10"
                    placeholder={isLogin ? "Enter your password" : "Create a strong password"}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    disabled={loading}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    className="absolute right-1.5 top-1.5 rounded-md p-1.5 text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
                {!isLogin && <PasswordChecklist password={password} />}
              </div>

              {!isLogin && (
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                      Confirm Password
                    </label>
                    {confirmPassword && (
                      <span
                        className={`inline-flex items-center gap-1 text-[11px] font-medium ${
                          passwordsMatch ? "text-emerald-600 dark:text-emerald-400" : "text-red-500"
                        }`}
                      >
                        {passwordsMatch ? <CheckCircle2 className="h-3 w-3" /> : <AlertCircle className="h-3 w-3" />}
                        {passwordsMatch ? "Match" : "Mismatch"}
                      </span>
                    )}
                  </div>
                  <div className="relative">
                    <Lock className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-400" />
                    <input
                      type={showConfirmPassword ? "text" : "password"}
                      required
                      minLength={10}
                      autoComplete="new-password"
                      className="input-base pl-9 pr-10"
                      placeholder="Re-enter password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      disabled={loading}
                    />
                    <button
                      type="button"
                      onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                      aria-label={showConfirmPassword ? "Hide confirm password" : "Show confirm password"}
                      className="absolute right-1.5 top-1.5 rounded-md p-1.5 text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200"
                    >
                      {showConfirmPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>
              )}

              <button type="submit" disabled={loading} className="btn-accent w-full py-2.5">
                {loading ? (
                  <>
                    <div className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" />
                    {slowWarmupNotice ? "Waking Cloud Server..." : "Authenticating..."}
                  </>
                ) : (
                  <>
                    <span>{isLogin ? "Sign In" : "Create Account"}</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </>
                )}
              </button>

              {slowWarmupNotice && (
                <p className="text-[11px] text-center text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-500/10 border border-amber-200/80 dark:border-amber-500/20 rounded-lg px-3 py-2">
                  Cloud API cold start in progress (~20s on free tier). Signing you in automatically...
                </p>
              )}

              {isLogin && (
                <div className="pt-2 border-t border-zinc-200/70 dark:border-zinc-800/80 space-y-2">
                  <button
                    type="button"
                    disabled={loading}
                    onClick={handleDemoLogin}
                    className="btn-secondary w-full py-2 text-xs justify-center"
                  >
                    <Sparkles className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                    <span>Explore Demo Workspace (Pre-populated Data)</span>
                  </button>
                  <div className="flex items-center justify-between text-[11px] text-zinc-500 dark:text-zinc-400 px-0.5">
                    <span>demo@aegissec.com</span>
                    <span className="inline-flex items-center gap-1.5">
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          engineStatus === "ready"
                            ? "bg-emerald-500"
                            : engineStatus === "waking"
                            ? "bg-amber-500 animate-pulse"
                            : "bg-red-500"
                        }`}
                      />
                      {engineStatus === "ready"
                        ? "Engine Online"
                        : engineStatus === "waking"
                        ? "Warming Engine..."
                        : "Engine Offline"}
                    </span>
                  </div>
                </div>
              )}
            </form>
          </div>
        </div>
      </main>
    </div>
  );
}
