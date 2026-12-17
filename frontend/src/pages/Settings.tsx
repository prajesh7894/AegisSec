import React, { useEffect, useState } from "react";
import { useAuth } from "../context/AuthContext";
import { useToast } from "../context/ToastContext";
import { changePassword, fetchAuthActivity, updateProfile } from "../api/client";
import { PasswordChecklist, isPasswordStrong } from "../components/PasswordChecklist";
import type { AuthActivityItem } from "../types/api";
import {
  KeyRound,
  ShieldCheck,
  UserCheck,
  History,
  Eye,
  EyeOff,
  Lock,
  LogIn,
  LogOut,
  AlertTriangle,
} from "lucide-react";

const ACTION_LABELS: Record<string, string> = {
  "user.registered": "Account Created",
  "user.login": "Successful Sign In",
  "user.login_failed": "Failed Login Attempt",
  "user.logout": "Signed Out (Token Revoked)",
  "user.password_changed": "Password Changed",
  "profile.updated": "Profile Updated",
};

function ActivityIcon({ action }: { action: string }) {
  if (action === "user.login_failed") return <AlertTriangle className="h-3.5 w-3.5 text-red-500" />;
  if (action === "user.logout") return <LogOut className="h-3.5 w-3.5 text-amber-500" />;
  if (action === "user.password_changed") return <KeyRound className="h-3.5 w-3.5 text-sky-500" />;
  return <LogIn className="h-3.5 w-3.5 text-emerald-500" />;
}

export function Settings() {
  const { user, refreshProfile } = useAuth();
  const { notify } = useToast();
  const [fullName, setFullName] = useState(user?.full_name || "");
  const [profileMsg, setProfileMsg] = useState("");
  const [profileErr, setProfileErr] = useState("");
  const [savingProfile, setSavingProfile] = useState(false);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPasswords, setShowPasswords] = useState(false);
  const [pwMsg, setPwMsg] = useState("");
  const [pwErr, setPwErr] = useState("");
  const [savingPw, setSavingPw] = useState(false);

  const [activity, setActivity] = useState<AuthActivityItem[]>([]);

  useEffect(() => {
    if (user?.full_name) setFullName(user.full_name);
  }, [user?.full_name]);

  const loadActivity = () => {
    fetchAuthActivity().then(setActivity).catch(() => {});
  };

  useEffect(() => {
    loadActivity();
  }, []);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setProfileMsg("");
    setProfileErr("");
    setSavingProfile(true);
    try {
      await updateProfile(fullName);
      await refreshProfile();
      setProfileMsg("Profile updated successfully.");
      notify("Operator profile saved", "success");
      loadActivity();
    } catch (err: any) {
      setProfileErr(err?.message || "Could not update profile.");
    } finally {
      setSavingProfile(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwMsg("");
    setPwErr("");
    if (!isPasswordStrong(newPassword)) {
      setPwErr("New password does not meet all complexity requirements.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwErr("New passwords do not match.");
      return;
    }

    setSavingPw(true);
    try {
      await changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setPwMsg("Password updated and previous session token revoked.");
      notify("Password rotated successfully", "success");
      loadActivity();
    } catch (err: any) {
      setPwErr(err?.message || "Could not change password.");
    } finally {
      setSavingPw(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
          Account & Security
        </h1>
        <p className="text-sm text-zinc-500 mt-0.5">
          Manage your operator identity, rotate credentials, and audit personal session activity.
        </p>
      </div>

      {/* Operator Summary Card */}
      <div className="surface-card rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-sky-500 to-sky-700 text-base font-semibold text-white shadow-sm">
            {user?.full_name?.charAt(0).toUpperCase() || "U"}
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                {user?.full_name || "Security Operator"}
              </h2>
              <span className="inline-flex items-center gap-1 rounded-full border border-sky-200 bg-sky-50 px-2 py-0.5 text-[11px] font-medium text-sky-700 capitalize dark:border-sky-500/30 dark:bg-sky-500/10 dark:text-sky-400">
                <ShieldCheck className="h-3 w-3" /> {user?.role || "user"}
              </span>
            </div>
            <p className="text-xs font-mono text-zinc-500 mt-0.5">{user?.email || ""}</p>
          </div>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 text-xs font-medium text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-400 w-fit">
          <Lock className="h-3 w-3" /> Refresh Token Rotation Active
        </span>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="surface-card rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2 border-b border-zinc-200/70 dark:border-zinc-800/80 pb-3">
            <UserCheck className="h-4 w-4 text-sky-600 dark:text-sky-400" />
            <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">Operator Profile</h2>
          </div>

          {profileErr && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs font-medium text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-400">
              {profileErr}
            </div>
          )}
          {profileMsg && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs font-medium text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-400">
              {profileMsg}
            </div>
          )}

          <form onSubmit={handleSaveProfile} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1.5">Email</label>
              <input
                type="email"
                disabled
                value={user?.email || ""}
                className="input-base font-mono text-xs bg-zinc-100 dark:bg-zinc-900/80 cursor-not-allowed"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1.5">Full Name</label>
              <input
                type="text"
                required
                minLength={2}
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="input-base"
              />
            </div>

            <div className="flex justify-end pt-2">
              <button type="submit" disabled={savingProfile || !fullName.trim()} className="btn-primary">
                {savingProfile ? "Saving..." : "Save Profile"}
              </button>
            </div>
          </form>
        </div>

        <div className="surface-card rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-zinc-200/70 dark:border-zinc-800/80 pb-3">
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-sky-600 dark:text-sky-400" />
              <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">Change Password</h2>
            </div>
            <button
              type="button"
              onClick={() => setShowPasswords((v) => !v)}
              className="inline-flex items-center gap-1 text-xs font-medium text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200"
            >
              {showPasswords ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              {showPasswords ? "Hide" : "Show"}
            </button>
          </div>

          {pwErr && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs font-medium text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-400">
              {pwErr}
            </div>
          )}
          {pwMsg && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs font-medium text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-400">
              {pwMsg}
            </div>
          )}

          <form onSubmit={handleChangePassword} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1.5">Current Password</label>
              <input
                type={showPasswords ? "text" : "password"}
                required
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="input-base"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1.5">New Password</label>
              <input
                type={showPasswords ? "text" : "password"}
                required
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="input-base"
              />
              <PasswordChecklist password={newPassword} />
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1.5">Confirm New Password</label>
              <input
                type={showPasswords ? "text" : "password"}
                required
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="input-base"
              />
            </div>

            <div className="flex justify-end">
              <button type="submit" disabled={savingPw} className="btn-accent">
                {savingPw ? "Updating..." : "Update Password"}
              </button>
            </div>
          </form>
        </div>
      </div>

      <div className="surface-card rounded-xl overflow-hidden">
        <div className="border-b border-zinc-200/80 dark:border-zinc-800 px-5 py-3.5 flex items-center justify-between bg-zinc-50/50 dark:bg-zinc-900/40">
          <div className="flex items-center gap-2">
            <History className="h-4 w-4 text-sky-600 dark:text-sky-400" />
            <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">Authentication & Security Log</h2>
          </div>
          <span className="text-[11px] text-zinc-600 dark:text-zinc-400 tabular-nums">{activity.length} event(s)</span>
        </div>
        <div className="divide-y divide-zinc-200/60 dark:divide-zinc-800/80">
          {activity.length === 0 ? (
            <div className="p-8 text-center text-xs text-zinc-500">No authentication events recorded yet.</div>
          ) : (
            activity.map((item) => (
              <div key={item.id} className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 text-xs hover:bg-zinc-50/60 dark:hover:bg-zinc-900/40 transition-colors">
                <div className="flex items-center gap-2.5">
                  <ActivityIcon action={item.action} />
                  <span className="font-medium text-zinc-900 dark:text-zinc-100">
                    {ACTION_LABELS[item.action] || item.action}
                  </span>
                  {item.detail && (
                    <span className="rounded bg-zinc-100 dark:bg-zinc-800 px-1.5 py-0.5 font-mono text-[11px] text-zinc-600 dark:text-zinc-400">
                      {item.detail}
                    </span>
                  )}
                </div>
                <span className="text-zinc-600 dark:text-zinc-400 tabular-nums">{new Date(item.created_at).toLocaleString()}</span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
