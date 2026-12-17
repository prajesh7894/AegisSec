import React from "react";
import { Check, Circle } from "lucide-react";

export function evaluatePasswordRules(password: string) {
  return [
    { label: "10+ characters", met: password.length >= 10 },
    { label: "Uppercase (A-Z)", met: /[A-Z]/.test(password) },
    { label: "Lowercase (a-z)", met: /[a-z]/.test(password) },
    { label: "Number (0-9)", met: /\d/.test(password) },
  ];
}

export function isPasswordStrong(password: string): boolean {
  return evaluatePasswordRules(password).every((r) => r.met);
}

export function PasswordChecklist({ password }: { password: string }) {
  const rules = evaluatePasswordRules(password);
  const score = rules.filter((r) => r.met).length;
  const barColors = [
    "bg-zinc-200 dark:bg-zinc-800",
    "bg-red-500",
    "bg-amber-500",
    "bg-sky-500",
    "bg-emerald-500",
  ];

  return (
    <div className="mt-2 rounded-lg surface-subtle p-2.5 space-y-2">
      <div className="flex gap-1">
        {[1, 2, 3, 4].map((step) => (
          <div
            key={step}
            className={`h-1 flex-1 rounded-full transition-colors duration-200 ${
              score >= step ? barColors[score] : "bg-zinc-200 dark:bg-zinc-800"
            }`}
          />
        ))}
      </div>
      <div className="grid grid-cols-2 gap-1 text-[11px]">
        {rules.map((rule) => (
          <div
            key={rule.label}
            className={`flex items-center gap-1.5 ${
              rule.met ? "text-emerald-600 dark:text-emerald-400 font-medium" : "text-zinc-500"
            }`}
          >
            {rule.met ? (
              <Check className="h-3 w-3 shrink-0" />
            ) : (
              <Circle className="h-2.5 w-2.5 text-zinc-300 dark:text-zinc-700 shrink-0" />
            )}
            <span>{rule.label}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
