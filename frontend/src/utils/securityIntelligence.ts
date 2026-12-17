import type { Finding } from "../types/api";

export interface RemediationSnippet {
  label: string;
  language: string;
  code: string;
}

export function detectStackFromFindings(findings: Finding[]): "vercel" | "nginx" | "apache" | "generic" {
  const fp = findings.find((f) => f.title.toLowerCase().includes("technology fingerprint"));
  const ev = (fp?.evidence || "").toLowerCase();
  if (ev.includes("vercel")) return "vercel";
  if (ev.includes("nginx")) return "nginx";
  if (ev.includes("apache")) return "apache";
  return "generic";
}

export function getRemediationSnippet(finding: Finding, stack: "vercel" | "nginx" | "apache" | "generic"): RemediationSnippet | null {
  const t = finding.title.toLowerCase();

  if (t.includes("content-security-policy")) {
    if (stack === "vercel") {
      return {
        label: "vercel.json (Edge Security Headers)",
        language: "json",
        code: `{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "Content-Security-Policy", "value": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; frame-ancestors 'none';" }
      ]
    }
  ]
}`,
      };
    }
    if (stack === "apache") {
      return {
        label: ".htaccess / Apache VirtualHost",
        language: "apache",
        code: `Header always set Content-Security-Policy "default-src 'self'; script-src 'self'; frame-ancestors 'none';"`,
      };
    }
    return {
      label: stack === "nginx" ? "nginx.conf (server block)" : "Reverse Proxy / Nginx Header",
      language: "nginx",
      code: `add_header Content-Security-Policy "default-src 'self'; script-src 'self'; img-src 'self' data: https:; frame-ancestors 'none';" always;`,
    };
  }

  if (t.includes("strict-transport-security")) {
    if (stack === "vercel") {
      return {
        label: "vercel.json (HSTS)",
        language: "json",
        code: `{ "key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains; preload" }`,
      };
    }
    return {
      label: stack === "apache" ? "Apache VirtualHost" : "Nginx Server Block",
      language: stack === "apache" ? "apache" : "nginx",
      code:
        stack === "apache"
          ? `Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"`
          : `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;`,
    };
  }

  if (t.includes("clickjacking")) {
    if (stack === "vercel") {
      return {
        label: "vercel.json (Clickjacking Defense)",
        language: "json",
        code: `{ "key": "X-Frame-Options", "value": "DENY" }`,
      };
    }
    return {
      label: stack === "apache" ? "Apache Header" : "Nginx Header",
      language: "nginx",
      code:
        stack === "apache"
          ? `Header always set X-Frame-Options "DENY"`
          : `add_header X-Frame-Options "DENY" always;`,
    };
  }

  if (t.includes("x-content-type-options")) {
    if (stack === "vercel") {
      return {
        label: "vercel.json (MIME Sniffing Protection)",
        language: "json",
        code: `{ "key": "X-Content-Type-Options", "value": "nosniff" }`,
      };
    }
    return {
      label: stack === "apache" ? "Apache Header" : "Nginx Header",
      language: "nginx",
      code:
        stack === "apache"
          ? `Header always set X-Content-Type-Options "nosniff"`
          : `add_header X-Content-Type-Options "nosniff" always;`,
    };
  }

  if (t.includes("privacy & feature policy")) {
    if (stack === "vercel") {
      return {
        label: "vercel.json (Referrer & Permissions Policy)",
        language: "json",
        code: `{ "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
{ "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" }`,
      };
    }
    return {
      label: "Nginx / Edge Headers",
      language: "nginx",
      code: `add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;`,
    };
  }

  if (t.includes("unencrypted http serves content")) {
    return {
      label: "Nginx Permanent HTTPS Redirect",
      language: "nginx",
      code: `server {
    listen 80;
    return 301 https://$host$request_uri;
}`,
    };
  }

  if (t.includes("missing spf")) {
    return {
      label: "DNS TXT Record (@)",
      language: "dns",
      code: `@  IN  TXT  "v=spf1 -all"`,
    };
  }

  if (t.includes("missing dmarc")) {
    return {
      label: "DNS TXT Record (_dmarc)",
      language: "dns",
      code: `_dmarc  IN  TXT  "v=DMARC1; p=quarantine; sp=reject; adkim=s; aspf=s;"`,
    };
  }

  if (t.includes("cors")) {
    return {
      label: "FastAPI / Express Strict CORS Allowlist",
      language: "python",
      code: `allow_origins=["https://app.yourdomain.com"],
allow_credentials=True`,
    };
  }

  return null;
}

export interface PostureAxis {
  category: string;
  score: number;
}

export interface ComplianceControl {
  id: string;
  name: string;
  status: "PASS" | "ATTENTION" | "FAIL";
  findingsCount: number;
}

const PENALTY: Record<string, number> = {
  critical: 45,
  high: 30,
  medium: 15,
  low: 7,
  info: 0,
};

export function computePostureAndCompliance(findings: Finding[]): {
  radar: PostureAxis[];
  compliance: ComplianceControl[];
} {
  const active = findings.filter(
    (f) => f.triage_status !== "resolved" && f.triage_status !== "accepted_risk"
  );

  const scores: Record<string, number> = {
    Network: 100,
    "TLS / Crypto": 100,
    "HTTP Headers": 100,
    "DNS / Email": 100,
    Exposure: 100,
  };

  for (const f of active) {
    const p = PENALTY[f.severity.toLowerCase()] ?? 5;
    if (p === 0) continue;
    const title = f.title.toLowerCase();
    if (title.includes("port") || title.includes("ssh") || title.includes("ftp") || title.includes("redis") || title.includes("telnet") || title.includes("rdp") || title.includes("mysql") || title.includes("postgres") || title.includes("cve")) {
      scores.Network = Math.max(10, scores.Network - p);
    } else if (title.includes("tls") || title.includes("unencrypted http") || title.includes("mixed")) {
      scores["TLS / Crypto"] = Math.max(10, scores["TLS / Crypto"] - p);
    } else if (title.includes("spf") || title.includes("dmarc") || title.includes("domain registration")) {
      scores["DNS / Email"] = Math.max(10, scores["DNS / Email"] - p);
    } else if (title.includes("exposed") || title.includes("graphql") || title.includes("directory") || title.includes("credential")) {
      scores.Exposure = Math.max(10, scores.Exposure - p);
    } else {
      scores["HTTP Headers"] = Math.max(10, scores["HTTP Headers"] - p);
    }
  }

  const radar: PostureAxis[] = Object.entries(scores).map(([category, score]) => ({ category, score }));

  const owaspControls = [
    { id: "A01", name: "Access Control (OWASP A01)", prefix: "A01" },
    { id: "A02", name: "Cryptographic Failures (OWASP A02)", prefix: "A02" },
    { id: "A05", name: "Security Misconfig (OWASP A05)", prefix: "A05" },
    { id: "A06", name: "Vulnerable Components (OWASP A06)", prefix: "A06" },
    { id: "A07", name: "Auth & Sessions (OWASP A07)", prefix: "A07" },
    { id: "A08", name: "Data Integrity (OWASP A08)", prefix: "A08" },
  ];

  const compliance: ComplianceControl[] = owaspControls.map((ctrl) => {
    const matching = active.filter(
      (f) => f.severity !== "info" && (f.owasp || "").startsWith(ctrl.prefix)
    );
    const hasSevere = matching.some((f) => f.severity === "critical" || f.severity === "high");
    const status: "PASS" | "ATTENTION" | "FAIL" =
      matching.length === 0 ? "PASS" : hasSevere ? "FAIL" : "ATTENTION";
    return {
      id: ctrl.id,
      name: ctrl.name,
      status,
      findingsCount: matching.length,
    };
  });

  return { radar, compliance };
}
