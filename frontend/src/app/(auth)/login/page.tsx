"use client";
import { useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { Logo } from "@/components/ui";
import { signIn } from "@/lib/session";

const FLOW = [
  ["Upload a report", "PDF, DOCX or TXT, or describe an attack scenario"],
  ["Review findings", "Fix extraction mistakes before anything is generated"],
  ["Answer setup questions", "Rules are built only where your logs can support them"],
  ["Get Sigma, YARA and SIEM rules", "Plus a SOAR playbook for high severity findings"],
  ["Deploy or download", "Every output is labelled as an untested draft"],
];

export default function LoginPage() {
  const router = useRouter();
  const [mode, setMode] = useState<"signin" | "register">("signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [error, setError] = useState("");

  function submit(e: FormEvent) {
    e.preventDefault();
    if (!/^\S+@\S+\.\S+$/.test(email)) return setError("Enter a valid email address.");
    if (password.length < 1) return setError("Enter a password.");
    signIn(email.trim());
    router.replace("/");
  }

  return (
    <div className="login">
      <section className="login-art">
        <div className="brand" style={{ color: "var(--ink-text)" }}><Logo onDark /><b>ThreatBridge</b></div>
        <div style={{ display: "grid", gap: 14 }}>
          <h1>From incident report to deployable detections</h1>
          <p>ThreatBridge maps what happened to MITRE ATT&amp;CK, then builds detection rules and response playbooks you can review and ship.</p>
        </div>
        <ol className="pipeline">
          {FLOW.map(([t, d]) => (<li key={t}><div><b>{t}</b><small>{d}</small></div></li>))}
        </ol>
      </section>
      <div className="login-form-wrap">
        <form className="login-form" onSubmit={submit} noValidate>
          <div>
            <h1 style={{ fontSize: 24 }}>{mode === "signin" ? "Sign in" : "Create your account"}</h1>
            <p className="hint" style={{ marginTop: 6 }}>Your profiles and deployment history are tied to this email.</p>
          </div>
          <div className="seg" role="group" aria-label="Sign in or register">
            <button type="button" aria-pressed={mode === "signin"} onClick={() => setMode("signin")}>Sign in</button>
            <button type="button" aria-pressed={mode === "register"} onClick={() => setMode("register")}>Create account</button>
          </div>
          <div className="field">
            <label htmlFor="email">Email</label>
            <input id="email" className="input" type="email" autoComplete="email" value={email} onChange={(e) => { setEmail(e.target.value); setError(""); }} />
          </div>
          <div className="field">
            <label htmlFor="password">Password</label>
            <div className="row" style={{ flexWrap: "nowrap" }}>
              <input id="password" className="input" type={show ? "text" : "password"} autoComplete={mode === "signin" ? "current-password" : "new-password"} value={password} onChange={(e) => { setPassword(e.target.value); setError(""); }} />
              <button type="button" className="btn" onClick={() => setShow(!show)} aria-pressed={show}>{show ? "Hide" : "Show"}</button>
            </div>
          </div>
          {error ? <div className="notice error" role="alert">{error}</div> : null}
          <button className="btn primary" type="submit">{mode === "signin" ? "Sign in" : "Create account"}</button>
          <div className="notice warn">Prototype sign-in. Nothing is checked or stored on a server, and no real account is created.</div>
        </form>
      </div>
    </div>
  );
}
