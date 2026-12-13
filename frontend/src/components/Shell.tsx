"use client";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Logo } from "./ui";
import { signOut, useSession } from "@/lib/session";
import { useHydrated } from "@/lib/store";

const STEPS = [
  { href: "/", label: "Upload" },
  { href: "/analyzing", label: "Analyzing" },
  { href: "/review", label: "Review" },
  { href: "/setup", label: "Setup" },
  { href: "/results", label: "Results" },
  { href: "/deploy", label: "Deploy" },
];
// A small diamond after these tabs marks the two approval gates.
const GATE_AFTER: Record<string, string> = {
  "/review": "Gate 1: findings confirmed",
  "/results": "Gate 2: deploy approval",
};

function ProfileMenu({ email }: { email: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const router = useRouter();
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("mousedown", close); document.removeEventListener("keydown", esc); };
  }, [open]);
  return (
    <div className="menu-wrap" ref={ref}>
      <button className="avatar-btn" aria-haspopup="menu" aria-expanded={open} aria-label="Open profile menu" onClick={() => setOpen(!open)}>
        {email.charAt(0).toUpperCase()}
      </button>
      {open ? (
        <div className="menu" role="menu">
          <div className="menu-who"><b>Signed in</b><small>{email}</small></div>
          <Link href="/profiles" role="menuitem" onClick={() => setOpen(false)}>Profiles</Link>
          <button role="menuitem" onClick={() => { signOut(); router.replace("/login"); }}>Sign out</button>
        </div>
      ) : null}
    </div>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const hydrated = useHydrated();
  const session = useSession();

  useEffect(() => {
    if (hydrated && !session) router.replace("/login");
  }, [hydrated, session, router]);

  if (!hydrated || !session) return null;

  return (
    <div className="app">
      <header className="topnav">
        <Link className="brand" href="/"><Logo /><b>ThreatBridge</b></Link>
        <nav className="tabs-nav" aria-label="Analysis steps">
          <ol className="navtabs">
            {STEPS.map((s) => (
              <li key={s.href}>
                <Link href={s.href} aria-current={pathname === s.href ? "page" : undefined}>{s.label}</Link>
                {GATE_AFTER[s.href] ? <span className="gate-mark" role="img" aria-label={GATE_AFTER[s.href]} title={GATE_AFTER[s.href]} /> : null}
              </li>
            ))}
          </ol>
        </nav>
        <ProfileMenu email={session.email} />
      </header>
      <main className="content">{children}</main>
    </div>
  );
}
