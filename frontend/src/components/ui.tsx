import Link from "next/link";
import type { ReactNode } from "react";
import type { Severity } from "@/lib/types";

export function Logo({ onDark = false }: { onDark?: boolean }) {
  const shield = onDark ? "#d9eceb" : "#0b6b6f";
  const mark = onDark ? "#0f1f23" : "#f4fbfa";
  return (
    <svg viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <path d="M16 2.5 4.5 6.6v8.2c0 7.1 4.7 12.2 11.5 14.7 6.8-2.5 11.5-7.6 11.5-14.7V6.6L16 2.5Z" fill={shield} />
      <path d="M8.5 20.5h15M10 20.5c0-3.6 2.7-6.2 6-6.2s6 2.6 6 6.2M16 14.3v6.2M12.9 16.2v4.3M19.1 16.2v4.3" stroke={mark} strokeWidth="1.7" strokeLinecap="round" />
    </svg>
  );
}

export function PageHeader({ title, children, actions }: { title: string; children?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {children ? <p>{children}</p> : null}
      </div>
      {actions ? <div className="row">{actions}</div> : null}
    </div>
  );
}

export function EmptyState({ title, children, action }: { title: string; children: ReactNode; action?: { href: string; label: string } }) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      <p>{children}</p>
      {action ? (
        <div className="row"><Link className="btn" href={action.href}>{action.label}</Link></div>
      ) : null}
    </div>
  );
}

export function SeverityTag({ level }: { level: Severity }) {
  const label = level === "high" ? "High" : level === "medium" ? "Medium" : "Low";
  return <span className={`tag ${level}`}>{label}</span>;
}

export function Section({ title, note, children }: { title: string; note?: ReactNode; children: ReactNode }) {
  return (
    <section className="section">
      <header>
        <h2>{title}</h2>
        {note ? <p>{note}</p> : null}
      </header>
      <div className="section-body">{children}</div>
    </section>
  );
}

export function Gate({ children }: { children: ReactNode }) {
  return <div className="notice">{children}</div>;
}
