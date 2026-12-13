"use client";
import { useState, type ReactNode } from "react";

export interface ListEntry { id: string; title: string; sub?: string; tags?: ReactNode }

// A list of findings on the left and the chosen one on the right, so the page never shows every card at once.
export function MasterDetail({ entries, label, children }: { entries: ListEntry[]; label: string; children: (id: string) => ReactNode }) {
  const [picked, setPicked] = useState<string | null>(null);
  if (entries.length === 0) return null;
  const current = entries.find((e) => e.id === picked) ?? entries[0];
  return (
    <div className="md">
      <nav className="md-list" aria-label={label}>
        {entries.map((e) => (
          <button key={e.id} type="button" className="md-item" aria-current={e.id === current.id ? "true" : undefined} onClick={() => setPicked(e.id)}>
            <span className="md-title">{e.title}</span>
            {e.sub ? <span className="md-sub">{e.sub}</span> : null}
            {e.tags ? <span className="row" style={{ gap: 6 }}>{e.tags}</span> : null}
          </button>
        ))}
      </nav>
      <div className="md-detail">{children(current.id)}</div>
    </div>
  );
}

// Small tabs inside a detail panel (replaces the old Show / Hide buttons).
export function SubTabs<T extends string>({ tabs, value, onChange, label }: { tabs: { id: T; label: string }[]; value: T; onChange: (id: T) => void; label: string }) {
  return (
    <div className="tabs" role="tablist" aria-label={label}>
      {tabs.map((t) => <button key={t.id} type="button" role="tab" aria-selected={value === t.id} onClick={() => onChange(t.id)}>{t.label}</button>)}
    </div>
  );
}
