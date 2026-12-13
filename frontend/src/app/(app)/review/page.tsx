"use client";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { EmptyState, PageHeader, SeverityTag } from "@/components/ui";
import { useStoredString, writeStore } from "@/lib/store";
import type { Severity } from "@/lib/types";
import {
  KINDS, ROLES, addFinding, addIoc, confirmFindings, dropFinding, getCorrelation, getFindings, getText,
  patchFinding, patchIoc, restoreFinding,
  type Correlation, type FindingsResponse, type ReviewFinding, type ReviewIoc, type Role,
} from "@/lib/review";

const FILTERS: { id: Severity | "all"; label: string }[] = [
  { id: "all", label: "All" }, { id: "high", label: "High" }, { id: "medium", label: "Medium" }, { id: "low", label: "Low" },
];
const ID_KEY = "tb.reportId";

interface Loaded { forId: string; data: FindingsResponse; corr: Correlation; text: string }
interface Pick { start: number; end: number; text: string }

function useReportId(): string | null {
  const direct = useStoredString("session", ID_KEY);
  const flowRaw = useStoredString("session", "tb.flow");
  try {
    const f = flowRaw ? JSON.parse(flowRaw) : null;
    const fromFlow = f?.reportId ?? f?.report_id;
    if (fromFlow) return fromFlow;
  } catch { /* ignore a broken flow value */ }
  return direct ?? null;
}

async function loadAll(id: string): Promise<Loaded> {
  const [data, corr, t] = await Promise.all([getFindings(id), getCorrelation(id), getText(id)]);
  return { forId: id, data, corr, text: t.text };
}

export default function ReviewPage() {
  const reportId = useReportId();
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<Severity | "all">("all");
  const [showDropped, setShowDropped] = useState(false);
  const [pick, setPick] = useState<Pick | null>(null);
  const [adding, setAdding] = useState<"finding" | "ioc" | null>(null);
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!reportId) return;
    let alive = true;
    loadAll(reportId)
      .then((l) => { if (alive) { setLoaded(l); setError(null); } })
      .catch((e: Error) => { if (alive) setError(e.message); });
    return () => { alive = false; };
  }, [reportId]);

  const refresh = useCallback(async () => {
    if (!reportId) return;
    try { setLoaded(await loadAll(reportId)); setError(null); } catch (e) { setError((e as Error).message); }
  }, [reportId]);

  // Run one change, then reload everything so scores, chain and Gate 1 stay correct.
  const act = useCallback(async (fn: () => Promise<unknown>): Promise<boolean> => {
    setBusy(true);
    try { await fn(); await refresh(); setError(null); return true; }
    catch (e) { setError((e as Error).message); return false; }
    finally { setBusy(false); }
  }, [refresh]);

  const current = loaded && loaded.forId === reportId ? loaded : null;

  if (!reportId) {
    return (
      <>
        <PageHeader title="Review findings">Fix anything the AI got wrong before moving on. Evidence quotes are read-only. Your edits are tagged “edited by user”.</PageHeader>
        <EmptyState title="No analysis selected" action={{ href: "/", label: "Start an analysis" }}>
          Start an analysis first and you will land here. For testing, paste the report ID below.
        </EmptyState>
        <div className="field" style={{ maxWidth: 420, marginTop: 16 }}>
          <label htmlFor="rid">Report ID</label>
          <div className="row">
            <input id="rid" className="input" value={typed} onChange={(e) => setTyped(e.target.value)} placeholder="32-character report ID" />
            <button className="btn primary" disabled={typed.trim().length < 8} onClick={() => writeStore("session", ID_KEY, typed.trim())}>Open</button>
          </div>
        </div>
      </>
    );
  }

  const findings = current?.data.findings ?? [];
  const iocs = current?.data.iocs ?? [];
  const live = findings.filter((f) => !f.dropped);
  const droppedList = findings.filter((f) => f.dropped);
  const count = (s: Severity | "all") => (s === "all" ? live.length : live.filter((f) => f.severity === s).length);
  const visible = live.filter((f) => filter === "all" || f.severity === filter);
  const byId = new Map(findings.map((f) => [f.id, f]));

  return (
    <>
      <style>{CSS}</style>
      <PageHeader title="Review findings">
        Fix anything the AI got wrong before moving on. Evidence quotes are read-only. Your edits are tagged “edited by user”.
      </PageHeader>
      {error ? <div className="notice error" role="alert" style={{ marginBottom: 16 }}>{error}</div> : null}
      {!current && !error ? <p className="hint">Loading findings…</p> : null}
      {current ? (
        <div className="split">
          <div style={{ display: "grid", gap: 20 }}>
            <div className="row" style={{ justifyContent: "space-between" }}>
              <div className="seg" role="tablist" aria-label="Filter by severity">
                {FILTERS.map((f) => (
                  <button key={f.id} role="tab" aria-selected={filter === f.id} onClick={() => setFilter(f.id)}>{f.label} ({count(f.id)})</button>
                ))}
              </div>
              <div className="row">
                <button className="btn small" onClick={() => setShowDropped((v) => !v)}>{showDropped ? "Hide" : "Show"} dropped ({droppedList.length})</button>
              </div>
            </div>

            {visible.length === 0 ? (
              <EmptyState title="No findings here">{live.length === 0 ? "This analysis found nothing to review. You can add a finding from the report text below." : "No finding has this severity."}</EmptyState>
            ) : visible.map((f) => (
              <FindingCard key={f.id} f={f} iocs={iocs} busy={busy}
                onSave={(body) => act(() => patchFinding(f.id, body))}
                onDrop={() => act(() => dropFinding(f.id))} />
            ))}

            {showDropped && droppedList.length > 0 ? (
              <section className="rv-group">
                <h2>Dropped findings</h2>
                {droppedList.map((f) => (
                  <div key={f.id} className="rv-dropped">
                    <div><strong>{f.technique_id}</strong> {f.technique_name}<span className="hint"> · {f.behavior}</span></div>
                    <button className="btn small" disabled={busy} onClick={() => act(() => restoreFinding(f.id))}>Restore</button>
                  </div>
                ))}
              </section>
            ) : null}

            {current.data.rejected.length > 0 ? (
              <details className="rv-group">
                <summary>Rejected by checks ({current.data.rejected.length})</summary>
                <p className="hint" style={{ margin: "8px 0" }}>The AI proposed these, but the code could not verify them against the report, so they are never shown as results.</p>
                {current.data.rejected.map((r) => (
                  <div key={r.id} className="rv-dropped" style={{ display: "block" }}>
                    <strong>{r.technique_id}</strong> <span className="hint">{r.reason}</span>
                    <div className="rv-quote small">{r.quote}</div>
                  </div>
                ))}
              </details>
            ) : null}

            <section className="rv-group">
              <h2>Indicators</h2>
              <p className="hint" style={{ marginBottom: 8 }}>Victim assets are context only and never become detection values. Change a role if the AI got it wrong.</p>
              <div style={{ overflowX: "auto" }}>
                <table className="table">
                  <thead><tr><th>ID</th><th>Type</th><th>Value</th><th>Role</th><th></th></tr></thead>
                  <tbody>
                    {iocs.length === 0 ? <tr><td colSpan={5} className="empty-cell">No indicators were found.</td></tr> : iocs.map((i) => (
                      <IocRow key={i.id} i={i} busy={busy} onRole={(role) => act(() => patchIoc(i.id, { role }))} />
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <ReportViewer text={current.text} findings={findings} pick={pick} setPick={setPick}
              onAddFinding={() => setAdding("finding")} onAddIoc={() => setAdding("ioc")} />

            {adding === "finding" && pick ? (
              <AddFindingForm pick={pick} iocs={iocs} busy={busy} onCancel={() => setAdding(null)}
                onSubmit={async (body) => {
                  const ok = await act(() => addFinding(reportId, { start: pick.start, end: pick.end, ...body }));
                  if (ok) { setAdding(null); setPick(null); }
                }} />
            ) : null}
            {adding === "ioc" && pick ? (
              <AddIocForm pick={pick} busy={busy} onCancel={() => setAdding(null)}
                onSubmit={async (kind, role) => {
                  const ok = await act(() => addIoc(reportId, pick.start, pick.end, kind, role));
                  if (ok) { setAdding(null); setPick(null); }
                }} />
            ) : null}

            <div className="action-bar">
              <p>
                {current.data.confirmed
                  ? "Gate 1 is confirmed. Any edit after this reopens it."
                  : "Gate 1. Confirming moves you to setup. Low findings generate nothing."}
              </p>
              <div className="row">
                {current.data.confirmed ? <span className="tag ok">Confirmed</span> : null}
                {current.data.confirmed ? (
                  <Link className="btn primary" href="/setup">Continue to setup</Link>
                ) : (
                  <button className="btn primary" disabled={busy || live.length === 0} onClick={() => act(() => confirmFindings(reportId))}>Confirm findings</button>
                )}
              </div>
            </div>
          </div>

          <aside className="aside" aria-label="Summary">
            <div>
              <dt>Risk score</dt>
              <dd>
                <span className="rv-score">{current.corr.risk_score.toFixed(1)}</span><span className="hint"> / 10</span>
                <p style={{ marginTop: 6 }}>A heuristic, not a probability. Findings add {current.corr.risk_parts.weighted_findings.toFixed(1)}, confirmed links add {current.corr.risk_parts.confirmed_link_bonus}.</p>
                <details style={{ marginTop: 6 }}><summary className="hint">How it is worked out</summary><p style={{ marginTop: 4 }}>{current.corr.risk_formula}</p></details>
              </dd>
            </div>
            <div>
              <dt>Priority action</dt>
              <dd>{current.corr.priority_action || "None yet."}</dd>
            </div>
            <div>
              <dt>Attack chain</dt>
              <dd>
                <ol className="rv-chain">
                  {current.corr.attack_chain.order.map((id) => {
                    const f = byId.get(id);
                    return f ? <li key={id}><strong>{f.technique_id}</strong> {f.technique_name}</li> : null;
                  })}
                </ol>
                {current.corr.attack_chain.links.length === 0 ? <p>No links found. Findings are linked only when they share an attacker, C2 or lateral-movement indicator.</p> : (
                  <ul className="rv-links">
                    {current.corr.attack_chain.links.map((l, n) => (
                      <li key={n}>{byId.get(l.from)?.technique_id} → {byId.get(l.to)?.technique_id} via {l.via.join(", ")} <span className={`tag ${l.confirmed ? "ok" : "neutral"}`}>{l.confirmed ? "confirmed" : "possible"}</span></li>
                    ))}
                  </ul>
                )}
              </dd>
            </div>
            <div>
              <dt>Timeline</dt>
              <dd>
                <p>Ordered by position in the report, not by event time.</p>
                <ol className="rv-chain">
                  {current.corr.timeline.items.map((t) => <li key={t.finding_id}>{t.technique_id} <span className="hint">page {t.page ?? "?"}</span></li>)}
                </ol>
              </dd>
            </div>
            <div>
              <dt>What each severity produces</dt>
              <dd>
                <ul className="legend-list" style={{ marginTop: 8 }}>
                  <li style={{ gridTemplateColumns: "70px 1fr" }}><span className="tag high">High</span>Sigma, YARA and one playbook</li>
                  <li style={{ gridTemplateColumns: "70px 1fr" }}><span className="tag medium">Medium</span>Sigma, plus YARA if the report has file patterns</li>
                  <li style={{ gridTemplateColumns: "70px 1fr" }}><span className="tag low">Low</span>Nothing. The reason is shown, and you can change severity here.</li>
                </ul>
                <p className="hint" style={{ marginTop: 10 }}>ATT&amp;CK v{current.data.attack_version}. Names and tactics come from ATT&amp;CK data, never from the AI.</p>
              </dd>
            </div>
          </aside>
        </div>
      ) : null}
    </>
  );
}

function FindingCard({ f, iocs, busy, onSave, onDrop }: {
  f: ReviewFinding; iocs: ReviewIoc[]; busy: boolean;
  onSave: (b: { severity?: Severity; behavior?: string; technique_id?: string }) => Promise<boolean>;
  onDrop: () => Promise<boolean>;
}) {
  const [editing, setEditing] = useState(false);
  const [sev, setSev] = useState<Severity>(f.severity);
  const [beh, setBeh] = useState(f.behavior);
  const [tech, setTech] = useState(f.technique_id);
  const linked = iocs.filter((i) => f.ioc_labels.includes(i.label));

  const save = async () => {
    const body: { severity?: Severity; behavior?: string; technique_id?: string } = {};
    if (sev !== f.severity) body.severity = sev;
    if (beh.trim() !== f.behavior) body.behavior = beh;
    if (tech.trim().toUpperCase() !== f.technique_id) body.technique_id = tech.trim().toUpperCase();
    if (Object.keys(body).length === 0) { setEditing(false); return; }
    if (await onSave(body)) setEditing(false);
  };

  return (
    <article className="rv-card">
      <header className="rv-head">
        <div>
          <h3><span className="rv-tid">{f.technique_id}</span> {f.technique_name}</h3>
          <div className="hint">{f.tactics.join(" · ")}{f.page ? ` · page ${f.page}` : ""}</div>
        </div>
        <div className="row" style={{ gap: 6 }}>
          <SeverityTag level={f.severity} />
          {f.severity_is_estimate ? <span className="tag neutral">estimated</span> : null}
          {f.evidence_state === "contradicted" ? <span className="tag medium">report contradicts itself</span> : null}
          {f.evidence_state === "inferred" ? <span className="tag neutral">inferred</span> : null}
          {f.origin === "user" ? <span className="tag accent">added by you</span> : null}
          {f.edited_by_user && f.origin !== "user" ? <span className="tag accent">edited by user</span> : null}
        </div>
      </header>

      {editing ? (
        <div className="rv-edit">
          <div className="field"><label htmlFor={`t-${f.id}`}>ATT&amp;CK technique ID</label><input id={`t-${f.id}`} className="input" value={tech} onChange={(e) => setTech(e.target.value)} placeholder="T1059.001" /></div>
          <div className="field">
            <label htmlFor={`s-${f.id}`}>Severity</label>
            <select id={`s-${f.id}`} className="select" value={sev} onChange={(e) => setSev(e.target.value as Severity)}>
              <option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
            </select>
          </div>
          <div className="field"><label htmlFor={`b-${f.id}`}>What the attacker did</label><textarea id={`b-${f.id}`} className="textarea" value={beh} onChange={(e) => setBeh(e.target.value)} /></div>
          <div className="row">
            <button className="btn primary small" disabled={busy} onClick={save}>Save</button>
            <button className="btn small" onClick={() => { setEditing(false); setSev(f.severity); setBeh(f.behavior); setTech(f.technique_id); }}>Cancel</button>
          </div>
        </div>
      ) : <p className="rv-beh">{f.behavior}</p>}

      <div className="rv-label">{f.evidence_state === "contradicted" ? "Claim one (from the report)" : "Evidence from the report"}</div>
      <blockquote className="rv-quote">{f.quote}</blockquote>
      {f.evidence_state === "contradicted" && f.counter_quote ? (
        <>
          <div className="rv-label">Claim two (the report says the opposite)</div>
          <blockquote className="rv-quote">{f.counter_quote}</blockquote>
          <p className="hint">The AI did not pick a side. Decide which claim is right and set the severity yourself.</p>
        </>
      ) : null}

      {f.severity === "low" && f.why_nothing_generated ? <div className="notice warn" style={{ marginTop: 10 }}>{f.why_nothing_generated}</div> : null}

      {linked.length > 0 ? (
        <div className="rv-iocs">{linked.map((i) => <span key={i.id} className="tag neutral" title={i.role}>{i.label} · {i.value_normalized} · {i.role.replace("_", " ")}</span>)}</div>
      ) : null}

      <footer className="rv-foot">
        <span className="hint">Confidence {Math.round(f.confidence * 100)}% · version {f.version}</span>
        <div className="row">
          {!editing ? <button className="btn small" disabled={busy} onClick={() => setEditing(true)}>Edit</button> : null}
          <button className="btn small danger" disabled={busy} onClick={onDrop}>Drop</button>
        </div>
      </footer>
    </article>
  );
}

function IocRow({ i, busy, onRole }: { i: ReviewIoc; busy: boolean; onRole: (r: Role) => Promise<boolean> }) {
  return (
    <tr>
      <td>{i.label}</td>
      <td>{i.kind}{i.internal ? <span className="tag neutral" style={{ marginLeft: 6 }}>internal</span> : null}</td>
      <td style={{ wordBreak: "break-all" }}>{i.value_normalized}{i.value_original !== i.value_normalized ? <div className="hint">as written: {i.value_original}</div> : null}</td>
      <td>
        <select className="select" aria-label={`Role of ${i.label}`} value={i.role} disabled={busy} onChange={(e) => onRole(e.target.value as Role)}>
          {ROLES.map((r) => <option key={r} value={r}>{r.replace("_", " ")}</option>)}
        </select>
      </td>
      <td>{i.edited_by_user ? <span className="tag accent">edited by user</span> : null}</td>
    </tr>
  );
}

function ReportViewer({ text, findings, pick, setPick, onAddFinding, onAddIoc }: {
  text: string; findings: ReviewFinding[]; pick: Pick | null; setPick: (p: Pick | null) => void;
  onAddFinding: () => void; onAddIoc: () => void;
}) {
  const ref = useRef<HTMLPreElement>(null);

  const parts = useMemo(() => {
    const spans = findings
      .filter((f) => !f.dropped && f.quote_start != null && f.quote_end != null)
      .map((f) => [f.quote_start as number, f.quote_end as number] as const)
      .sort((a, b) => a[0] - b[0]);
    const out: { t: string; mark: boolean }[] = [];
    let cur = 0;
    for (const [s, e] of spans) {
      if (s < cur || e > text.length) continue;
      if (s > cur) out.push({ t: text.slice(cur, s), mark: false });
      out.push({ t: text.slice(s, e), mark: true });
      cur = e;
    }
    if (cur < text.length) out.push({ t: text.slice(cur), mark: false });
    return out;
  }, [text, findings]);

  const onUp = () => {
    const sel = window.getSelection();
    const pre = ref.current;
    if (!sel || sel.rangeCount === 0 || sel.isCollapsed || !pre) return;
    if (!pre.contains(sel.anchorNode) || !pre.contains(sel.focusNode)) return;
    const r = sel.getRangeAt(0);
    const before = document.createRange();
    before.setStart(pre, 0);
    before.setEnd(r.startContainer, r.startOffset);
    const start = before.toString().length;
    const chosen = r.toString();
    setPick({ start, end: start + chosen.length, text: chosen });
  };

  return (
    <section className="rv-group">
      <h2>Report text</h2>
      <p className="hint" style={{ marginBottom: 8 }}>Highlight text below to add a finding or an indicator. Text already used by a finding is shaded.</p>
      <pre ref={ref} className="rv-text" onMouseUp={onUp} onKeyUp={onUp}>
        {parts.map((p, n) => (p.mark ? <mark key={n}>{p.t}</mark> : <span key={n}>{p.t}</span>))}
      </pre>
      <div className="row" style={{ marginTop: 10 }}>
        <button className="btn small" disabled={!pick} onClick={onAddFinding}>Add finding from selection</button>
        <button className="btn small" disabled={!pick} onClick={onAddIoc}>Add indicator from selection</button>
        {pick ? <span className="hint">{pick.text.length} characters selected</span> : <span className="hint">Nothing selected</span>}
      </div>
    </section>
  );
}

function AddFindingForm({ pick, iocs, busy, onCancel, onSubmit }: {
  pick: Pick; iocs: ReviewIoc[]; busy: boolean; onCancel: () => void;
  onSubmit: (b: { technique_id: string; severity: Severity; behavior?: string; ioc_labels: string[] }) => Promise<void>;
}) {
  const [tech, setTech] = useState("");
  const [sev, setSev] = useState<Severity>("medium");
  const [beh, setBeh] = useState("");
  const [labels, setLabels] = useState<string[]>([]);
  const toggle = (l: string) => setLabels((c) => (c.includes(l) ? c.filter((x) => x !== l) : [...c, l]));
  return (
    <section className="rv-group">
      <h2>Add a finding</h2>
      <blockquote className="rv-quote">{pick.text}</blockquote>
      <p className="hint">This text becomes the evidence quote. It cannot be edited later.</p>
      <div className="rv-edit">
        <div className="field"><label htmlFor="nf-t">ATT&amp;CK technique ID</label><input id="nf-t" className="input" value={tech} onChange={(e) => setTech(e.target.value)} placeholder="T1078" /></div>
        <div className="field">
          <label htmlFor="nf-s">Severity</label>
          <select id="nf-s" className="select" value={sev} onChange={(e) => setSev(e.target.value as Severity)}>
            <option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
          </select>
        </div>
        <div className="field"><label htmlFor="nf-b">What the attacker did (optional)</label><textarea id="nf-b" className="textarea" value={beh} onChange={(e) => setBeh(e.target.value)} /></div>
        {iocs.length > 0 ? (
          <fieldset>
            <legend className="legend">Related indicators (optional)</legend>
            <div className="row" style={{ marginTop: 6 }}>
              {iocs.map((i) => (
                <label key={i.id} className="rv-check"><input type="checkbox" checked={labels.includes(i.label)} onChange={() => toggle(i.label)} /> {i.label} · {i.value_normalized}</label>
              ))}
            </div>
          </fieldset>
        ) : null}
        <div className="row">
          <button className="btn primary small" disabled={busy || !tech.trim()} onClick={() => onSubmit({ technique_id: tech.trim().toUpperCase(), severity: sev, behavior: beh.trim() || undefined, ioc_labels: labels })}>Add finding</button>
          <button className="btn small" onClick={onCancel}>Cancel</button>
        </div>
      </div>
    </section>
  );
}

function AddIocForm({ pick, busy, onCancel, onSubmit }: {
  pick: Pick; busy: boolean; onCancel: () => void; onSubmit: (kind: string, role: Role) => Promise<void>;
}) {
  const [kind, setKind] = useState<string>("ip");
  const [role, setRole] = useState<Role>("unknown");
  return (
    <section className="rv-group">
      <h2>Add an indicator</h2>
      <blockquote className="rv-quote">{pick.text}</blockquote>
      <div className="rv-edit">
        <div className="field"><label htmlFor="ni-k">Type</label><select id="ni-k" className="select" value={kind} onChange={(e) => setKind(e.target.value)}>{KINDS.map((k) => <option key={k} value={k}>{k}</option>)}</select></div>
        <div className="field"><label htmlFor="ni-r">Role</label><select id="ni-r" className="select" value={role} onChange={(e) => setRole(e.target.value as Role)}>{ROLES.map((r) => <option key={r} value={r}>{r.replace("_", " ")}</option>)}</select></div>
        <div className="row">
          <button className="btn primary small" disabled={busy} onClick={() => onSubmit(kind, role)}>Add indicator</button>
          <button className="btn small" onClick={onCancel}>Cancel</button>
        </div>
      </div>
    </section>
  );
}

const CSS = `
.rv-card { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); padding: 16px 18px; display: grid; gap: 10px; }
.rv-head { display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap; align-items: flex-start; }
.rv-head h3 { font-size: 15px; }
.rv-tid { font-family: "IBM Plex Mono", monospace; }
.rv-beh { margin: 0; }
.rv-label { font-size: 12px; font-weight: 600; color: var(--text-2); margin-bottom: -4px; }
.rv-quote { margin: 0; padding: 8px 12px; border-left: 3px solid var(--line-strong); background: var(--sunken); font-family: "IBM Plex Mono", monospace; font-size: 12.5px; white-space: pre-wrap; overflow-wrap: anywhere; }
.rv-quote.small { margin-top: 6px; }
.rv-iocs { display: flex; gap: 6px; flex-wrap: wrap; }
.rv-foot { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; border-top: 1px solid var(--line); padding-top: 10px; }
.rv-edit { display: grid; gap: 12px; max-width: 560px; }
.rv-group { display: grid; gap: 6px; }
.rv-group h2, .rv-group summary { font-size: 15px; font-weight: 600; cursor: default; }
.rv-group summary { cursor: pointer; }
.rv-dropped { display: flex; justify-content: space-between; gap: 12px; align-items: center; padding: 8px 12px; border: 1px solid var(--line); background: var(--surface); border-radius: var(--radius); margin-top: 6px; }
.rv-text { margin: 0; padding: 14px; max-height: 340px; overflow: auto; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); font-family: "IBM Plex Mono", monospace; font-size: 12.5px; white-space: pre-wrap; overflow-wrap: anywhere; user-select: text; }
.rv-text mark { background: var(--accent-soft); color: inherit; border-radius: 2px; }
.rv-check { display: inline-flex; gap: 6px; align-items: center; font-size: 13px; }
.rv-score { font-size: 28px; font-weight: 600; color: var(--text); }
.rv-chain { margin: 6px 0 0; padding-left: 18px; display: grid; gap: 2px; }
.rv-links { margin: 8px 0 0; padding-left: 18px; display: grid; gap: 4px; }
`;
