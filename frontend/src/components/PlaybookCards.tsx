"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { EmptyState } from "@/components/ui";
import { MasterDetail, SubTabs } from "@/components/MasterDetail";
import { ApiError } from "@/lib/api";
import {
  ACTION_WORD, IMPACT_WORD, STEP_TYPE_WORD, getPlaybookFile, getPlaybooks, patchPlaybook, playbookOneUrl, playbookZipUrl,
  type PlaybookItem, type PlaybookListing, type PlaybookPatch,
} from "@/lib/playbooks";

type NumKey = "expiry_hours" | "approval_timeout_minutes" | "blocks_per_hour";
// Only the keys the server returns for this playbook are shown: a quarantine, kill, disable or isolation has no expiry.
function numKeys(item: PlaybookItem): { key: NumKey; label: string }[] {
  const per = item.rate_noun || "blocks";
  const all: { key: NumKey; label: string }[] = [
    { key: "expiry_hours", label: "Block expires after (hours)" },
    { key: "approval_timeout_minutes", label: "Approval times out after (minutes)" },
    { key: "blocks_per_hour", label: `Most ${per} per hour` },
  ];
  return all.filter((n) => item.values[n.key] !== undefined);
}

function PlaybookCard({ item, soarName, onChanged }: { item: PlaybookItem; soarName: string; onChanged: () => Promise<void> }) {
  const [name, setName] = useState(item.name);
  const [fields, setFields] = useState<Record<string, string>>(Object.fromEntries(item.fields.map((f) => [f.key, f.value])));
  const NUM_KEYS = numKeys(item);
  const [nums, setNums] = useState<Record<string, string>>(Object.fromEntries(NUM_KEYS.map((n) => [n.key, String(item.values[n.key])])));
  const [chosen, setChosen] = useState(item.action);
  const [tab, setTab] = useState<"overview" | "steps" | "file">("overview");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [code, setCode] = useState<{ text: string; filename: string } | null>(null);
  const [codeBusy, setCodeBusy] = useState(false);
  const [codeErr, setCodeErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  // The file is loaded when its tab is first opened, so the page does not fetch every file up front.
  async function openTab(next: "overview" | "steps" | "file") {
    setTab(next);
    if (next !== "file" || code || codeBusy) return;
    setCodeErr(null); setCodeBusy(true);
    try { setCode(await getPlaybookFile(item)); }
    catch (e) { setCodeErr((e as Error).message); }
    finally { setCodeBusy(false); }
  }
  async function copyCode() {
    if (!code) return;
    try { await navigator.clipboard.writeText(code.text); setCopied(true); setTimeout(() => setCopied(false), 1500); }
    catch { setCodeErr("Could not copy. Select the text and copy it by hand."); }
  }

  // Send only what really changed. The server makes a new version only for a real change.
  const patch: PlaybookPatch = {};
  if (name.trim() !== item.name) patch.name = name.trim();
  if (chosen !== item.action) patch.action = chosen;
  const changedFields = Object.fromEntries(item.fields.filter((f) => fields[f.key].trim() !== f.value).map((f) => [f.key, fields[f.key].trim()]));
  if (Object.keys(changedFields).length) patch.fields = changedFields;
  for (const n of NUM_KEYS) if (nums[n.key].trim() !== String(item.values[n.key])) patch[n.key] = Number(nums[n.key]);
  const numsBad = NUM_KEYS.some((n) => !/^\d+$/.test(nums[n.key].trim()));
  const dirty = Object.keys(patch).length > 0;

  async function save() {
    setBusy(true); setErr(null);
    try { await patchPlaybook(item.id, patch); await onChanged(); }
    catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  }

  const usedFields = item.fields.filter((f) => f.used);
  const locked = item.outdated;
  return (
    <article className="panel" style={{ padding: 16, display: "grid", gap: 14 }} aria-label={item.name}>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <strong>{item.technique_id} {item.technique_name}</strong>
        <div className="row">
          <span className="tag ok">ready</span>
          <span className={`tag ${item.action === "none" ? "neutral" : item.impact === "high" ? "high" : "medium"}`}>{ACTION_WORD[item.action] ?? item.action}</span>
          {item.outdated ? <span className="tag high">outdated</span> : null}
          {item.edited_by_user ? <span className="tag accent">edited by you</span> : null}
          <span className="tag neutral">version {item.version}</span>
        </div>
      </div>
      {item.outdated ? <div className="notice warn">The finding or the Setup answers changed after this playbook was built. It is rebuilt automatically; use “Try again” at the top if it stays like this. Editing is off until then.</div> : null}
      {item.approval_locked ? <div className="notice">This is a {IMPACT_WORD[item.impact ?? "medium"].toLowerCase()} action, so approval is always on and cannot be turned off. No answer means nothing is done.{item.never_releases_itself ? " It never undoes itself: a person releases it after investigation." : ""}</div> : null}
      {item.action_why ? <div className="hint">{item.action_why}</div> : null}
      {item.action === "none" && item.action_reason ? <div className="notice">{item.action_reason}</div> : null}
      {item.quote ? <blockquote className="hint" style={{ margin: 0, borderLeft: "3px solid var(--line)", paddingLeft: 12 }}>{item.quote}<br /><small>Report text behind this playbook. It cannot be edited.</small></blockquote> : null}

      <SubTabs label="Playbook sections" value={tab} onChange={(t) => void openTab(t)} tabs={[
        { id: "overview", label: "Overview" }, { id: "steps", label: `Steps (${item.steps.length})` }, { id: "file", label: "File" },
      ]} />
      {tab === "overview" ? (
        <>
        <div className="explain">
          <p className="headline">{item.explanation_parts.summary}</p>
          <div className="todo">
            <strong>Fill in before use</strong>
            {item.fill_in.length ? (
              <ul>
                {item.fill_in.map((b) => <li key={`${b.step_id}-${b.name}`}><span className="mono">{b.name}</span> in step {b.step_id.replace(/^s/, "")} ({b.step}): {b.what}</li>)}
              </ul>
            ) : <p style={{ margin: 0 }}>Nothing to fill in.</p>}
            <p className="hint" style={{ margin: "6px 0 0" }}>These stay empty in the file. Nothing private is typed into or stored by ThreatBridge: add them in {soarName} after you download.</p>
            {!item.rule_id_ready ? <p className="hint" style={{ margin: "6px 0 0" }}>The rule ID is empty because Stage B has no current rule for this finding. Confirm Sigma and it fills in.</p> : <p className="hint" style={{ margin: "6px 0 0" }}>Triggers on rule ID {item.rule_ids.join(", ")} from Stage B.</p>}
          </div>
        </div>

        <div style={{ display: "grid", gap: 10 }}>
        <h3 style={{ margin: 0 }}>Values you can change</h3>
        <div className="field" style={{ maxWidth: 420 }}>
          <label htmlFor={`pb-name-${item.id}`}>Playbook name</label>
          <input id={`pb-name-${item.id}`} className="input" disabled={locked} maxLength={60} value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        {item.candidates.length > 0 ? (
          <div className="field" style={{ maxWidth: 420 }}>
            <label htmlFor={`pb-action-${item.id}`}>What this playbook does</label>
            <select id={`pb-action-${item.id}`} className="select" disabled={locked} value={chosen} onChange={(e) => setChosen(e.target.value)}>
              {item.candidates.map((c) => <option key={c.action} value={c.action}>{ACTION_WORD[c.action] ?? c.label} ({IMPACT_WORD[c.impact].toLowerCase()})</option>)}
              <option value="none">{ACTION_WORD.none}</option>
            </select>
            <span className="hint">Every action here waits for approval. Changing it saves a new version.</span>
          </div>
        ) : null}
        <div className="notice">{item.field_note}</div>
        <div style={{ display: "grid", gap: 8, maxWidth: 520 }}>
          {usedFields.map((f) => (
            <div className="field" key={f.key}>
              <label htmlFor={`pb-${item.id}-${f.key}`}>{f.label}</label>
              <input id={`pb-${item.id}-${f.key}`} className="input mono" disabled={locked} spellCheck={false} maxLength={80} value={fields[f.key]} onChange={(e) => setFields((v) => ({ ...v, [f.key]: e.target.value }))} />
              <span className="hint">Common default: <span className="mono">{f.default}</span></span>
            </div>
          ))}
        </div>
        <div className="row" style={{ alignItems: "end" }}>
          {NUM_KEYS.map((n) => (
            <div className="field" key={n.key} style={{ width: 200 }}>
              <label htmlFor={`pb-${item.id}-${n.key}`}>{n.label}</label>
              <input id={`pb-${item.id}-${n.key}`} className="input" inputMode="numeric" disabled={locked} value={nums[n.key]} onChange={(e) => setNums((v) => ({ ...v, [n.key]: e.target.value }))} />
            </div>
          ))}
        </div>
        <span className="hint">{item.defaults_tag ? `Defaults: ${item.defaults_tag}. ` : ""}Approval never defaults to yes: no answer means nothing is done.</span>
        {err ? <div className="notice error" role="alert">{err}</div> : null}
        <div className="row"><button className="btn primary" disabled={!dirty || numsBad || busy || locked} onClick={() => void save()}>{busy ? "Saving…" : "Save as new version"}</button></div>
        </div>

        <details className="more">
          <summary>More detail</summary>
          <div className="more-body">
            {item.explanation_parts.sections.map((x) => <p key={x.label}><span className="label">{x.label}: </span>{x.text}</p>)}
            <p className="hint">{item.explanation_parts.note}</p>
          </div>
        </details>
        </>
      ) : null}
      {tab === "steps" ? (
        <ol style={{ margin: 0, paddingLeft: 22, display: "grid", gap: 8 }}>
          {item.steps.map((s) => (
            <li key={s.id}>
              <div className="row">
                <span>{s.name}</span>
                <span className="tag neutral">{STEP_TYPE_WORD[s.type] ?? s.type}</span>
                {s.read_only ? <span className="tag low">only reads</span> : null}
                {s.manual ? <span className="tag medium">set up by hand</span> : null}
                {s.optional ? <span className="tag neutral">optional</span> : null}
              </div>
              {s.note ? <div className="hint">{s.note}</div> : null}
            </li>
          ))}
        </ol>
      ) : null}

      {tab === "file" ? (
        <div style={{ display: "grid", gap: 8 }}>
          {codeBusy ? <p className="hint" role="status">Loading the file…</p> : null}
          {codeErr ? <div className="notice error" role="alert">{codeErr}</div> : null}
          {code ? (
            <>
              <div className="row" style={{ justifyContent: "space-between" }}>
                <span className="hint">This is the exact file you download: <span className="mono">{code.filename}</span>. Empty <span className="mono">FILL_IN</span> markers are for you to fill in after you import it.</span>
                <button className="btn small" onClick={() => void copyCode()}>{copied ? "Copied" : "Copy"}</button>
              </div>
              <pre tabIndex={0} aria-label={`Contents of ${code.filename}`} className="mono codebox" style={{ whiteSpace: "pre" }}>{code.text}</pre>
            </>
          ) : null}
        </div>
      ) : null}
      <div className="row">
        {!item.outdated ? <a className="btn small" href={playbookOneUrl(item.id)}>Download this playbook</a> : <button className="btn small" disabled>Download this playbook</button>}
      </div>
      {item.history.length ? (
        <details>
          <summary>Version history ({item.history.length})</summary>
          <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>{item.history.map((h) => <li key={h.version}>Version {h.version}: {h.name}. {h.note}.</li>)}</ul>
        </details>
      ) : null}
      <span className="hint">{item.label}</span>
    </article>
  );
}

export default function PlaybookCards({ reportId, hydrated, refreshKey }: { reportId: string | null; hydrated: boolean; refreshKey: number }) {
  const [data, setData] = useState<PlaybookListing | null>(null);
  const [error, setError] = useState<{ code: string | null; message: string } | null>(null);

  useEffect(() => {
    if (!reportId) return;
    let alive = true;
    getPlaybooks(reportId)
      .then((l) => { if (alive) { setData(l); setError(null); } })
      .catch((e: Error) => { if (alive) setError({ code: (e as ApiError).code ?? null, message: e.message }); });
    return () => { alive = false; };
  }, [reportId, refreshKey]);

  async function reload() {
    if (!reportId) return;
    try { setData(await getPlaybooks(reportId)); setError(null); }
    catch (e) { setError({ code: (e as ApiError).code ?? null, message: (e as Error).message }); }
  }

  if (!hydrated) return null;
  if (!reportId) return <EmptyState title="No report yet" action={{ href: "/", label: "Upload a report" }}>Upload a report and confirm its findings first.</EmptyState>;
  return (
    <div style={{ display: "grid", gap: 16 }}>
      {error ? (
        <div className="notice error" role="alert">
          {error.message}
          {error.code === "setup_incomplete" ? <> <Link href="/setup">Go to Setup</Link></> : null}
          {error.code === "not_confirmed" || error.code === "nothing_to_generate" ? <> <Link href="/review">Go to Review</Link></> : null}
        </div>
      ) : null}
      {!data && !error ? <p className="hint" role="status">Loading…</p> : null}
      {data && !data.generated ? (
        <div className="empty">
          <h3>No playbooks yet</h3>
          <p>One playbook is built for each high severity finding, for {data.soar_name}. They are built automatically after Setup. A playbook starts read-only (look up and notify). A block step is added only when the alert can say what to block, and every block needs approval first.</p>
          <p className="hint">If nothing appears, no finding is rated High, or the notification channel on Setup is missing. Built by code from fixed templates, so it uses no AI.</p>
        </div>
      ) : null}
      {data?.generated ? (
        <>
          {!data.built_for_soar ? <div className="notice warn">There is no ready-made file for {data.soar_name} yet. Each download is a step list to build by hand.</div> : null}
          {data.items.length === 0 ? <div className="notice">No playbook is in use. A finding was dropped or is no longer high severity.</div> : null}
          <MasterDetail label="Playbooks by finding" entries={data.items.map((i) => ({
            id: i.id, title: `${i.technique_id} ${i.technique_name}`, sub: ACTION_WORD[i.action] ?? i.action,
            tags: i.outdated ? <span className="tag high">outdated</span> : <span className="tag ok">ready</span>,
          }))}>
            {(id) => { const it = data.items.find((x) => x.id === id); return it ? <PlaybookCard key={`${it.id}-${it.version}`} item={it} soarName={data.soar_name} onChanged={reload} /> : null; }}
          </MasterDetail>
          <div className="notice">{data.label} Playbooks are downloaded and imported by you; ThreatBridge never deploys them to {data.soar_name}.</div>
          <div className="row">
            {data.ready_count > 0 && !data.any_outdated ? <a className="btn" href={playbookZipUrl(reportId)}>Download all (zip)</a> : <button className="btn" disabled>Download all (zip)</button>}
          </div>
        </>
      ) : null}
    </div>
  );
}
