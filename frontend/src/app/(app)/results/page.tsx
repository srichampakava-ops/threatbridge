"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { EmptyState, PageHeader, SeverityTag } from "@/components/ui";
import YaraDrafts from "@/components/YaraDrafts";
import PlaybookCards from "@/components/PlaybookCards";
import { MasterDetail } from "@/components/MasterDetail";
import { ApiError } from "@/lib/api";
import { SIEMS } from "@/lib/targets";
import { useFlow, useReportId } from "@/lib/flow";
import { useHydrated } from "@/lib/store";
import { useBuild, type BuildStep } from "@/lib/useBuild";
import { FLAG_LABEL, ORIGIN_LABEL, getRules, patchRule, type DraftRule, type RuleListing, type RulePatch } from "@/lib/rules";
import { ARTIFACT_WORDS, BUILT_SIEMS, CONVERSION_TAG, downloadAllUrl, downloadEverything, downloadOneUrl, downloadZipUrl, getSiemRules, putSiemStart, type SiemItem, type SiemListing } from "@/lib/siem";

type Stage = 1 | 2 | 3;

const STAGES: { id: Stage; label: string }[] = [
  { id: 1, label: "Stage A: Rule drafts" },
  { id: 2, label: "Stage B: SIEM rules" },
  { id: 3, label: "Stage C: Playbooks" },
];

const DRAFTS = [
  { id: "sigma", label: "Sigma" },
  { id: "yara", label: "YARA" },
];

const STATUS_TAG: Record<string, { text: string; tone: string }> = {
  ready: { text: "ready", tone: "ok" }, no_telemetry: { text: "no telemetry", tone: "medium" },
  skipped: { text: "skipped", tone: "neutral" }, failed: { text: "failed", tone: "high" },
};

const STEP_TONE: Record<string, { text: string; tone: string }> = {
  waiting: { text: "waiting", tone: "neutral" }, working: { text: "working…", tone: "accent" }, done: { text: "done", tone: "ok" },
  skipped: { text: "nothing to do", tone: "neutral" }, failed: { text: "failed", tone: "high" },
};

function ItemStatusKey() {
  return (
    <details className="more">
      <summary>What do the statuses mean?</summary>
      <ul className="legend-list" style={{ marginTop: 10 }}>
        <li style={{ gridTemplateColumns: "110px 1fr" }}><span className="tag ok">ready</span>Built and ready to review.</li>
        <li style={{ gridTemplateColumns: "110px 1fr" }}><span className="tag medium">no telemetry</span>You answered No to the log question.</li>
        <li style={{ gridTemplateColumns: "110px 1fr" }}><span className="tag neutral">skipped</span>Nothing is generated for this finding.</li>
        <li style={{ gridTemplateColumns: "110px 1fr" }}><span className="tag high">failed</span>Generation failed. The reason is shown.</li>
      </ul>
    </details>
  );
}

// ---------- Stage A: one Sigma rule ----------

function RuleCard({ rule, onChanged, onError }: { rule: DraftRule; onChanged: () => Promise<void>; onError: (m: string | null) => void }) {
  const [vals, setVals] = useState<Record<string, string>>({});
  const [scope, setScope] = useState(rule.scope);
  const [nums, setNums] = useState({
    threshold: String(rule.numbers?.threshold ?? ""), window_minutes: String(rule.numbers?.window_minutes ?? ""),
    repeat_limit_per_hour: String(rule.numbers?.repeat_limit_per_hour ?? ""),
  });
  const [busy, setBusy] = useState(false);

  const changedValues = Object.fromEntries(rule.values.filter((v) => vals[v.path] !== undefined && vals[v.path] !== v.text).map((v) => [v.path, vals[v.path]]));
  const body: RulePatch = {};
  if (Object.keys(changedValues).length) body.values = changedValues;
  if (scope.trim() !== rule.scope) body.scope = scope.trim();
  if (rule.numbers) {
    for (const k of ["threshold", "window_minutes", "repeat_limit_per_hour"] as const) {
      if (nums[k] !== String(rule.numbers[k])) body[k] = Number(nums[k]);
    }
  }
  const dirty = Object.keys(body).length > 0;
  const numbersBad = (["threshold", "window_minutes", "repeat_limit_per_hour"] as const).some((k) => body[k] !== undefined && !Number.isInteger(body[k]));

  async function save() {
    setBusy(true);
    try { await patchRule(rule.id, body); onError(null); await onChanged(); } catch (e) { onError((e as Error).message); } finally { setBusy(false); }
  }

  const st = STATUS_TAG[rule.status];
  const ex = rule.explanation;
  const NUM = [
    { k: "threshold" as const, label: "Alert after this many matches", hint: "1 means every match." },
    { k: "window_minutes" as const, label: "Within (minutes)", hint: "Time window for counting." },
    { k: "repeat_limit_per_hour" as const, label: "Alerts per hour, at most", hint: "Repeat-alert limit." },
  ];
  return (
    <article className="panel" style={{ padding: 16, display: "grid", gap: 14 }} aria-label={rule.title || rule.technique_id}>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <div className="row">
          <strong className="mono">{rule.technique_id}</strong><span>{rule.technique_name}</span>
          {rule.severity ? <SeverityTag level={rule.severity} /> : null}
        </div>
        <div className="row">
          <span className={`tag ${st.tone}`}>{st.text}</span>
          {rule.outdated && rule.status !== "skipped" ? <span className="tag high">outdated</span> : null}
          {rule.edited_by_user ? <span className="tag accent">edited by you</span> : null}
          <span className="tag neutral">version {rule.version}</span>
        </div>
      </div>
      {rule.status !== "ready" ? (
        <div className={`notice ${rule.status === "failed" ? "error" : "warn"}`}>
          {rule.status === "no_telemetry" ? <>No rule was built because you said this log is not collected. {rule.status_note}</> : rule.status_note}
        </div>
      ) : null}
      {rule.quote ? <blockquote className="hint" style={{ margin: 0, borderLeft: "3px solid var(--line)", paddingLeft: 12 }}>{rule.quote}<br /><small>Report text behind this rule. It cannot be edited.</small></blockquote> : null}

      {rule.status === "ready" ? (
        <>
          {ex ? (
            <div className="explain">
              {ex.summary ? <p className="headline">{ex.summary}</p> : null}
              {ex.why ? <p><span className="label">Why it matters: </span>{ex.why}</p> : null}
              {ex.do_before_use.length ? (
                <div className="todo"><strong>Do before use</strong><ul>{ex.do_before_use.map((t) => <li key={t}>{t}</li>)}</ul></div>
              ) : null}
            </div>
          ) : null}
          <div className="row">
            {rule.flags.filter((f) => FLAG_LABEL[f]).map((f) => <span key={f} className={`tag ${FLAG_LABEL[f].tone}`}>{FLAG_LABEL[f].text}</span>)}
            {rule.logsource_label ? <span className="tag neutral">Log source: {rule.logsource_label}</span> : null}
          </div>
          <div style={{ display: "grid", gap: 10 }}>
            <span className="legend">Values you can edit</span>
            {rule.values.map((v) => (
              <div className="field" key={v.path}>
                <label htmlFor={`${rule.id}-${v.path}`}>{v.label} <span className="tag neutral">{ORIGIN_LABEL[v.origin]}</span></label>
                <input id={`${rule.id}-${v.path}`} className="input mono" value={vals[v.path] ?? v.text} onChange={(e) => setVals((s) => ({ ...s, [v.path]: e.target.value }))} />
              </div>
            ))}
            <div className="field">
              <label htmlFor={`${rule.id}-scope`}>Applies to <span className="tag neutral">{rule.scope_is_own ? "only this rule" : "from Setup"}</span></label>
              <input id={`${rule.id}-scope`} className="input mono" value={scope} onChange={(e) => setScope(e.target.value)} placeholder="Empty means all machines that send these logs" autoComplete="off" spellCheck={false} />
              <span className="hint">Machine names, IP addresses, subnets and wildcards. {rule.scope_is_own ? <>Setup says: {rule.report_scope ? <span className="mono">{rule.report_scope}</span> : "all machines"}.</> : "This starts from the scope you gave on Setup. Change it to apply only to this rule."}</span>
            </div>
            <div className="row" style={{ alignItems: "flex-start" }}>
              {NUM.map((n) => (
                <div className="field" key={n.k} style={{ width: 200 }}>
                  <label htmlFor={`${rule.id}-${n.k}`}>{n.label}</label>
                  <input id={`${rule.id}-${n.k}`} className="input" inputMode="numeric" value={nums[n.k]} onChange={(e) => setNums((s) => ({ ...s, [n.k]: e.target.value }))} />
                  <span className="hint">{n.hint}</span>
                </div>
              ))}
            </div>
          </div>
          {rule.notes.length ? <div className="notice warn"><strong>Removed by the safety checks:</strong> {rule.notes.join(" ")}</div> : null}
          <div className="row">
            <button className="btn primary small" disabled={!dirty || busy || numbersBad} onClick={() => void save()}>{busy ? "Saving…" : "Save as new version"}</button>
            {numbersBad ? <span className="hint" role="alert">Numbers must be whole numbers.</span> : null}
          </div>
          <details className="more">
            <summary>More detail</summary>
            <div className="more-body">
              {ex ? ex.details.map((d) => <p key={d.label}><span className="label">{d.label}: </span>{d.text}</p>) : null}
              {ex ? <p className="hint">{ex.note}</p> : null}
              <span className="legend">Sigma text</span>
              <pre className="mono codebox" tabIndex={0} aria-label="Sigma rule text">{rule.sigma}</pre>
              {rule.history.length ? <span className="hint">Earlier versions kept: {rule.history.map((h) => `v${h.version}`).join(", ")}.</span> : null}
              <span className="hint">{rule.label}. Every save creates a new version.</span>
            </div>
          </details>
        </>
      ) : null}
    </article>
  );
}

// ---------- Stage B: one SIEM rule ----------

function SiemCard({ item, siemId }: { item: SiemItem; siemId: string }) {
  const words = ARTIFACT_WORDS[siemId] ?? ARTIFACT_WORDS.wazuh;
  const text = item.xml ?? item.artifact ?? null;
  const tag = CONVERSION_TAG[item.label] ?? CONVERSION_TAG.failed;
  const product = siemId === "splunk" ? "Splunk" : siemId === "sentinel" ? "Sentinel" : siemId === "qradar" ? "QRadar" : "Kibana";
  return (
    <article className="panel" style={{ padding: 16, display: "grid", gap: 14 }} aria-label={item.title || item.technique_id}>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <div className="row"><strong>{item.title.startsWith(item.technique_id) ? item.title : `${item.technique_id} ${item.title}`}</strong></div>
        <div className="row">
          <span className={`tag ${tag.tone}`}>{tag.text}</span>
          {item.outdated ? <span className="tag high">outdated</span> : null}
          <span className="tag neutral">version {item.version}</span>
        </div>
      </div>
      {item.status === "failed" ? <div className="notice error">This rule was not built. {item.status_note}</div> : null}
      {item.outdated && item.status === "ready" ? <div className="notice warn">The Sigma draft or the scope changed after this rule was written. Confirm Sigma again in Stage A and only this rule is redone.</div> : null}
      {item.notes.length ? (
        <div className="notice warn"><strong>{item.label === "partly" ? "What was dropped or must be set by hand:" : "Notes:"}</strong>
          <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>{item.notes.map((n) => <li key={n}>{n}</li>)}</ul>
        </div>
      ) : null}
      {item.quote ? <blockquote className="hint" style={{ margin: 0, borderLeft: "3px solid var(--line)", paddingLeft: 12 }}>{item.quote}<br /><small>Report text behind this rule. It cannot be edited.</small></blockquote> : null}
      {item.name ? <p className="hint" style={{ margin: 0 }}>Name in {product}: <span className="mono">{item.name}</span></p> : null}
      {item.rules.length ? (
        <table className="table">
          <thead><tr><th>Rule ID</th><th>Level</th><th>Role</th><th>Count rule</th></tr></thead>
          <tbody>
            {item.rules.map((r) => (
              <tr key={r.id}>
                <td className="mono">{r.id}</td><td>{r.level}</td><td>{r.role}</td>
                <td>{r.frequency ? `${r.frequency} matches in ${r.timeframe ?? "?"} s${r.ignore ? `, then quiet for ${r.ignore} s` : ""}` : "no"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      {text ? (
        <>
          <pre className="mono codebox" tabIndex={0} aria-label={words.show}>{text}</pre>
          <div className="row"><a className="btn small" href={downloadOneUrl(item.id)}>Download this rule</a></div>
        </>
      ) : null}
      <span className="hint">{item.tag}. Read-only: to change a rule, edit the Sigma in Stage A and confirm again, or edit the downloaded file.</span>
    </article>
  );
}

function SiemStage({ reportId, siemId, siemName, tick, onNext }: { reportId: string | null; siemId: string; siemName: string; tick: number; onNext: () => void }) {
  const [data, setData] = useState<SiemListing | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [errCode, setErrCode] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [start, setStart] = useState<string | null>(null);

  useEffect(() => {
    if (!reportId || !BUILT_SIEMS.includes(siemId)) return;
    let alive = true;
    getSiemRules(reportId)
      .then((l) => { if (alive) { setData(l); setError(null); setErrCode(null); } })
      .catch((e: Error) => { if (alive) { setError(e.message); setErrCode((e as ApiError).code ?? null); } });
    return () => { alive = false; };
  }, [reportId, siemId, tick]);

  async function saveStart(n: number) {
    if (!reportId) return;
    setBusy(true);
    try { setData(await putSiemStart(reportId, n)); setError(null); setErrCode(null); setStart(null); }
    catch (e) { setError((e as Error).message); setErrCode((e as ApiError).code ?? null); }
    finally { setBusy(false); }
  }

  if (!BUILT_SIEMS.includes(siemId)) {
    return <EmptyState title={`${siemName} rules are not built yet`}>Wazuh, Splunk, Elastic, Sentinel and QRadar rules are built so far. The other SIEMs come later. The Sigma from Stage A is still yours to use.</EmptyState>;
  }
  const isWazuh = siemId === "wazuh";
  const words = ARTIFACT_WORDS[siemId];
  if (!reportId) return <EmptyState title="No report yet" action={{ href: "/", label: "Upload a report" }}>Upload a report, confirm its findings and finish Setup first.</EmptyState>;

  const startNum = start ?? String(data?.rule_id_start ?? "");
  const startChanged = isWazuh && data !== null && startNum !== String(data.rule_id_start);
  const startBad = isWazuh && !/^\d+$/.test(startNum);
  const confirmed = data?.sigma_confirmed ?? false;

  return (
    <div style={{ display: "grid", gap: 20 }}>
      {error ? (
        <div className="notice error" role="alert">
          {error}
          {errCode === "sigma_not_confirmed" ? <> Confirm Sigma in Stage A.</> : null}
          {errCode === "not_confirmed" ? <> <Link href="/review">Go to Review</Link></> : null}
        </div>
      ) : null}
      {data && !confirmed ? <div className="notice warn">{siemName} rules are built as soon as you confirm Sigma in Stage A. {isWazuh ? "The AI writes each Wazuh rule from the confirmed Sigma, and code checks it." : `Code converts each confirmed Sigma rule to ${siemName}. No AI is used in this step.`}</div> : null}
      {data && confirmed && !data.converted ? (
        <div className="empty">
          <h3>No {siemName} rules yet</h3>
          <p>They are built automatically when you confirm Sigma. If this stays empty, use “Try again” at the top of the page.</p>
        </div>
      ) : null}
      {data?.converted ? (
        <MasterDetail label={`${siemName} rules by finding`} entries={data.items.map((i) => {
          const t = CONVERSION_TAG[i.label] ?? CONVERSION_TAG.failed;
          return {
            id: i.id, title: i.title.startsWith(i.technique_id) ? i.title : `${i.technique_id} ${i.title}`,
            tags: <><span className={`tag ${t.tone}`}>{t.text}</span>{i.outdated ? <span className="tag high">outdated</span> : null}</>,
          };
        })}>
          {(id) => { const it = data.items.find((x) => x.id === id); return it ? <SiemCard key={`${it.id}-${it.version}`} item={it} siemId={siemId} /> : null; }}
        </MasterDetail>
      ) : null}
      {data && isWazuh && data.id_range && data.rule_id_start !== null ? (
        <div className="field" style={{ maxWidth: 360 }}>
          <label htmlFor="startid">Rule ID start number</label>
          <input id="startid" className="input mono" inputMode="numeric" value={startNum} onChange={(e) => setStart(e.target.value)} />
          <span className="hint">Allowed range {data.id_range[0]} to {data.id_range[1]}. IDs count up across all rules. Next free ID: {data.next_free_id}. The playbook’s {"{RULE_ID}"} placeholder follows it.</span>
          {startBad ? <span className="hint" role="alert">Use digits only.</span> : null}
          {data.id_problem ? <span className="hint" role="alert">{data.id_problem}</span> : null}
          <div className="row"><button className="btn small" disabled={!startChanged || startBad || busy} onClick={() => void saveStart(Number(startNum))}>Save start number</button></div>
        </div>
      ) : null}
      <div className="notice">{data?.label ?? "AI-written, untested draft. Edit before use."} For structural fixes, download the file, edit it, and import it into your own tool.{isWazuh ? <> To send the rules to your Wazuh, go to <Link href="/deploy">Deploy</Link>.</> : <> To send them to your {siemName}, or to see the steps for importing by hand, go to <Link href="/deploy">Deploy</Link>.</>}</div>
      <div className="action-bar">
        <div className="row">
          {(data?.xml_all || data?.artifact_all) && data.id_ok && !data.any_outdated && reportId ? (
            <>
              <a className="btn" href={downloadAllUrl(reportId)}>{words.all}</a>
              <a className="btn" href={downloadZipUrl(reportId)}>Download zip</a>
            </>
          ) : <button className="btn" disabled>{words.all}</button>}
        </div>
        <button className="btn primary" onClick={onNext}>Continue to playbooks</button>
      </div>
    </div>
  );
}

// ---------- the one place that shows what is being built ----------

function BuildStrip({ steps, busy, onRetry }: { steps: BuildStep[]; busy: boolean; onRetry: () => void }) {
  const failed = steps.filter((s) => s.status === "failed");
  const notes = steps.filter((s) => (s.status === "failed" || s.status === "skipped") && s.note);
  return (
    <div className="build" role="status" aria-live="polite">
      <div className="row" style={{ justifyContent: "space-between" }}>
        <strong>{busy ? "Working… keep this page open" : failed.length ? "Something needs attention" : steps.some((x) => x.status === "waiting") ? "The drafts are built. Next: confirm Sigma in Stage A." : "Everything is built"}</strong>
        {!busy && failed.length ? <button className="btn small" onClick={onRetry}>Try again</button> : null}
      </div>
      <ul className="build-steps">
        {steps.map((s) => { const t = STEP_TONE[s.status]; return <li key={s.key}><span className={`tag ${t.tone}`}>{t.text}</span>{s.label}</li>; })}
      </ul>
      {busy ? <span className="hint">The AI steps can take up to a minute each. Nothing is sent anywhere except the AI provider.</span> : null}
      {notes.map((s) => (
        <div key={s.key} className={`notice ${s.status === "failed" ? "error" : ""}`} role={s.status === "failed" ? "alert" : undefined}>
          <strong>{s.label}:</strong> {s.note}
          {s.code === "setup_incomplete" ? <> <Link href="/setup">Go to Setup</Link></> : null}
          {s.code === "not_confirmed" || s.code === "nothing_to_generate" ? <> <Link href="/review">Go to Review</Link></> : null}
        </div>
      ))}
    </div>
  );
}

export default function ResultsPage() {
  const flow = useFlow();
  const hydrated = useHydrated();
  const reportId = useReportId();
  const siem = SIEMS.find((s) => s.id === (flow?.siem ?? "wazuh"))!;
  const { steps, started, busy, tick, build, retry } = useBuild(reportId, siem.id);
  const [listing, setListing] = useState<RuleListing | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [errCode, setErrCode] = useState<string | null>(null);
  const [stage, setStage] = useState<Stage>(1);
  const [draft, setDraft] = useState("sigma");
  const [zipBusy, setZipBusy] = useState(false);
  const askedDrafts = useRef<string | null>(null);
  const askedConvert = useRef<string | null>(null);

  const reload = useCallback(async () => {
    if (!reportId) return;
    try { setListing(await getRules(reportId)); setError(null); setErrCode(null); }
    catch (e) { setError((e as Error).message); setErrCode((e as ApiError).code ?? null); }
  }, [reportId]);
  // Loads on open and again after every build.
  useEffect(() => {
    if (!reportId) return;
    let alive = true;
    getRules(reportId)
      .then((l) => { if (alive) { setListing(l); setError(null); setErrCode(null); } })
      .catch((e: Error) => { if (alive) { setError(e.message); setErrCode((e as ApiError).code ?? null); } });
    return () => { alive = false; };
  }, [reportId, tick]);

  // Nothing built yet, or the findings changed: build by itself, once per visit. A failure shows "Try again" instead of looping.
  useEffect(() => {
    if (!reportId || !listing || busy || askedDrafts.current === reportId) return;
    if (listing.generated && !listing.any_outdated) return;
    askedDrafts.current = reportId;
    void build("drafts");
  }, [reportId, listing, busy, build]);

  // Sigma already confirmed but the SIEM rules are missing or old: convert by itself, once per visit.
  useEffect(() => {
    if (!reportId || !listing?.confirmed || busy || askedConvert.current === reportId || !BUILT_SIEMS.includes(siem.id)) return;
    askedConvert.current = reportId;
    getSiemRules(reportId).then((l) => { if (!l.converted || l.any_outdated) void build("convert"); }).catch(() => { /* the Stage B tab shows the reason */ });
  }, [reportId, listing, busy, siem.id, build]);

  async function zipAll() {
    if (!reportId) return;
    setZipBusy(true);
    try { await downloadEverything(reportId); setError(null); setErrCode(null); }
    catch (e) { setError((e as Error).message); setErrCode((e as ApiError).code ?? null); }
    finally { setZipBusy(false); }
  }

  const needsBuild = !!listing && (!listing.generated || listing.any_outdated);

  return (
    <>
      <PageHeader title="Results" actions={<button className="btn" disabled={!reportId || zipBusy} onClick={() => void zipAll()}>{zipBusy ? "Preparing…" : "Download everything (zip)"}</button>}>
        Every rule links back to a finding and the report text behind it. Everything here is an untested draft.
      </PageHeader>
      {error ? (
        <div className="notice error" role="alert" style={{ marginTop: 16 }}>
          {error}
          {errCode === "setup_incomplete" ? <> <Link href="/setup">Go to Setup</Link></> : null}
          {errCode === "not_confirmed" ? <> <Link href="/review">Go to Review</Link></> : null}
        </div>
      ) : null}
      {started ? <div style={{ marginTop: 16 }}><BuildStrip steps={steps} busy={busy} onRetry={() => void retry()} /></div> : null}
      {!started && !busy && needsBuild ? (
        <div className="notice warn" style={{ marginTop: 16 }}>Nothing is built yet for this report. <button className="btn small" onClick={() => void build("drafts")}>Build now</button></div>
      ) : null}
      <div className="seg" role="tablist" aria-label="Results stage" style={{ margin: "20px 0" }}>
        {STAGES.map((s) => (
          <button key={s.id} role="tab" aria-selected={stage === s.id} onClick={() => setStage(s.id)}>{s.label}</button>
        ))}
      </div>

      {stage === 1 ? (
        <div style={{ display: "grid", gap: 20 }}>
          <div className="tabs" role="tablist" aria-label="Draft type">
            {DRAFTS.map((x) => <button key={x.id} role="tab" aria-selected={draft === x.id} onClick={() => setDraft(x.id)}>{x.label}</button>)}
          </div>
          {draft === "yara" ? <YaraDrafts reportId={reportId} hydrated={hydrated} refreshKey={tick} /> : !hydrated ? null : !reportId ? (
            <EmptyState title="No report yet" action={{ href: "/", label: "Upload a report" }}>Upload a report, confirm its findings and finish Setup first.</EmptyState>
          ) : !listing ? (
            error ? null : <p className="hint" role="status">Loading…</p>
          ) : !listing.generated ? (
            <div className="empty">
              <h3>No Sigma drafts yet</h3>
              <p>Sigma is the master copy of every rule. Only the highlighted values, the scope and the three numbers can be edited, and every save creates a new version. The drafts are built automatically after Setup.</p>
            </div>
          ) : (
            <MasterDetail label="Sigma rules by finding" entries={listing.rules.map((r) => ({
              id: r.id, title: `${r.technique_id} ${r.technique_name}`,
              tags: <>{r.severity ? <SeverityTag level={r.severity} /> : null}<span className={`tag ${STATUS_TAG[r.status].tone}`}>{STATUS_TAG[r.status].text}</span>{r.outdated && r.status !== "skipped" ? <span className="tag high">outdated</span> : null}</>,
            }))}>
              {(id) => { const r = listing.rules.find((x) => x.id === id); return r ? <RuleCard key={`${r.id}-${r.version}`} rule={r} onChanged={reload} onError={setError} /> : null; }}
            </MasterDetail>
          )}
          {draft === "sigma" && listing?.generated ? <ItemStatusKey /> : null}
          <div className="action-bar">
            <p>{listing?.confirmed ? "Sigma is confirmed." : `Confirming Sigma builds the ${siem.name} rules from it. If you change a value, confirm again and only the changed rules are rebuilt.`}</p>
            {listing?.confirmed ? <span className="tag ok" role="status">Confirmed</span> : (
              <button className="btn primary" disabled={!listing?.can_confirm || busy} onClick={() => void build("confirm")}>{busy ? "Working…" : "Confirm Sigma"}</button>
            )}
          </div>
        </div>
      ) : null}

      {stage === 2 ? (
        hydrated ? <SiemStage reportId={reportId} siemId={siem.id} siemName={siem.name} tick={tick} onNext={() => setStage(3)} /> : null
      ) : null}

      {stage === 3 ? (
        <div style={{ display: "grid", gap: 20 }}>
          <PlaybookCards reportId={reportId} hydrated={hydrated} refreshKey={tick} />
          <div className="action-bar">
            <p>Playbooks are downloads only. Approving moves on to the Deploy page for the SIEM rules.</p>
            <Link className="btn primary" href="/deploy">Approve for deploy</Link>
          </div>
        </div>
      ) : null}
    </>
  );
}
