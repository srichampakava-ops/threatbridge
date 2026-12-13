"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { EmptyState, PageHeader, Section } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { useFlow, useReportId } from "@/lib/flow";
import { useHydrated } from "@/lib/store";
import { SIEMS } from "@/lib/targets";
import { DEPLOY_STATUS, deployOther, deployWazuh, getDeployments, getSiemRules, type DeployResult, type DeploymentRecord, type OtherDeployResult, type SiemListing } from "@/lib/siem";

// Steps for the SIEMs that ThreatBridge cannot send rules to yet. Written from the vendors' usual menus, not tested in a real tool.
const KIND_WORD: Record<string, string> = { wazuh: "Wazuh rules", splunk: "Splunk searches", elastic: "Elastic rules", sentinel: "Sentinel rules", qradar: "QRadar check" };
const IMPORT_STEPS: Record<string, { file: string; steps: string[]; note: string }> = {
  splunk: {
    file: "the Splunk searches file from Results, Stage B",
    steps: ["Open the downloaded file and read each saved search. Every search is created disabled.", "Copy the stanzas into the savedsearches.conf file of the Splunk app you use (its local folder), or recreate each one under Settings > Searches, reports, and alerts.", "Reload the configuration or restart Splunk, then enable one search at a time and watch it on test data."],
    note: "You can also send them from the form above.",
  },
  elastic: {
    file: "the Elastic rules file (.ndjson) from Results, Stage B",
    steps: ["In Kibana open Security > Rules > Detection rules.", "Choose Import rules and pick the downloaded .ndjson file.", "Every rule arrives disabled. Check the data view, then enable one rule at a time."],
    note: "You can also send them from the form above.",
  },
  sentinel: {
    file: "the Sentinel template (.json) from Results, Stage B",
    steps: ["In Microsoft Sentinel open Analytics.", "Choose Import and pick the downloaded template, or deploy it as an ARM template to your resource group.", "Every rule is created disabled. Set your workspace and table, then enable one rule at a time."],
    note: "You can also send them from the form above.",
  },
  qradar: {
    file: "the QRadar searches file from Results, Stage B",
    steps: ["In QRadar open Log Activity and choose Advanced Search.", "Paste one search at a time and run it on a recent time range.", "If it finds what you expect, build a rule from it in the QRadar rule wizard."],
    note: "QRadar cannot create a rule from a file, so this stays a by-hand step. The form above only checks the search text.",
  },
};

function ImportGuide({ siemId, siemName }: { siemId: string; siemName: string }) {
  const g = IMPORT_STEPS[siemId];
  return (
    <Section title={`Import into ${siemName} by hand`} note="Download the rules on the Results page and follow these steps.">
      {g ? (
        <>
          <p>Use {g.file}.</p>
          <ol style={{ margin: 0, paddingLeft: 22, display: "grid", gap: 6 }}>{g.steps.map((t) => <li key={t}>{t}</li>)}</ol>
          <div className="notice">{g.note} These steps are written from the usual menus and have not been tried in a real {siemName}.</div>
        </>
      ) : <p>Download the rules on the Results page and import them into your tool yourself.</p>}
      <div className="row"><Link className="btn" href="/results">Go to Results</Link></div>
    </Section>
  );
}


// ---- Splunk, Elastic, Sentinel and QRadar: one generic form per tool ----
interface FormField { key: string; label: string; secret?: boolean; optional?: boolean; placeholder?: string; hint?: string; initial?: string }
interface FormSpec { product: string; section: string; note: string; fields: FormField[]; button: string; approve: string; approveNote: string; ok: (v: Record<string, string>) => boolean }
const hasUrl = (v: Record<string, string>) => /^https:\/\/\S+$/.test((v.url ?? "").trim());
const FORMS: Record<string, FormSpec> = {
  splunk: {
    product: "Splunk", section: "Your Splunk", note: "The management address (port 8089), reachable from the computer that runs the backend.", button: "Create the searches in Splunk",
    approve: "I approve creating saved searches in my Splunk", approveNote: "Each search is created with its schedule off. A search that already has the same name is updated.",
    fields: [
      { key: "url", label: "Address", placeholder: "https://192.168.1.20:8089", hint: "https only." },
      { key: "username", label: "Username" }, { key: "password", label: "Password", secret: true },
      { key: "app", label: "App", optional: true, initial: "search", hint: "The Splunk app that will hold the searches. “search” is the standard one." },
    ],
    ok: (v) => hasUrl(v) && !!v.username?.trim() && !!v.password,
  },
  elastic: {
    product: "Elastic", section: "Your Kibana", note: "The Kibana address (port 5601, or your Elastic Cloud Kibana address). Give a user name and password, or an API key.", button: "Import the rules into Kibana",
    approve: "I approve importing detection rules into my Kibana", approveNote: "Every rule is imported switched off. A rule with the same ID is replaced.",
    fields: [
      { key: "url", label: "Address", placeholder: "https://192.168.1.30:5601", hint: "https only." },
      { key: "username", label: "Username", optional: true }, { key: "password", label: "Password", secret: true, optional: true },
      { key: "api_key", label: "API key (instead of a user name and password)", secret: true, optional: true },
      { key: "space", label: "Kibana space", optional: true, hint: "Leave empty for the default space." },
    ],
    ok: (v) => hasUrl(v) && (!!v.api_key || (!!v.username?.trim() && !!v.password)),
  },
  sentinel: {
    product: "Microsoft Sentinel", section: "Your Azure workspace", note: "An app registration (service principal) with the Microsoft Sentinel Contributor role on the workspace. The address is fixed: Azure.", button: "Create the rules in Sentinel",
    approve: "I approve creating analytics rules in my Sentinel workspace", approveNote: "Every rule is created disabled. A rule with the same ID is updated.",
    fields: [
      { key: "tenant_id", label: "Tenant ID", hint: "Directory (tenant) ID." }, { key: "client_id", label: "Client ID", hint: "Application (client) ID of the app registration." },
      { key: "client_secret", label: "Client secret", secret: true },
      { key: "subscription_id", label: "Subscription ID" }, { key: "resource_group", label: "Resource group" }, { key: "workspace", label: "Workspace name" },
    ],
    ok: (v) => ["tenant_id", "client_id", "client_secret", "subscription_id", "resource_group", "workspace"].every((k) => !!v[k]?.trim()),
  },
  qradar: {
    product: "QRadar", section: "Your QRadar console", note: "QRadar cannot create a rule from a file, so this only checks that your console accepts each search. Nothing is created.", button: "Check the searches in QRadar",
    approve: "I approve running a check on my QRadar console", approveNote: "Each search is submitted to see whether its syntax is accepted, then cancelled.",
    fields: [
      { key: "url", label: "Address", placeholder: "https://192.168.1.40", hint: "https only." },
      { key: "token", label: "Authorized service token", secret: true, hint: "Created under Admin > Authorized Services. It needs permission to run searches." },
    ],
    ok: (v) => hasUrl(v) && !!v.token,
  },
};

function OtherDeploy({ reportId, siemId, siemName, onDone }: { reportId: string; siemId: string; siemName: string; onDone: () => void }) {
  const spec = FORMS[siemId];
  const [rules, setRules] = useState<SiemListing | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [vals, setVals] = useState<Record<string, string>>(() => Object.fromEntries(spec.fields.map((f) => [f.key, f.initial ?? ""])));
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ code: string; message: string } | null>(null);
  const [result, setResult] = useState<OtherDeployResult | null>(null);

  useEffect(() => {
    let alive = true;
    getSiemRules(reportId)
      .then((l) => { if (alive) { setRules(l); setLoadError(null); } })
      .catch((e: Error) => { if (alive) setLoadError(e.message); });
    return () => { alive = false; };
  }, [reportId, siemId]);

  const ready = rules?.items.filter((i) => i.status === "ready" && i.artifact) ?? [];
  const canDeploy = ready.length > 0 && !rules?.any_outdated && spec.ok(vals) && confirm && !busy;

  async function submit() {
    setBusy(true); setError(null); setResult(null);
    const body: Record<string, string | boolean> = { confirm };
    for (const f of spec.fields) { const v = f.secret ? vals[f.key] : vals[f.key].trim(); if (v) body[f.key] = v; }
    try { setResult(await deployOther(reportId, siemId, body)); }
    catch (e) { setError({ code: (e as ApiError).code ?? "error", message: (e as Error).message }); }
    finally {
      // secrets are never kept on this page after a try
      setVals((s) => Object.fromEntries(Object.entries(s).map(([k, v]) => [k, spec.fields.find((f) => f.key === k)?.secret ? "" : v])));
      setBusy(false); onDone();
    }
  }

  const st = result ? DEPLOY_STATUS[result.status] : null;
  return (
    <>
      <Section title="What will be sent">
        {loadError ? <div className="notice error" role="alert">{loadError}</div> : null}
        {!rules && !loadError ? <p className="hint" role="status">Loading…</p> : null}
        {rules && ready.length === 0 ? (
          <EmptyState title={`No ${siemName} rules to send`} action={{ href: "/results", label: "Go to Results" }}>Confirm Sigma on the Results page first. The {siemName} rules are built from it automatically.</EmptyState>
        ) : null}
        {rules && ready.length > 0 ? (
          <>
            <p>{ready.length} rule{ready.length === 1 ? "" : "s"}: {ready.map((i) => i.name ?? i.title).join("; ")}.</p>
            {rules.any_outdated ? <div className="notice warn">Some rules are outdated. <Link href="/results">Confirm Sigma again on Results</Link> before deploying.</div> : null}
            <div className="notice warn">Written by code from the confirmed Sigma. Untested: review the rules on the Results page first.</div>
          </>
        ) : null}
      </Section>

      <Section title={spec.section} note={spec.note}>
        {spec.fields.map((f) => (
          <div className="field" key={f.key}>
            <label htmlFor={`f-${f.key}`}>{f.label}{f.optional ? <span className="hint"> (optional)</span> : null}</label>
            <input id={`f-${f.key}`} className={`input${f.secret ? "" : " mono"}`} type={f.secret ? "password" : "text"} value={vals[f.key]} placeholder={f.placeholder}
              onChange={(e) => setVals((s) => ({ ...s, [f.key]: e.target.value }))} autoComplete={f.secret ? "new-password" : "off"} spellCheck={false} />
            {f.key === "url" && vals.url && !hasUrl(vals) ? <span className="hint" role="alert" style={{ color: "var(--high)" }}>Use an https address with no spaces.</span>
              : f.hint ? <span className="hint">{f.hint}</span> : null}
          </div>
        ))}
        {siemId !== "sentinel" ? <div className="hint">Private network addresses work only if the backend allows them (DEPLOY_ALLOW_PRIVATE_TARGETS in .env). Loopback and link-local addresses are always refused.</div> : null}
        <label className="choice" style={{ border: "1px solid var(--line)", borderRadius: 4, background: "var(--surface)" }}>
          <input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} />
          <span>{spec.approve}<small>{spec.approveNote}</small></span>
          <span />
        </label>
        <div className="notice">Passwords, keys and tokens are typed each time. They are used once, never stored and never logged, and this page clears them after every try.</div>
        <div className="row"><button className="btn primary" disabled={!canDeploy} onClick={() => void submit()}>{busy ? "Working…" : spec.button}</button></div>
        {error ? (
          <div className="notice error" role="alert">
            {error.message}
            {error.code === "outdated" || error.code === "nothing_to_deploy" ? <> <Link href="/results">Go to Results</Link></> : null}
          </div>
        ) : null}
      </Section>

      {result && st ? (
        <Section title="Result">
          <div className="row"><span className={`tag ${st.tone}`}>{st.text}</span><span>{result.message}</span></div>
          {!result.tls_verified ? <div className="notice warn">The certificate was NOT checked (insecure TLS is on). Use this on a lab only.</div> : null}
          <table className="table">
            <thead><tr><th>Step</th><th>Result</th><th>Detail</th></tr></thead>
            <tbody>
              {result.steps.map((s, i) => (
                <tr key={`${s.name}-${i}`}><td>{s.name}</td><td><span className={`tag ${s.ok ? "ok" : "high"}`}>{s.ok ? "done" : "failed"}</span></td><td>{s.note}</td></tr>
              ))}
            </tbody>
          </table>
          <p className="hint">{result.label}</p>
        </Section>
      ) : null}
    </>
  );
}

export default function DeployPage() {
  const hydrated = useHydrated();
  const flow = useFlow();
  const reportId = useReportId();
  const siemId = flow?.siem ?? "wazuh";
  const siemName = SIEMS.find((x) => x.id === siemId)?.name ?? siemId;
  const isWazuh = siemId === "wazuh";
  const [history, setHistory] = useState<DeploymentRecord[] | null>(null);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [reloadHistory, setReloadHistory] = useState(0);

  const [rules, setRules] = useState<SiemListing | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [address, setAddress] = useState("");
  const [user, setUser] = useState("");
  const [secret, setSecret] = useState("");
  const [confirm, setConfirm] = useState(false);
  const [restart, setRestart] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ code: string; message: string } | null>(null);
  const [result, setResult] = useState<DeployResult | null>(null);

  useEffect(() => {
    if (!reportId || !isWazuh) return;
    let alive = true;
    getSiemRules(reportId)
      .then((l) => { if (alive) { setRules(l); setLoadError(null); } })
      .catch((e: Error) => { if (alive) setLoadError(e.message); });
    return () => { alive = false; };
  }, [reportId, isWazuh]);

  useEffect(() => {
    if (!reportId) return;
    let alive = true;
    getDeployments(reportId)
      .then((h) => { if (alive) { setHistory(h.items); setHistoryError(null); } })
      .catch((e: Error) => { if (alive) setHistoryError(e.message); });
    return () => { alive = false; };
  }, [reportId, result, reloadHistory]);

  const readyItems = rules?.items.filter((i) => i.xml) ?? [];
  const httpsOk = /^https:\/\/\S+$/.test(address.trim());
  const canDeploy = !!reportId && readyItems.length > 0 && !rules?.any_outdated && rules?.id_ok !== false
    && httpsOk && user.trim() !== "" && secret !== "" && confirm && !busy;

  async function submit() {
    if (!reportId) return;
    setBusy(true); setError(null); setResult(null);
    try {
      const r = await deployWazuh(reportId, { url: address.trim(), username: user.trim(), password: secret, restart, confirm });
      setResult(r);
    } catch (e) {
      setError({ code: (e as ApiError).code ?? "error", message: (e as Error).message });
    } finally {
      setSecret(""); // the password is never kept on this page after a try
      setBusy(false);
    }
  }

  const st = result ? DEPLOY_STATUS[result.status] : null;

  return (
    <>
      <PageHeader title="Deploy">{isWazuh ? "Nothing is sent until you approve. This sends your converted Wazuh rules to your own Wazuh manager." : siemId === "qradar" ? "Nothing is created in QRadar from here: this checks that your console accepts each search." : `Nothing is sent until you approve. This sends your converted ${siemName} rules to your own ${siemName}.`}</PageHeader>

      {!hydrated ? null : !reportId ? (
        <EmptyState title="No report yet" action={{ href: "/", label: "Upload a report" }}>Upload a report, confirm its findings, finish Setup and convert the rules first.</EmptyState>
      ) : !isWazuh ? (
        FORMS[siemId] ? (
          <>
            <OtherDeploy key={siemId} reportId={reportId} siemId={siemId} siemName={siemName} onDone={() => setReloadHistory((n) => n + 1)} />
            <details className="more"><summary>Or import it yourself</summary><ImportGuide siemId={siemId} siemName={siemName} /></details>
          </>
        ) : <ImportGuide siemId={siemId} siemName={siemName} />
      ) : (
        <>
          <Section title="What will be sent">
            {loadError ? <div className="notice error" role="alert">{loadError}</div> : null}
            {!rules && !loadError ? <p className="hint" role="status">Loading…</p> : null}
            {rules && readyItems.length === 0 ? (
              <EmptyState title="No Wazuh rules to send" action={{ href: "/results", label: "Go to Results" }}>Confirm Sigma and convert to Wazuh in Stage B first.</EmptyState>
            ) : null}
            {rules && readyItems.length > 0 ? (
              <>
                <p>{readyItems.length} finding{readyItems.length === 1 ? "" : "s"}, rule IDs {readyItems.flatMap((i) => i.rules.map((r) => r.id)).join(", ")}. They go into one file, <span className="mono">threatbridge_rules.xml</span>. Only that file is replaced. Your other Wazuh rules are not touched.</p>
                {rules.any_outdated ? <div className="notice warn">Some rules are outdated. <Link href="/results">Convert again in Stage B</Link> before deploying.</div> : null}
                {rules.id_ok === false ? <div className="notice error">{rules.id_problem}</div> : null}
                <div className="notice warn">AI-written, untested. Review the rules on the Results page first.</div>
              </>
            ) : null}
          </Section>

          <Section title="Your Wazuh manager" note="The Wazuh API address, usually port 55000, reachable from the computer that runs the backend.">
            <div className="field">
              <label htmlFor="addr">Address</label>
              <input id="addr" className="input mono" value={address} onChange={(e) => setAddress(e.target.value)} placeholder="https://192.168.1.10:55000" autoComplete="off" spellCheck={false} />
              {address && !httpsOk ? <span className="hint" role="alert" style={{ color: "var(--high)" }}>Use an https address with no spaces.</span>
                : <span className="hint">https only. Private network addresses work only if the backend allows them (WAZUH_ALLOW_PRIVATE_TARGETS in .env). Loopback and link-local addresses are always refused.</span>}
            </div>
            <div className="split-2">
              <div className="field"><label htmlFor="user">Username</label><input id="user" className="input" value={user} onChange={(e) => setUser(e.target.value)} autoComplete="off" /></div>
              <div className="field"><label htmlFor="secret">Password</label><input id="secret" className="input" type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password" /></div>
            </div>
            <label className="choice" style={{ border: "1px solid var(--line)", borderRadius: 4, background: "var(--surface)" }}>
              <input type="checkbox" checked={restart} onChange={(e) => setRestart(e.target.checked)} />
              <span>Restart Wazuh if the check passes<small>Rules only start working after a restart. Off by default. A restart is skipped if the check fails.</small></span>
              <span />
            </label>
            <label className="choice" style={{ border: "1px solid var(--line)", borderRadius: 4, background: "var(--surface)" }}>
              <input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} />
              <span>I approve this change to my Wazuh manager<small>Wazuh validates its configuration after the upload. If that fails, the change is undone.</small></span>
              <span />
            </label>
            <div className="notice">The password is typed each time. It is used once, never stored and never logged, and this page clears it after every try.</div>
            <div className="row"><button className="btn primary" disabled={!canDeploy} onClick={() => void submit()}>{busy ? "Deploying…" : "Deploy to Wazuh"}</button></div>
            {error ? (
              <div className="notice error" role="alert">
                {error.message}
                {error.code === "outdated" || error.code === "nothing_to_download" ? <> <Link href="/results">Go to Results</Link></> : null}
              </div>
            ) : null}
          </Section>

          {result && st ? (
            <Section title="Result">
              <div className="row"><span className={`tag ${st.tone}`}>{st.text}</span><span>{result.message}</span></div>
              {!result.tls_verified ? <div className="notice warn">The manager&apos;s certificate was NOT checked (WAZUH_ALLOW_INSECURE_TLS is on). Use this on a lab only.</div> : null}
              <table className="table">
                <thead><tr><th>Step</th><th>Result</th><th>Detail</th></tr></thead>
                <tbody>
                  {result.steps.map((s, i) => (
                    <tr key={`${s.name}-${i}`}>
                      <td>{s.name}</td>
                      <td><span className={`tag ${s.ok ? "ok" : "high"}`}>{s.ok ? "done" : "failed"}</span></td>
                      <td>{s.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {result.rule_ids.length ? <p className="hint">Rule IDs in the file: {result.rule_ids.join(", ")}. File name: {result.file_name}.</p> : null}
              {result.not_deployed.length ? <p className="hint">Not included: {result.not_deployed.join(", ")} (no current Wazuh rule).</p> : null}
              <p className="hint">{result.label}</p>
            </Section>
          ) : null}
        </>
      )}

      <Section title="What each result means">
        <ul className="legend-list">
          {Object.entries(DEPLOY_STATUS).map(([k, v]) => (
            <li key={k}><span className={`tag ${v.tone}`}>{v.text}</span>{v.what}</li>
          ))}
        </ul>
      </Section>

      <Section title="Deployment history" note="Every attempt that reached the address check is recorded: what, where, which rules, when. No password or key is ever stored.">
        {historyError ? <div className="notice error" role="alert">{historyError}</div> : null}
        <table className="table">
          <thead><tr><th>What</th><th>Where</th><th>Rule IDs</th><th>When</th><th>Status</th></tr></thead>
          <tbody>
            {!reportId || (history !== null && history.length === 0) ? (
              <tr><td colSpan={5} className="empty-cell">Nothing was deployed for this report yet.</td></tr>
            ) : history === null ? (
              <tr><td colSpan={5} className="empty-cell">Loading…</td></tr>
            ) : history.map((h) => {
              const t = DEPLOY_STATUS[h.status] ?? DEPLOY_STATUS.failed;
              return (
                <tr key={h.id}>
                  <td>{(KIND_WORD[h.target_kind] ?? h.target_kind)}{h.file_name ? ` (${h.file_name})` : ""}</td>
                  <td className="mono">{h.target_host}</td>
                  <td className="mono">{h.rule_ids.length ? h.rule_ids.join(", ") : "none"}</td>
                  <td>{new Date(h.at).toLocaleString()}</td>
                  <td><span className={`tag ${t.tone}`}>{t.text}</span><div className="hint">{h.message}</div></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </Section>
    </>
  );
}
