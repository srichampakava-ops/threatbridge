"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { EmptyState, PageHeader, Section } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { useReportId } from "@/lib/flow";
import { listProfiles, saveSetup, getSetup, tidyList, type ProfileItem, type SetupQuestion, type SetupResponse, type SetupSave } from "@/lib/profiles";
import { BLOCKER_CHOICES, isKnownBlocker } from "@/lib/playbooks";
import { useHydrated } from "@/lib/store";

const CHOICES: { id: string; label: string }[] = [{ id: "yes", label: "Yes" }, { id: "no", label: "No" }, { id: "not_sure", label: "Not sure" }];
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
const DEST_HINT: Record<string, string> = { slack: "Channel name, for example #soc-alerts", teams: "Team and channel name", telegram: "Chat name", email: "name@example.com" };
const looksLikeUrl = (s: string) => /:\/\//.test(s) || /^\s*https?/i.test(s);

export default function SetupPage() {
  const router = useRouter();
  const hydrated = useHydrated();
  const reportId = useReportId();

  const [data, setData] = useState<SetupResponse | null>(null);
  const [profiles, setProfiles] = useState<ProfileItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notConfirmed, setNotConfirmed] = useState(false);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [profileId, setProfileId] = useState("");
  const [answers, setAnswers] = useState<Record<string, string>>({});
  const [scope, setScope] = useState("");
  const [where, setWhere] = useState("");
  const [ranges, setRanges] = useState("");
  const [channel, setChannel] = useState("");
  const [dest, setDest] = useState("");
  const [actor, setActor] = useState("");
  const [actorOther, setActorOther] = useState(false);
  const [caseTool, setCaseTool] = useState("");
  // What performs each action the findings can use (email, file, process, account, host). Empty means "not said".
  const [tools, setTools] = useState<Record<string, string>>({});
  const [toolOther, setToolOther] = useState<Record<string, boolean>>({});
  // Fields the person has edited. Only these are sent, so a profile's values still apply to the rest.
  const [rangesEdited, setRangesEdited] = useState(false);
  const dirty = useRef(new Set<string>());
  const touch = (k: string) => dirty.current.add(k);

  const apply = useCallback((r: SetupResponse) => {
    setData(r);
    setProfileId(r.profile_id ?? "");
    if (!dirty.current.has("scope")) setScope(r.scope ?? "");
    if (!dirty.current.has("where")) setWhere(r.where_to_look ?? "");
    if (!dirty.current.has("ranges")) setRanges(r.internal_ranges ?? "");
    if (!dirty.current.has("playbook")) {
      setChannel(r.playbook?.channel ?? "");
      setDest(r.playbook?.channel_target ?? "");
      const tool = r.playbook?.action_tool ?? "";
      setActor(tool);
      setActorOther(tool !== "" && !isKnownBlocker(tool));
      setCaseTool(r.playbook?.case_tool ?? "");
      const t: Record<string, string> = {}, o: Record<string, boolean> = {};
      for (const a of r.playbook?.actions ?? []) {
        t[a.action] = a.tool ?? "";
        o[a.action] = !!a.tool && !a.choices.some((c) => c.key === a.tool);
      }
      setTools(t); setToolOther(o);
    }
  }, []);

  useEffect(() => {
    if (!reportId) return;
    let alive = true;
    Promise.all([getSetup(reportId), listProfiles().catch(() => [] as ProfileItem[])])
      .then(([r, ps]) => { if (!alive) return; apply(r); setProfiles(ps); setError(null); setNotConfirmed(false); })
      .catch((e: Error) => { if (!alive) return; setNotConfirmed((e as ApiError).code === "not_confirmed"); setError(e.message); });
    return () => { alive = false; };
  }, [reportId, apply]);

  const value = (q: SetupQuestion) => answers[q.key] ?? q.answer ?? "";
  const questions = data?.questions ?? [];
  const unanswered = questions.filter((q) => value(q) === "").length;
  const needsPlaybook = data?.needs_playbook ?? false;
  const isWebhook = channel === "webhook";
  const destBad = !isWebhook && dest.trim() !== "" && looksLikeUrl(dest);
  const playbookOk = !needsPlaybook || (channel !== "" && (isWebhook || (dest.trim() !== "" && !destBad)));
  const ready = !!data && !data.nothing_to_generate && unanswered === 0 && playbookOk;

  function body(withAll: boolean): SetupSave {
    const out: SetupSave = { profile_id: profileId || null, answers: {} };
    for (const q of questions) {
      const v = value(q);
      if (v && (withAll || answers[q.key])) out.answers[q.key] = v;
    }
    if (dirty.current.has("scope")) out.scope = tidyList(scope);
    if (dirty.current.has("where")) out.where_to_look = where.trim();
    if (dirty.current.has("ranges")) out.internal_ranges = tidyList(ranges);
    if (needsPlaybook && channel) {
      out.playbook = { channel };
      if (!isWebhook && dest.trim()) out.playbook.channel_target = dest.trim();
      if (actor.trim()) out.playbook.action_tool = actor.trim();
      if (caseTool) out.playbook.case_tool = caseTool;
      const asked = data?.playbook?.actions ?? [];
      if (asked.length) out.playbook.action_tools = Object.fromEntries(asked.map((a) => [a.action, (tools[a.action] ?? "").trim() || "not_sure"]));
    }
    return out;
  }

  async function run(fn: () => Promise<SetupResponse>): Promise<SetupResponse | null> {
    setBusy(true); setInfo(null);
    try { const r = await fn(); apply(r); setError(null); return r; }
    catch (e) {
      const err = e as ApiError;
      if (err.code === "stale" && reportId) {
        try {
          apply(await getSetup(reportId));
          setError(null); setInfo("Your findings changed, so the questions were refreshed. Check your answers, then try again.");
        } catch (e2) { setError((e2 as Error).message); }
      } else setError(err.message);
      return null;
    } finally { setBusy(false); }
  }

  function chooseProfile(id: string) {
    if (!reportId) return;
    setProfileId(id);
    // Only the profile is sent here. Answers you already gave on this page are kept on screen.
    void run(() => saveSetup(reportId, { profile_id: id || null, answers: { ...answers } }));
  }

  async function generate() {
    if (!reportId || !ready) return;
    const r = await run(() => saveSetup(reportId, body(true)));
    if (r?.ready) router.push("/results");
    else if (r) setError(r.missing.length ? r.missing.join(" ") : "Some required answers are still missing.");
  }

  if (!hydrated) return null;
  if (!reportId) {
    return (
      <>
        <PageHeader title="Setup">Tell us what your environment can support so rules are built only where they can work.</PageHeader>
        <EmptyState title="No report yet" action={{ href: "/", label: "Upload a report" }}>Upload a report and confirm its findings first. Setup questions come from those findings.</EmptyState>
      </>
    );
  }
  if (notConfirmed) {
    return (
      <>
        <PageHeader title="Setup">Tell us what your environment can support so rules are built only where they can work.</PageHeader>
        <EmptyState title="Confirm your findings first" action={{ href: "/review", label: "Go to Review" }}>Setup opens after Gate 1. Confirm the findings on the Review page, then come back.</EmptyState>
      </>
    );
  }
  if (!data) {
    return (
      <>
        <PageHeader title="Setup">Tell us what your environment can support so rules are built only where they can work.</PageHeader>
        {error ? <div className="notice error" role="alert">{error}</div> : <p className="hint" role="status">Loading the setup questions. The first load asks the AI and can take a few seconds.</p>}
      </>
    );
  }

  const groups = data.groups ?? [];
  return (
    <>
      <PageHeader title="Setup">Tell us what your environment can support so rules are built only where they can work. Everything is answered before anything is generated.</PageHeader>
      {error ? <div className="notice error" role="alert" style={{ marginBottom: 16 }}>{error}</div> : null}
      {info ? <div className="notice warn" role="status" style={{ marginBottom: 16 }}>{info}</div> : null}

      {profiles.length > 0 ? (
        <Section title="Profile" note="Answers already saved in a profile are skipped.">
          <div className="field">
            <label htmlFor="profile">Use a profile</label>
            <select id="profile" className="select" value={profileId} disabled={busy} onChange={(e) => chooseProfile(e.target.value)}>
              <option value="">Continue without a profile</option>
              {profiles.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
            <span className="hint">{profileId ? "New answers are saved to this profile." : "Answers are kept for this report only."}</span>
          </div>
        </Section>
      ) : null}

      <Section title="Log questions" note="Written by the AI from your confirmed findings. A dropped or low finding adds none.">
        {data.nothing_to_generate ? (
          <EmptyState title="Nothing to generate">Every kept finding is low severity, or all findings were dropped. Change a severity on the Review page if you disagree.</EmptyState>
        ) : (
          <>
            <ul className="legend-list">
              <li><span className="tag ok">Yes</span>The rule is built.</li>
              <li><span className="tag high">No</span>No rule. You are told which logging to enable.</li>
              <li><span className="tag medium">Not sure</span>The rule is built with a warning that it may not fire if the log is not collected.</li>
            </ul>
            {questions.map((q) => {
              const v = value(q);
              const fromProfile = q.answer_source === "profile" && answers[q.key] === undefined;
              return (
                <div key={q.key} className="panel" style={{ padding: 14, display: "grid", gap: 10 }}>
                  <div>{q.text}</div>
                  <div className="row">
                    {q.techniques.map((t) => <span key={t} className="tag neutral" style={{ fontFamily: "var(--font-code)" }}>{t}</span>)}
                    {fromProfile ? <span className="tag accent">From your profile</span> : null}
                  </div>
                  <div className="seg" role="group" aria-label={q.text}>
                    {CHOICES.map((c) => (
                      <button key={c.id} type="button" aria-pressed={v === c.id} onClick={() => setAnswers((a) => ({ ...a, [q.key]: c.id }))}>{c.label}</button>
                    ))}
                  </div>
                  {v === "no" ? <div className="notice warn">No rule is built for this. {q.enable_hint}</div> : null}
                  {v === "not_sure" ? <div className="notice">The rule is built with a warning that it may not fire if this log is not collected.</div> : null}
                </div>
              );
            })}
          </>
        )}
      </Section>

      <Section title="Scope" note="Which machines the rules apply to.">
        <div className="field">
          <label htmlFor="scope">Machines</label>
          <textarea id="scope" className="textarea" style={{ minHeight: 84 }} value={scope} onChange={(e) => { touch("scope"); setScope(e.target.value); }} placeholder="Names, IPs, subnets or wildcards. Leave empty for all machines that send the logs." />
          {groups.length > 0 ? (
            <div className="row" aria-label="Machine groups">
              {groups.map((g) => <button key={g.id} type="button" className="btn small" onClick={() => { touch("scope"); setScope(g.scope); }}>{g.name}</button>)}
            </div>
          ) : null}
          <span className="hint">Each finding can override this on the results page. Where a SIEM cannot use a setting, you will see “set this manually”.</span>
        </div>
        <div className="field">
          <label htmlFor="where">{data.where_to_look_label} (optional)</label>
          <input id="where" className="input" value={where} onChange={(e) => { touch("where"); setWhere(e.target.value); }} />
          <span className="hint">If blank, the rule is still produced with a “set the location before using” flag.</span>
        </div>
        <div className="field">
          <label htmlFor="ranges">Internal ranges {data.internal_ranges_is_default && !rangesEdited ? <span className="tag neutral">default, tune for your network</span> : null}</label>
          <textarea id="ranges" className="textarea" style={{ minHeight: 84, fontFamily: "var(--font-code)" }} value={ranges} onChange={(e) => { touch("ranges"); setRangesEdited(true); setRanges(e.target.value); }} />
        </div>
      </Section>

      <Section title="Playbook" note="Only asked when at least one finding is high severity.">
        {!needsPlaybook ? (
          <p className="hint">None of your kept findings is high severity, so no playbook is built and nothing is asked here.</p>
        ) : (
          <>
            <fieldset style={{ border: 0, padding: 0, margin: 0 }}>
              <legend className="legend" style={{ marginBottom: 8 }}>Notification channel (required)</legend>
              <div className="seg" role="group" aria-label="Notification channel" style={{ flexWrap: "wrap" }}>
                {data.channels.map((c) => <button key={c} type="button" aria-pressed={channel === c} onClick={() => { touch("playbook"); setChannel(c); }}>{cap(c)}</button>)}
              </div>
            </fieldset>
            {channel === "email" || isWebhook ? <div className="notice warn">Approve and reject buttons need Slack, Teams or Telegram. With {cap(channel)}, action steps are marked manual.</div> : null}
            <div className="field">
              <label htmlFor="dest">Where to send alerts and approvals {isWebhook ? "" : "(required)"}</label>
              <input id="dest" className="input" autoComplete="off" spellCheck={false} value={isWebhook ? "" : dest} onChange={(e) => { touch("playbook"); setDest(e.target.value); }} disabled={channel === "" || isWebhook} placeholder={channel === "" ? "Choose a channel first" : isWebhook ? "Not needed. You type the webhook URL when you export." : DEST_HINT[channel] ?? "Where to send"} />
              {destBad ? <span className="hint" role="alert" style={{ color: "var(--high)" }}>Do not type a web address or key here. They are never stored.</span> : <span className="hint">A name or address only. Web addresses and keys are never stored.</span>}
            </div>
            <fieldset style={{ border: 0, padding: 0, margin: 0 }}>
              <legend className="legend" style={{ marginBottom: 8 }}>What blocks bad IP addresses in your network? (optional)</legend>
              <div className="seg" role="group" aria-label="What blocks bad IP addresses" style={{ flexWrap: "wrap" }}>
                {BLOCKER_CHOICES.map((b) => (
                  <button key={b.id} type="button" aria-pressed={!actorOther && actor === b.id}
                    onClick={() => { touch("playbook"); setActorOther(false); setActor(actor === b.id ? "" : b.id); }}>{b.label}</button>
                ))}
                <button type="button" aria-pressed={actorOther} onClick={() => { touch("playbook"); setActorOther(true); if (isKnownBlocker(actor)) setActor(""); }}>Something else</button>
              </div>
              {actorOther ? (
                <div className="field" style={{ marginTop: 10, maxWidth: 360 }}>
                  <label htmlFor="actor">Product name</label>
                  <input id="actor" className="input" maxLength={60} autoComplete="off" value={actor} onChange={(e) => { touch("playbook"); setActor(e.target.value); }} placeholder="For example FortiGate or pfSense" />
                </div>
              ) : null}
              <span className="hint">The playbook names this in its block step. If you skip it, the playbook says &quot;your blocking tool&quot;. Addresses and keys are never asked for here.</span>
            </fieldset>
            {(data.playbook?.actions ?? []).map((a) => {
              const cur = tools[a.action] ?? "";
              const other = toolOther[a.action] ?? false;
              const setTool = (v: string) => setTools((t) => ({ ...t, [a.action]: v }));
              return (
                <fieldset key={a.action} style={{ border: 0, padding: 0, margin: 0 }}>
                  <legend className="legend" style={{ marginBottom: 8 }}>{a.question} (optional)</legend>
                  <p className="hint" style={{ margin: "0 0 8px" }}>{a.why} Needed for {a.techniques.join(", ")}.{a.locked_approval ? " Approval is always on for this action and cannot be turned off." : ""}</p>
                  <div className="seg" role="group" aria-label={a.question} style={{ flexWrap: "wrap" }}>
                    {a.choices.map((c) => (
                      <button key={c.key} type="button" aria-pressed={!other && cur === c.key}
                        onClick={() => { touch("playbook"); setToolOther((o) => ({ ...o, [a.action]: false })); setTool(cur === c.key ? "" : c.key); }}>{c.label}</button>
                    ))}
                    <button type="button" aria-pressed={other} onClick={() => { touch("playbook"); setToolOther((o) => ({ ...o, [a.action]: true })); if (a.choices.some((c) => c.key === cur)) setTool(""); }}>Something else</button>
                  </div>
                  {other ? (
                    <div className="field" style={{ marginTop: 10, maxWidth: 360 }}>
                      <label htmlFor={`tool-${a.action}`}>Product name</label>
                      <input id={`tool-${a.action}`} className="input" maxLength={60} autoComplete="off" value={cur} onChange={(e) => { touch("playbook"); setTool(e.target.value); }} placeholder="The product that does this" />
                    </div>
                  ) : null}
                  <span className="hint">The playbook shows the request for this product with empty keys for you to fill in. If you skip it, the step is a note for you to build by hand. Addresses and keys are never asked for here.</span>
                </fieldset>
              );
            })}
            <div className="field">
              <label htmlFor="case">Case management</label>
              <select id="case" className="select" value={caseTool} onChange={(e) => { touch("playbook"); setCaseTool(e.target.value); }}>
                <option value="thehive">TheHive</option>
                <option value="jira">Jira</option>
                <option value="servicenow">ServiceNow</option>
                <option value="dfir_iris">DFIR-IRIS</option>
                <option value="">None, send messages only</option>
              </select>
              <span className="hint">The playbook gets an optional “record the details” step for this tool, with an empty address and key for you to fill in. With None, the details go in the notification message. Never-block lists, expiry, rate limit and approval timeout use defaults, tagged “default, tune for your environment”.</span>
            </div>
          </>
        )}
      </Section>

      {data.warnings.length > 0 ? <div className="notice warn" style={{ marginTop: 16 }}>{data.warnings.map((w) => <div key={w}>{w}</div>)}</div> : null}
      <div className="action-bar">
        <p>{ready ? "Ready to generate." : unanswered > 0 ? `${unanswered} question${unanswered === 1 ? "" : "s"} still need an answer.` : "Generate unlocks once the required answers are in."}</p>
        <button className="btn primary" disabled={!ready || busy} onClick={() => void generate()}>{busy ? "Saving…" : "Generate"}</button>
      </div>
    </>
  );
}
