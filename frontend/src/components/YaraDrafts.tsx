"use client";
import { useEffect, useState } from "react";
import { EmptyState } from "@/components/ui";
import { MasterDetail } from "@/components/MasterDetail";
import { YARA_FLAGS, YARA_STATUS, getYara, yaraAllUrl, yaraOneUrl, yaraZipUrl, type YaraItem, type YaraListing } from "@/lib/yara";

function YaraCard({ item }: { item: YaraItem }) {
  const st = YARA_STATUS[item.status] ?? YARA_STATUS.failed;
  return (
    <article className="panel" style={{ padding: 16, display: "grid", gap: 14 }} aria-label={item.title || item.technique_id}>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <strong>{item.title.startsWith(item.technique_id) ? item.title : `${item.technique_id} ${item.title}`}</strong>
        <div className="row">
          <span className={`tag ${st.tone}`}>{st.text}</span>
          {item.outdated ? <span className="tag high">outdated</span> : null}
          {item.flags.map((f) => <span key={f} className="tag medium">{YARA_FLAGS[f] ?? f}</span>)}
          <span className="tag neutral">version {item.version}</span>
        </div>
      </div>
      {item.status === "failed" ? <div className="notice error">This rule was not built. {item.status_note}</div> : null}
      {item.status === "not_applicable" ? <div className="notice">{item.status_note}</div> : null}
      {item.outdated && item.status === "ready" ? <div className="notice warn">The finding changed after this rule was written. It is rebuilt automatically; use “Try again” at the top if it stays like this.</div> : null}
      {item.quote ? <blockquote className="hint" style={{ margin: 0, borderLeft: "3px solid var(--line)", paddingLeft: 12 }}>{item.quote}<br /><small>Report text behind this rule. It cannot be edited.</small></blockquote> : null}
      {item.status === "ready" ? (
        <>
          {item.explanation ? <p style={{ margin: 0 }}>{item.explanation}</p> : null}
          {item.strings.length ? <p className="hint" style={{ margin: 0 }}>Strings: {item.strings.map((s, i) => <span key={s}>{i > 0 ? ", " : ""}<span className="mono">{s}</span></span>)}</p> : null}
          {item.hashes.length ? <p className="hint" style={{ margin: 0 }}>Hashes: {item.hashes.map((h) => <span key={h} className="mono" style={{ marginRight: 8, wordBreak: "break-all" }}>{h}</span>)}</p> : null}
          {item.notes.length ? (
            <div className="notice warn"><strong>Notes:</strong>
              <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>{item.notes.map((n) => <li key={n}>{n}</li>)}</ul>
            </div>
          ) : null}
          {item.yara ? <pre className="mono codebox" tabIndex={0} aria-label="YARA rule">{item.yara}</pre> : null}
          <div className="row"><a className="btn small" href={yaraOneUrl(item.id)}>Download this rule</a></div>
          <span className="hint">{item.checked ? "Compiled and self-tested by the tool." : "Not compiled here."} Untested against real files: check it before use.</span>
        </>
      ) : null}
    </article>
  );
}

export default function YaraDrafts({ reportId, hydrated, refreshKey }: { reportId: string | null; hydrated: boolean; refreshKey: number }) {
  const [data, setData] = useState<YaraListing | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!reportId) return;
    let alive = true;
    getYara(reportId)
      .then((l) => { if (alive) { setData(l); setError(null); } })
      .catch((e: Error) => { if (alive) setError(e.message); });
    return () => { alive = false; };
  }, [reportId, refreshKey]);

  if (!hydrated) return null;
  if (!reportId) return <EmptyState title="No report yet" action={{ href: "/", label: "Upload a report" }}>Upload a report and confirm its findings first.</EmptyState>;
  return (
    <div style={{ display: "grid", gap: 16 }}>
      {error ? <div className="notice error" role="alert">{error}</div> : null}
      {!data && !error ? <p className="hint" role="status">Loading…</p> : null}
      {data && !data.generated ? (
        <div className="empty">
          <h3>No YARA rules yet</h3>
          <p>YARA rules are built automatically after Setup. A rule is written only when the report names something a file scan can match: a file name, a path, a string inside a file, or a file hash. Other findings say &quot;No YARA rule applicable&quot;.</p>
        </div>
      ) : null}
      {data?.generated ? (
        <>
          <MasterDetail label="YARA rules by finding" entries={data.items.map((i) => ({
            id: i.id, title: i.title.startsWith(i.technique_id) ? i.title : `${i.technique_id} ${i.title}`,
            tags: <span className={`tag ${(YARA_STATUS[i.status] ?? YARA_STATUS.failed).tone}`}>{(YARA_STATUS[i.status] ?? YARA_STATUS.failed).text}</span>,
          }))}>
            {(id) => { const it = data.items.find((x) => x.id === id); return it ? <YaraCard key={`${it.id}-${it.version}`} item={it} /> : null; }}
          </MasterDetail>
          <div className="notice">{data.label} YARA rules are downloaded and run by you; this tool does not deploy them.</div>
          <div className="row">
            {data.yara_all && !data.any_outdated ? (
              <>
                <a className="btn" href={yaraAllUrl(reportId)}>Download YARA rules</a>
                <a className="btn" href={yaraZipUrl(reportId)}>Download zip</a>
              </>
            ) : <button className="btn" disabled>Download YARA rules</button>}
          </div>
        </>
      ) : null}
    </div>
  );
}
