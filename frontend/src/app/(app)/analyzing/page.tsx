"use client";
import Link from "next/link";
import { useEffect, useState } from "react";
import { EmptyState, PageHeader } from "@/components/ui";
import { useFlow } from "@/lib/flow";
import { SIEMS, SOARS } from "@/lib/targets";
import { getJob, type Job } from "@/lib/api";

const DESC: Record<string, [string, string]> = {
  check_file: ["Check the file", "Stops with a message if there is no readable text."],
  extract_text: ["Extract text", "Keeps page numbers and positions."],
  find_indicators: ["Find indicators", "IPs, domains, hashes and other IOCs, found by code with their positions."],
  classify: ["Classify", "Roles, behaviors, ATT&CK techniques and the quotes that support them."],
  estimate_severity: ["Estimate severity", "From the evidence, or from technique impact for a description."],
};
const ORDER = Object.keys(DESC);
const TAG: Record<string, [string, string]> = {
  pending: ["neutral", "Waiting"], running: ["accent", "Running"], done: ["ok", "Done"], failed: ["high", "Failed"], not_built: ["neutral", "Not built yet"],
};

export default function AnalyzingPage() {
  const flow = useFlow();
  const jobId = flow?.jobId;
  const [job, setJob] = useState<Job | null>(null);
  const [problem, setProblem] = useState("");

  useEffect(() => {
    if (!jobId) return;
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const j = await getJob(jobId as string);
        if (stop) return;
        setJob(j); setProblem("");
        if (j.status === "queued" || j.status === "running") timer = setTimeout(poll, 1000);
      } catch (e) {
        if (stop) return;
        setProblem(e instanceof Error ? e.message : "Lost contact with the backend.");
        timer = setTimeout(poll, 3000);
      }
    }
    poll();
    return () => { stop = true; clearTimeout(timer); };
  }, [jobId]);

  if (!flow || !flow.jobId) {
    return (
      <>
        <PageHeader title="Analyzing" />
        <EmptyState title="Nothing is being analyzed" action={{ href: "/", label: "Start a new analysis" }}>Upload a report or describe an attack scenario first. Progress shows here once an analysis is running.</EmptyState>
      </>
    );
  }
  const siem = SIEMS.find((s) => s.id === flow.siem)?.name;
  const soar = SOARS.find((s) => s.id === flow.soar)?.name;
  const byKey = new Map((job?.stages ?? []).map((s) => [s.key, s.status]));
  const failed = job?.status === "failed";
  const done = job?.status === "done";
  return (
    <>
      <PageHeader title="Analyzing" actions={<Link className="btn" href="/">Back to upload</Link>}>
        Each stage runs in order. If the AI returns unusable output, the run retries up to three times, then stops with a clear error.
      </PageHeader>
      <div className="split">
        <div style={{ display: "grid", gap: 16 }}>
          {problem ? <div className="notice warn" role="status">{problem} Still trying.</div> : null}
          {failed ? <div className="notice error" role="alert">{job?.error ?? "The analysis stopped."} Go back to upload and try again with another file.</div> : null}
          {done ? <div className="notice">The analysis is finished. Go to Review to check the findings.</div> : null}
          <ol className="stages">
            {ORDER.map((k) => {
              const st = byKey.get(k) ?? "pending";
              const [cls, label] = TAG[st] ?? TAG.pending;
              return (
                <li key={k}><span className="dot" aria-hidden="true" /><div><h3>{DESC[k][0]}</h3><span className="hint">{DESC[k][1]}</span></div><span className={`tag ${cls}`}>{label}</span></li>
              );
            })}
          </ol>
          <div className="action-bar">
            <p>When all stages finish, go to Review.</p>
            {failed ? <Link className="btn primary" href="/">Back to upload</Link> : <Link className="btn primary" aria-disabled={!done} style={done ? undefined : { pointerEvents: "none", opacity: 0.5 }} href="/review">Go to review</Link>}
          </div>
        </div>
        <dl className="aside">
          <div><dt>Input</dt><dd>{flow.documentType === "report" ? "Incident report" : "Attack scenario"}{flow.fileName ? `: ${flow.fileName}` : flow.hasDescription ? ": typed text" : ""}</dd></div>
          <div><dt>SIEM</dt><dd>{siem}</dd></div>
          <div><dt>SOAR</dt><dd>{soar}</dd></div>
        </dl>
      </div>
    </>
  );
}
