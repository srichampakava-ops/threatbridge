"use client";
import { useState, type DragEvent } from "react";
import { useRouter } from "next/navigation";
import { PageHeader, Section } from "@/components/ui";
import { SIEMS, SOARS } from "@/lib/targets";
import { saveFlow } from "@/lib/flow";
import { createReport, PART1_CONNECTED } from "@/lib/api";
import type { DocumentType, SiemId, SoarId } from "@/lib/types";

const ALLOWED = [".pdf", ".docx", ".txt"];

export default function UploadPage() {
  const router = useRouter();
  const [docType, setDocType] = useState<DocumentType>("report");
  const [file, setFile] = useState<File | null>(null);
  const [text, setText] = useState("");
  const [over, setOver] = useState(false);
  const [error, setError] = useState("");
  const [siem, setSiem] = useState<SiemId>("wazuh");
  const [soar, setSoar] = useState<SoarId>("shuffle");
  const [busy, setBusy] = useState(false);

  function pick(f: File | undefined | null) {
    if (!f) return;
    const ok = ALLOWED.some((ext) => f.name.toLowerCase().endsWith(ext));
    if (!ok) { setFile(null); setError("Use a PDF, DOCX or TXT file."); return; }
    setError(""); setFile(f);
  }
  function drop(e: DragEvent<HTMLLabelElement>) { e.preventDefault(); setOver(false); pick(e.dataTransfer.files?.[0]); }

  const typed = docType === "attack_description" && text.trim().length > 0;
  const ready = docType === "report" ? !!file : !!file || typed;

  async function start() {
    setError("");
    if (!PART1_CONNECTED) return;
    const form = new FormData();
    form.append("document_type", docType);
    form.append("siem", siem);
    form.append("soar", soar);
    if (file) form.append("file", file);
    else if (typed) form.append("text", text);
    setBusy(true);
    try {
      const r = await createReport(form);
      saveFlow({ documentType: docType, siem, soar, fileName: file?.name ?? null, hasDescription: typed, reportId: r.report_id, jobId: r.job_id });
      router.push("/analyzing");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong. Try again.");
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader title="New analysis">Upload an incident report, or describe an attack scenario. Nothing is generated until you have reviewed the findings.</PageHeader>

      <Section title="Source" note="PDF, DOCX or TXT.">
        <label className={`dropzone${over ? " over" : ""}${file ? " has-file" : ""}`} style={typed ? { opacity: 0.5, pointerEvents: "none" } : undefined} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={drop}>
          <input type="file" accept=".pdf,.docx,.txt" disabled={typed} onChange={(e) => pick(e.target.files?.[0])} />
          <strong>{file ? file.name : "Choose a file or drop it here"}</strong>
          <span>{file ? `${(file.size / 1024).toFixed(0)} KB. Choose another file to replace it.` : "Scanned PDFs without readable text will be rejected with a clear message."}</span>
        </label>
        {file ? <button type="button" className="btn" style={{ width: "fit-content" }} onClick={() => { setFile(null); setError(""); }}>Remove file</button> : null}
        {error ? <div className="notice error" role="alert">{error}</div> : null}
        <label className="row" style={{ gap: 8, cursor: "pointer", width: "fit-content" }}>
          <input type="checkbox" style={{ width: 16, height: 16, margin: 0, accentColor: "var(--accent)" }} checked={docType === "attack_description"} onChange={(e) => setDocType(e.target.checked ? "attack_description" : "report")} />
          <span>Attack scenario <span className="hint">(tick if you are describing attacks instead of giving an incident report)</span></span>
        </label>
        {docType === "attack_description" ? (
          <div className="field">
            <label htmlFor="desc">Scenario description</label>
            <textarea id="desc" className="textarea" value={text} disabled={!!file} onChange={(e) => setText(e.target.value)}
              placeholder="Describe what the attacker did, the techniques used, and the environment it happened in." />
            <span className="hint">Type here or upload a file above, not both. Remove the file to type. Severity is estimated from how damaging the described techniques are, and marked as an estimate.</span>
          </div>
        ) : null}
      </Section>

      <Section title="Targets" note="Pick where the rules and playbooks will go.">
        <div className="split-2">
          <div className="field">
            <label htmlFor="siem">SIEM</label>
            <select id="siem" className="select" value={siem} onChange={(e) => setSiem(e.target.value as SiemId)}>
              {SIEMS.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="soar">SOAR tool</label>
            <select id="soar" className="select" value={soar} onChange={(e) => setSoar(e.target.value as SoarId)}>
              {SOARS.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </div>
        </div>
        <span className="hint">Playbooks are downloaded as files. ThreatBridge does not deploy them to the SOAR tool.</span>
      </Section>

      <div className="action-bar">
        <p>Reports are sent to an external AI provider for analysis. Use sample or non-confidential reports.</p>
        <button className="btn primary" disabled={!ready || busy} onClick={start}>{busy ? "Uploading…" : "Analyze"}</button>
      </div>
    </>
  );
}