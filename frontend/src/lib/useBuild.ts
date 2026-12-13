"use client";
// Runs the whole build for a report in order, so no page needs its own Generate button:
//   drafts   -> Sigma rules, YARA rules, playbooks (started when Results opens, or when something changed)
//   confirm  -> confirm Sigma, then convert it for the chosen SIEM
//   convert  -> only the conversion (used to retry a failed conversion)
import { useCallback, useRef, useState } from "react";
import { ApiError } from "./api";
import { confirmSigma, generateRules } from "./rules";
import { generatePlaybooks } from "./playbooks";
import { BUILT_SIEMS, convertSiem } from "./siem";
import { generateYara } from "./yara";

export type StepKey = "sigma" | "yara" | "playbooks" | "siem";
export type StepStatus = "waiting" | "working" | "done" | "skipped" | "failed";
export interface BuildStep { key: StepKey; label: string; status: StepStatus; note: string; code: string | null }
export type BuildMode = "drafts" | "confirm" | "convert";

const LABELS: Record<StepKey, string> = { sigma: "Sigma rules", yara: "YARA rules", playbooks: "Playbooks", siem: "SIEM rules" };
const ORDER: StepKey[] = ["sigma", "yara", "playbooks", "siem"];
const fresh = (): BuildStep[] => ORDER.map((key) => ({ key, label: LABELS[key], status: "waiting", note: "", code: null }));

export function useBuild(reportId: string | null, siemId: string) {
  const [steps, setSteps] = useState<BuildStep[]>(fresh);
  const [started, setStarted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [tick, setTick] = useState(0); // goes up after every build, so the lists reload
  const running = useRef(false);
  const last = useRef<BuildMode>("drafts");

  const build = useCallback(async (mode: BuildMode) => {
    if (!reportId || running.current) return;
    running.current = true; last.current = mode;
    setBusy(true); setStarted(true);
    const touched: StepKey[] = mode === "drafts" ? ["sigma", "yara", "playbooks"] : ["siem"];
    setSteps((s) => s.map((x) => (touched.includes(x.key) ? { ...x, status: "waiting", note: "", code: null } : x)));
    const set = (key: StepKey, patch: Partial<BuildStep>) => setSteps((s) => s.map((x) => (x.key === key ? { ...x, ...patch } : x)));
    // One step: working, then done, skipped (an expected "nothing to do") or failed with the plain message.
    const step = async (key: StepKey, fn: () => Promise<void>, skipCodes: string[] = []): Promise<boolean> => {
      set(key, { status: "working", note: "", code: null });
      try { await fn(); set(key, { status: "done" }); return true; }
      catch (e) {
        const code = (e as ApiError).code ?? null;
        if (code && skipCodes.includes(code)) { set(key, { status: "skipped", note: (e as Error).message, code }); return true; }
        set(key, { status: "failed", note: (e as Error).message, code });
        return false;
      }
    };
    try {
      if (mode === "drafts") {
        if (await step("sigma", async () => { await generateRules(reportId); })) {
          await step("yara", async () => { await generateYara(reportId); });
          await step("playbooks", async () => { await generatePlaybooks(reportId); }, ["nothing_to_generate"]);
        }
      } else {
        const ok = mode === "confirm" ? await step("siem", async () => { await confirmSigma(reportId); if (BUILT_SIEMS.includes(siemId)) await convertSiem(reportId); })
          : await step("siem", async () => { if (BUILT_SIEMS.includes(siemId)) await convertSiem(reportId); });
        void ok;
      }
    } finally {
      running.current = false; setBusy(false); setTick((t) => t + 1);
    }
  }, [reportId, siemId]);

  const retry = useCallback(() => build(last.current), [build]);
  const failed = steps.filter((s) => s.status === "failed");
  return { steps, started, busy, tick, build, retry, failed };
}
