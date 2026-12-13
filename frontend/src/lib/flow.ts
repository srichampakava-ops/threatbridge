"use client";
import { useMemo } from "react";
import { useStoredString, writeStore } from "./store";
import type { Flow } from "./types";

const KEY = "tb.flow";
export function saveFlow(flow: Flow) { writeStore("session", KEY, JSON.stringify(flow)); }
export function useFlow(): Flow | null {
  const raw = useStoredString("session", KEY);
  return useMemo(() => { try { return raw ? (JSON.parse(raw) as Flow) : null; } catch { return null; } }, [raw]);
}

// The report this browser tab is working on (saved by the upload page; a pasted ID is only a fallback).
export function useReportId(): string | null {
  const direct = useStoredString("session", "tb.reportId");
  const raw = useStoredString("session", KEY);
  try {
    const f = raw ? JSON.parse(raw) : null;
    const fromFlow = f?.reportId ?? f?.report_id;
    if (fromFlow) return fromFlow as string;
  } catch { /* ignore a broken flow value */ }
  return direct ?? null;
}
