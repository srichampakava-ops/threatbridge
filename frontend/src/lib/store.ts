"use client";
import { useSyncExternalStore } from "react";

const listeners = new Set<() => void>();
function subscribe(cb: () => void) {
  listeners.add(cb);
  window.addEventListener("storage", cb);
  return () => { listeners.delete(cb); window.removeEventListener("storage", cb); };
}
function notify() { listeners.forEach((l) => l()); }

type Kind = "local" | "session";
const area = (k: Kind) => (k === "local" ? window.localStorage : window.sessionStorage);

export function readStore(kind: Kind, key: string): string | null {
  try { return area(kind).getItem(key); } catch { return null; }
}
export function writeStore(kind: Kind, key: string, value: string | null) {
  try { if (value === null) area(kind).removeItem(key); else area(kind).setItem(key, value); } catch {}
  notify();
}
export function useStoredString(kind: Kind, key: string): string | null {
  return useSyncExternalStore(subscribe, () => readStore(kind, key), () => null);
}
export function useHydrated(): boolean {
  return useSyncExternalStore(() => () => {}, () => true, () => false);
}
