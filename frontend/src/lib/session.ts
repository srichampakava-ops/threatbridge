"use client";
import { useMemo } from "react";
import { useStoredString, writeStore } from "./store";

// Mock sign-in (plan section 4): nothing is verified, hashed or stored server-side.
const KEY = "tb.session";
export function signIn(email: string) { writeStore("local", KEY, JSON.stringify({ email })); }
export function signOut() { writeStore("local", KEY, null); }
export function useSession(): { email: string } | null {
  const raw = useStoredString("local", KEY);
  return useMemo(() => { try { return raw ? (JSON.parse(raw) as { email: string }) : null; } catch { return null; } }, [raw]);
}
