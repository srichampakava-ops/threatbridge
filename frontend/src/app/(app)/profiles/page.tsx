"use client";
import { useCallback, useEffect, useState } from "react";
import { EmptyState, PageHeader } from "@/components/ui";
import {
  ANSWER_LABEL, tidyList as tidy, addGroup, createProfile, deleteGroup, deleteProfile, forgetAnswer, getProfile, listProfiles,
  updateGroup, updateProfile, type ProfileFull, type ProfileItem,
} from "@/lib/profiles";

interface GroupDraft { key: string; id?: string; name: string; scope: string }
interface Draft { id?: string; name: string; ranges: string; hosts: string; groups: GroupDraft[] }

const uid = () => crypto.randomUUID();
const blank = (): Draft => ({ name: "", ranges: "", hosts: "", groups: [] });
const fromProfile = (p: ProfileFull): Draft => ({
  id: p.id, name: p.name, ranges: p.internal_ranges ?? "", hosts: p.protected_hosts ?? "",
  groups: (p.groups ?? []).map((g) => ({ key: g.id, id: g.id, name: g.name, scope: g.scope })),
});

export default function ProfilesPage() {
  const [list, setList] = useState<ProfileItem[] | null>(null);
  const [original, setOriginal] = useState<ProfileFull | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  const refreshList = useCallback(async () => {
    try { setList(await listProfiles()); setError(null); } catch (e) { setError((e as Error).message); setList((l) => l ?? []); }
  }, []);
  useEffect(() => {
    let alive = true;
    listProfiles()
      .then((l) => { if (alive) setList(l); })
      .catch((e: Error) => { if (alive) { setError(e.message); setList([]); } });
    return () => { alive = false; };
  }, []);

  const set = (patch: Partial<Draft>) => { setSaved(false); setDraft((d) => (d ? { ...d, ...patch } : d)); };
  const setGroup = (key: string, patch: Partial<GroupDraft>) => set({ groups: (draft?.groups ?? []).map((g) => (g.key === key ? { ...g, ...patch } : g)) });
  const isNew = draft ? !draft.id : false;

  async function open(id: string) {
    setBusy(true); setSaved(false);
    try { const p = await getProfile(id); setOriginal(p); setDraft(fromProfile(p)); setError(null); }
    catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }

  async function save() {
    if (!draft || !draft.name.trim()) return;
    if (draft.groups.some((g) => !g.name.trim())) { setError("Give every machine group a name, or remove it."); return; }
    setBusy(true); setSaved(false);
    try {
      const body = { name: draft.name.trim(), internal_ranges: tidy(draft.ranges), protected_hosts: tidy(draft.hosts) };
      const id = draft.id ? (await updateProfile(draft.id, body), draft.id) : (await createProfile(body)).id;
      const kept = new Set(draft.groups.map((g) => g.id).filter(Boolean));
      for (const g of original?.groups ?? []) if (!kept.has(g.id)) await deleteGroup(id, g.id);
      for (const g of draft.groups) {
        const payload = { name: g.name.trim(), scope: tidy(g.scope) };
        if (!g.id) await addGroup(id, payload);
        else {
          const was = original?.groups.find((x) => x.id === g.id);
          if (!was || was.name !== payload.name || was.scope !== payload.scope) await updateGroup(id, g.id, payload);
        }
      }
      const p = await getProfile(id);
      setOriginal(p); setDraft(fromProfile(p)); setSaved(true); setError(null);
      await refreshList();
    } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }

  async function remove() {
    if (!draft) return;
    if (!draft.id) { setDraft(null); setOriginal(null); return; }
    if (!window.confirm(`Delete “${draft.name}”? This cannot be undone.`)) return;
    setBusy(true);
    try { await deleteProfile(draft.id); setDraft(null); setOriginal(null); setError(null); await refreshList(); }
    catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }

  async function forget(key: string) {
    if (!draft?.id) return;
    setBusy(true);
    try { await forgetAnswer(draft.id, key); const p = await getProfile(draft.id); setOriginal(p); setError(null); }
    catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }

  const profiles = list ?? [];

  return (
    <>
      <PageHeader title="Profiles" actions={<button className="btn primary" disabled={busy} onClick={() => { setSaved(false); setOriginal(null); setDraft(blank()); }}>New profile</button>}>
        A profile saves details about one environment so setup can skip questions you already answered. Profiles are optional. Credentials are never saved in a profile.
      </PageHeader>
      {error ? <div className="notice error" role="alert" style={{ marginBottom: 16 }}>{error}</div> : null}
      <div className="split" style={{ gridTemplateColumns: "260px minmax(0, 1fr)" }}>
        <div>
          {list === null ? (
            <p className="hint">Loading profiles…</p>
          ) : profiles.length === 0 ? (
            <EmptyState title="No profiles yet">Create one to reuse your machine groups, internal ranges and protected hosts across analyses.</EmptyState>
          ) : (
            <div className="choice-list" role="list">
              {profiles.map((p) => (
                <button key={p.id} className="choice" style={{ gridTemplateColumns: "1fr", textAlign: "left", border: 0, background: draft?.id === p.id ? "var(--accent-soft)" : "none" }} onClick={() => void open(p.id)}>
                  <span>{p.name}{p.groups ? <small>{p.groups.length} machine group{p.groups.length === 1 ? "" : "s"}</small> : null}</span>
                </button>
              ))}
            </div>
          )}
        </div>
        <div>
          {!draft ? (
            profiles.length > 0 ? <EmptyState title="Select a profile">Choose a profile on the left to edit it, or create a new one.</EmptyState> : null
          ) : (
            <div style={{ display: "grid", gap: 18 }}>
              <div className="field"><label htmlFor="pname">Profile name</label><input id="pname" className="input" value={draft.name} onChange={(e) => set({ name: e.target.value })} placeholder="For example Home lab" /><span className="hint">Names must be different from each other.</span></div>
              <fieldset style={{ display: "grid", gap: 10, border: 0, padding: 0, margin: 0 }}>
                <legend className="legend" style={{ marginBottom: 8 }}>Machine groups</legend>
                {draft.groups.map((g) => (
                  <div className="row" key={g.key} style={{ flexWrap: "nowrap", alignItems: "flex-start" }}>
                    <input className="input" aria-label="Group name" style={{ maxWidth: 180 }} value={g.name} placeholder="Group name" onChange={(e) => setGroup(g.key, { name: e.target.value })} />
                    <input className="input" aria-label="Group scope" value={g.scope} placeholder="Names, IPs, subnets or wildcards, separated by commas" onChange={(e) => setGroup(g.key, { scope: e.target.value })} />
                    <button className="btn" onClick={() => set({ groups: draft.groups.filter((x) => x.key !== g.key) })} aria-label={`Remove group ${g.name || ""}`}>Remove</button>
                  </div>
                ))}
                <div><button className="btn small" onClick={() => set({ groups: [...draft.groups, { key: uid(), name: "", scope: "" }] })}>Add machine group</button></div>
                <span className="hint">Groups appear as clickable options in the scope step.</span>
              </fieldset>
              <div className="field"><label htmlFor="pr">Internal ranges</label><textarea id="pr" className="textarea mono" style={{ minHeight: 84 }} value={draft.ranges} onChange={(e) => set({ ranges: e.target.value })} placeholder="10.0.0.0/8, 172.16.0.0/12" /><span className="hint">Leave empty to use the standard private ranges.</span></div>
              <div className="field"><label htmlFor="ph">Protected hosts</label><textarea id="ph" className="textarea mono" style={{ minHeight: 84 }} value={draft.hosts} onChange={(e) => set({ hosts: e.target.value })} placeholder="DNS servers, gateway and SIEM addresses, separated by commas" /><span className="hint">Playbooks never block these.</span></div>

              {!isNew ? (
                <div className="field">
                  <span className="legend">Remembered answers</span>
                  {(original?.answers ?? []).length === 0 ? (
                    <span className="hint">None yet. Answers you give on the Setup page with this profile chosen are saved here.</span>
                  ) : (
                    <table className="table">
                      <thead><tr><th>Question</th><th>Answer</th><th></th></tr></thead>
                      <tbody>
                        {(original?.answers ?? []).map((a) => (
                          <tr key={a.key}>
                            <td>{a.question}</td>
                            <td><span className={`tag ${a.answer === "yes" ? "ok" : a.answer === "no" ? "high" : "medium"}`}>{ANSWER_LABEL[a.answer] ?? a.answer}</span></td>
                            <td><button className="btn small" disabled={busy} onClick={() => void forget(a.key)}>Forget</button></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              ) : null}

              <div className="action-bar" style={{ marginTop: 0 }}>
                <div className="row">
                  <button className="btn primary" disabled={busy || !draft.name.trim()} onClick={() => void save()}>{busy ? "Saving…" : "Save profile"}</button>
                  {saved ? <span className="tag ok" role="status">Saved</span> : null}
                </div>
                <button className="btn danger" disabled={busy} onClick={() => void remove()}>{isNew ? "Discard" : "Delete profile"}</button>
              </div>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
