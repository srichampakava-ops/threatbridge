---
name: ThreatBridge frontend rules
alwaysApply: true
---
You are helping build the ThreatBridge frontend in Next.js (App Router, TypeScript, React). Read FRONTEND_TASKS.md first.

Rules:
- Work on ONE file per request. Show only the changed file, complete.
- Plain CSS only. Reuse the classes and variables in src/app/globals.css. No Tailwind, no UI libraries.
- Fonts are IBM Plex Sans and IBM Plex Mono. Never use Inter.
- Colors come from CSS variables. No pure black, no purple gradients, no gray text on colored backgrounds.
- No cards inside cards. Separate areas with hairlines (the Section component).
- No mock data. Pages show empty states until the backend exists. Gate backend actions on BACKEND_CONNECTED in src/lib/api.ts.
- Never store credentials, webhook URLs or keys anywhere.
- Sentence case. Buttons name the action ("Confirm Sigma", not "Submit").
- Do not re-ask decisions listed in FRONTEND_TASKS.md.
