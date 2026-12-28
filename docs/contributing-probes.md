# Contributing Probes to Sondakit

Sondakit is strictly standalone (zero external plugins). Every diagnostic check is compiled into the workspace as a declarative catalog entry consisting of:

1. **Metadata (`sondakit-probes`)**: unique ID, cascade phase (`Phase0`–`Phase5`), frequency tag, supported platforms, prerequisites, and hardcoded `RepairRisk` (`RR_NORISK`, `RR_ROLLBACK`, or `RR_NOROLLBACK`).
2. **Evidence-first probe**: returns `DS_CONFIRMED`, `DS_REJECTED`, `DS_INDETERMINATE` (with a clear reason), or `DS_PASSTHROUGH` plus structured evidence fields.
3. **Platform adapter call (`sondakit-platform`)**: if OS-specific, add a typed method on `PlatformAdapter` and return `PlatformError::Unsupported` on platforms not yet implemented (never fabricate data).
4. **Safety gate & verification (`sondakit-safety`)**: any `RR_ROLLBACK` action must supply a `Before -> After` preview, store a persistent SQLite rollback entry, pass `validate_repair_gate`, and run a post-repair verification probe.
5. **EN i18n keys (`apps/app/src/lib/i18n/en.ts`)**: plain-English title and explanation for Simple mode, plus technical details for Advanced mode.
6. **Tests**: include fixture tests covering happy path, missing permissions, empty/malformed responses, and false-positive edge cases.
