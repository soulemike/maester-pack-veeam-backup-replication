# Developing the VBR Maester pack

Read the [architecture and development guide](archive/docs/agent-development.md)
before changing collection, control semantics, or reporting. Use the current
code, catalogs, and tests as the implementation reference; archived plans and
reports describe earlier revisions.

- **Ship only `pack/`.** Keep QA, lab code, and maintainer notes in `archive/`.
  Keep generated tools/synthetic output in ignored `.tools/` and live evidence
  in ignored `.private/`. Never stage credentials, licenses, installers, or live
  reports. Check the staged file list before any authorized publication.
- **Keep assessment read-only.** Use cataloged evidence GETs via the shared
  transport. Authentication lifecycle is separate. No role grants, backup,
  restore, analyzer start, host collection, or configuration changes in runtime
  controls. Extend the catalog and reviewed adapters, not the request loop, for
  new REST operations. Preserve origin, TLS, authorization, and cache boundaries.
  Follow the [REST client extension guide](archive/docs/api-client.md) for cache
  eligibility, freshness, and regression checks.
- **Do not turn unknown into green.** Keep absent, denied, incomplete, malformed,
  and inapplicable evidence distinct. Preserve each control's explicit outcome
  contract, including strict-fail 4033 and the always-skipped host placeholders.
  A pass is evidence for one rule, not proof of complete coverage or recovery.
- **Change a control as a vertical slice.** Start from its `pack/tests/` PowerShell
  and Markdown pair; trace collection, policy, and reporting. Update settings,
  permissions, coverage, docs, and fixtures as applicable. Presentation consumes
  the evaluator's verdict; it must not decide the verdict independently.
- **Validate offline first.** Run the focused regression, then mirror
  [CI](.github/workflows/test-pack.yml) for pack changes. Check the installed native
  bundle and use synthetic browser QA for rendered report changes. Do not require
  a warm cache or live identity for public CI.
- **Live work and publication are separate decisions.** Obtain fresh explicit
  approval for lab access, starts, provisioning, writes or upgrades; confirm the
  window, allowed changes, and final power state. Historical session approvals do
  not carry forward. Do not commit or push without a current request.
