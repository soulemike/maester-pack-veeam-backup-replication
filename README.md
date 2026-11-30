# Veeam Backup & Replication Checks

Community project; not affiliated with or endorsed by Veeam Software.

Assesses VBR implementation, configuration, operations, and security through its REST API. Agent, VMware, and Hyper-V share the same common-capability checks; a hypervisor connection is not required.

## Local milestone validation

Run the [offline validation commands](docs/testing.md), then install the generated clean bundle locally for assessment evaluation. Repository-source installation and release qualification remain unverified; do not assume the public repository already publishes this working tree.

```powershell
Install-MtPack -Source '<approved-clean-bundle-folder>'
Connect-Maester -Service VBR.RestApi
Invoke-Maester -Pack VBR -SkipBuiltIn
```

This is a [Maester Pack](https://maester.dev/docs/packs). Its page is [packs.maester.cloud/p/vbr](https://packs.maester.cloud/p/vbr).

## Report presentation

All controls use **Veeam Backup & Replication** as Product and group by
**Implementation**, **Configuration**, **Operations**, and **Security**. Results
contrast **Current state** with **Required state** using plain Markdown headings
and bullet lists, without raw HTML or multiline table cells. Each test's
companion Markdown page keeps linked guidance in
a References section before Remediation, so references remain in the main finding
display. Jobs,
repositories, protected objects, and sessions use their own verified names with
ID suffixes. Name lookup failures retain precise IDs without changing compliance
logic.

Schedule requirements for configuration backup (2003) and backup jobs (2012) are
independently configurable weekday sets; see [policy settings](docs/baseline.md).
The default build baseline can be refreshed through a reviewed, scheduled PR;
see [build refresh prerequisites and safeguards](docs/build-refresh.md).

For the official Veeam architecture icon, dot-source the installed pack's
`public/Invoke-VbrAssessment.ps1`, then use:

```powershell
Invoke-VbrAssessment -OutputFolder '<new-report-folder>' -PassThru
```

The wrapper embeds the icon in newly generated
HTML only. Direct `Invoke-Maester`/`Invoke-MtTest` retains the standard renderer's
fallback icon. The adapter is verified against the pinned Maester rc83 renderer;
an incompatible renderer produces a warning and is left unchanged. It does not
edit Maester, native result data, or existing reports. Artwork attribution and
third-party licensing limits are in [the icon notice](helpers/assets/NOTICE.md).

## Implementation status

The [implementation plan](docs/implementation-plan.md), revision `3a1bc37`, was explicitly approved on 2026-11-26. Subsequent user authorization covers a bounded private lab. Further operating windows require explicit approval; no public live qualification is claimed.

The first milestone supplies a GET-only transport, endpoint/adaptor extension contracts, scoped cache, and 17 native controls. It is not a completed release or live-qualified production assessment. [Current status and remaining work](docs/implementation-status.md).

- [Account setup and security tradeoffs](docs/setup.md)
- [Per-test permission matrix](docs/permissions.md)
- [Defaults and runtime overrides](docs/baseline.md)
- [Transport and endpoint extensions](docs/api-client.md)
- [Offline validation and live gates](docs/testing.md)
- [Private lab harness and safety limits](lab/README.md)

**Important:** the default reader profile does not elevate. Administrator-only checks require explicit opt-in, and noninteractive REST access may require a dedicated VBR service account with MFA disabled for that account only. Never disable human MFA globally. No Azure managed identity or Microsoft Graph credential authenticates to VBR.
