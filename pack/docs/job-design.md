# Job assignment and service classes

These checks assess explicit configuration and policy. They do not discover the
organization's complete asset universe, resolve tag membership, or prove recovery.

## 2014: opt-in VMware tag preference

Set `VBR.PreferredVmwareAssignment` to **Tags** only if this is your approved
assignment policy. Its default **Unconfigured** returns Investigate without
collecting job details. Prefer a per-test VMware scope in mixed deployments:

```powershell
$config.TestSettings = @(@{
    Id = 'MP.VBR.2014'
    Parameters = @{
        ExpectedJobIds = @('Replace with an approved VMware job UUID')
        PreferredVmwareAssignment = 'Tags'
    }
})
```

The check reads `GetJob`'s `virtualMachines.includes` and verifies VMware
selectors against the REST **1.3-rev2** model. A qualified **Tag** include with
no direct **VirtualMachine** or **Template** includes meets the preference.
Tag-free includes or a mix of tags and explicit VM/template selection fail the
opted-in rule. Containers alongside tags do not themselves invalidate the
preference. Missing/malformed selectors or unqualified selector semantics
Investigate; non-VMware jobs are explicitly not applicable, not passing evidence.

This is a preference check, not a judgement that direct selection is unsupported
by Veeam. It does not resolve exclusions, inheritance, overlapping tags or future
VM membership. Multi-tag selectors require separate qualification and must not
be assumed equivalent to a single Tag. No vCenter credentials are required to
read the job configuration.

## 2015: explicit, distinct service classes

Provide `VBR.ServiceClassPolicyJson` as a JSON **string**. No names, classes or
thresholds are inferred from job names, tags or existing retention values.
The default empty policy Investigates without a job-detail assessment.

```powershell
# Illustrative only: replace labels, thresholds and IDs with approved site policy.
$classes = @{
    Classes = @(
        @{
            Name = 'Standard'
            MinimumRetentionDays = 14
            RequiredJobBackupDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')
            JobIds = @('Replace with the first approved job UUID')
        },
        @{
            Name = 'Extended'
            MinimumRetentionDays = 28
            RequiredJobBackupDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')
            JobIds = @('Replace with the second approved job UUID')
        }
    )
}
$config.GlobalSettings['VBR.ServiceClassPolicyJson'] = $classes | ConvertTo-Json -Depth 5 -Compress
```

Use **2–8 classes**, each with assigned jobs and distinct requirements
(retention days plus the canonical weekday set). Every expected job must be
assigned **exactly once**; no extra jobs are silently added. Class labels are
short alphanumeric names with internal spaces, `.`, `_` or `-`, without trailing
whitespace or control characters. Policies are bounded to
32 KB and at most 100 jobs; invalid/ambiguous policy Investigates rather than
falling back to a default tier.

The check compares API-configured day retention and enabled automatic daily
schedules with each job's class policy. Below-policy evidence fails; unsupported
or missing evidence Investigates. Point-based retention cannot be converted to
days. Per-job rows show the actual job name, explicit class, measured state and
class-specific requirement. A known failure is not hidden by another job's unknown.

**Existing controls 2010 and 2012 remain unchanged:** their global/per-test
retention and schedule baselines still apply. A job can meet its service class
yet fail an independently stricter global baseline. Resolve policy intent, not
the report's pass rate. The class check does not measure RPO, copies, immutability,
or actual recoverability.

## Why there is no catch-all coverage assertion

A job named “catch-all,” or one selecting a folder/vCenter, is not proof that
all assets receive minimum protection. VBR's backup-object listings may exclude
resources that have **never been protected**. Tag inheritance, exclusions,
overlapping jobs and stale inventory can also change effective scope.

A defensible control needs an independently authoritative asset inventory,
qualified effective inclusion/exclusion membership, reliable identity joins,
and organization-approved minimum protection criteria. This pack currently has
no such complete inventory source. Use declared expected scope and investigate
missing resources, but do not claim global completeness from candidate discovery.

Sources: [REST job model](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Jobs),
[Veeam VM tags](https://helpcenter.veeam.com/docs/vbr/userguide/vm_tags.html),
[selecting VMs and containers](https://helpcenter.veeam.com/docs/vbr/userguide/backup_job_vms_vm.html).
