# Job assignment and service classes

These checks assess explicit configuration and policy. They do not discover the
organization's complete asset universe, resolve tag membership, or prove recovery.

## 2014: opt-in hypervisor tag preference

Set `VBR.PreferredHypervisorAssignment` to **Tags** only if this is your approved
assignment policy. It evaluates qualified **VMware vCenter tags** and
**Hyper-V SCVMM tags**. With default All scope, every API-visible qualified
hypervisor backup job is included (VMware only under the legacy preference).
Agent and unsupported job types are disclosed as not applicable/unassessed.
No preference configured means Investigate without collecting jobs. Use a
per-test job-ID override only to limit which jobs are subject to the preference:

```powershell
$config.TestSettings = @(@{
    Id = 'MP.VBR.2014'
    Parameters = @{
        ExpectedJobIds = @('Replace with an approved VMware or Hyper-V job UUID')
        PreferredHypervisorAssignment = 'Tags'
    }
})
```

The check reads `GetJob`'s `virtualMachines.includes` against the REST
**1.3-rev2** model. VMware selectors require `platform = VSphere`; Hyper-V
selectors require `platform = HyperV`. Hyper-V's model explicitly includes
`type = Tag` and requires `name`, `type`, `hostName` and `objectId`, including
for host/SCVMM selectors. A qualified **Tag** include with no direct
**VirtualMachine** or VMware **Template** includes meets the preference.
Tag-free includes or a mix of tags and explicit VM/template selection fail the
opted-in rule. Containers alongside tags do not themselves invalidate the
preference. Missing/malformed selectors or unqualified selector semantics
Investigate; Agent and unqualified platform models are not passing evidence.

The generic setting defaults to an empty string for backward compatibility.
Existing `VBR.PreferredVmwareAssignment = Tags` configurations continue to apply
to **VMware only** when the generic setting is empty; they do not silently expand
to Hyper-V. Explicit generic **Unconfigured** overrides the legacy preference
and opts out. Use generic **Tags** to assess both qualified platforms.

This is a preference check, not a judgement that direct selection is unsupported
by Veeam. It does not resolve exclusions, inheritance, overlapping tags or future
VM membership. Multi-tag selectors require separate qualification and must not
be assumed equivalent to a single Tag. Hyper-V support specifically concerns
**SCVMM tags**, not an assumption that every standalone Hyper-V host has tags.
No direct vCenter/SCVMM login is required by this pack to read VBR job configuration.
Other hypervisors' UI, plugin or PowerShell tagging capabilities are not inferred
to have an equivalent typed job selector in this REST revision. An inventory-
browser category alone is not sufficient qualification.

## 2015: explicit, distinct service classes

Provide `VBR.ServiceClassPolicyJson` as a JSON **string**. No names, classes or
thresholds are inferred from job names, tags or existing retention values.
The default empty policy Investigates without a job-detail assessment.
In All mode, a configured policy must assign every auto-discovered supported
job exactly once. Nonempty expected-job IDs limit that scope. Assignments to
excluded unsupported jobs, or more than 100 effective jobs, cannot qualify this
class policy and Investigate rather than silently guessing a class.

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

## 2016: designate a catch-all job and confirm its state

This check encourages a minimum-protection catch-all practice without guessing
which job fulfills it. With both `VBR.CatchAllJobName` and `VBR.CatchAllJobId`
empty, it **Investigates without collecting jobs**. Configure either one:

```powershell
$config = @{
    GlobalSettings = @{
        'VBR.CatchAllJobName' = 'Organization minimum protection'
        # Alternatively use the exact UUID:
        # 'VBR.CatchAllJobId' = 'Replace with the designated job UUID'
    }
}
Invoke-Maester -Pack VBR -SkipBuiltIn -TestId MP.VBR.2016 -Config $config
```

Names are matched **literally and exactly, case-insensitively**; wildcards are
not expanded. Missing/ambiguous names, invisible/invalid IDs, or disagreement
when both are provided Investigate. Use the ID to avoid name ambiguity. The
designation authorizes reading **only that job's details** and does not change
`VBR.ExpectedJobIds` or select every job for other controls.

- **Passed:** the designated supported job has day retention at least
  `VBR.MinimumRetentionDays` (**14** by default), is enabled, runs automatically,
  and its enabled daily schedule covers `VBR.RequiredJobBackupDays` (all seven
  weekdays by default).
- **Failed:** a known configured state is below that minimum, even if another
  state remains unresolved.
- **Investigate:** designation is unresolved, the job model/evidence is unknown,
  or point retention cannot be compared with the day policy.
- **Error:** a required API collection fails; it is not hidden as an absent job.

Override the minimum retention and weekdays in global or per-test settings only
according to approved site policy. The report uses the **API-reported job name
and full ID**. It checks configuration—not whether a tag/container resolves to
every asset, whether the job ran, or whether a restore will succeed.

### Why a designated job is not complete-coverage proof

A job named “catch-all,” or one selecting a folder/vCenter, is not proof that
all assets receive minimum protection. VBR's backup-object listings may exclude
resources that have **never been protected**. Tag inheritance, exclusions,
overlapping jobs and stale inventory can also change effective scope.

A defensible universal-coverage assertion needs an independently authoritative asset inventory,
qualified effective inclusion/exclusion membership, reliable identity joins,
and organization-approved minimum protection criteria. This pack currently has
no such complete inventory source. Use declared expected scope and investigate
missing resources, but do not claim global completeness from candidate discovery.

Sources: [REST job model](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Jobs),
[Veeam VM tags](https://helpcenter.veeam.com/docs/vbr/userguide/vm_tags.html),
[selecting VMware VMs and containers](https://helpcenter.veeam.com/docs/vbr/userguide/backup_job_vms_vm.html),
[Hyper-V selection and SCVMM tags](https://helpcenter.veeam.com/docs/vbr/userguide/backup_job_vms_hv.html).
