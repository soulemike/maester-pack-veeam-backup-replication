# Permission matrix

Generated from `catalog/permissions.json` and `catalog/endpoints.json`. Public schema verification is not a live RBAC probe. Custom permission IDs and edition/visibility behavior remain unverified.

All assessment operations below are GET reads. Backup Administrator is nevertheless a privileged, writable account role. Its use requires explicit opt-in; a GET-only pack does not make that account read-only.

| Test | Profile | GET operations | Required visibility |
| --- | --- | --- | --- |
| MP.VBR.1001 | ComprehensiveAdministrator | GetServerInfo (`/api/v1/serverInfo`) | Configured VBR origin; installation ID/build |
| MP.VBR.1002 | OperationalReader | GetAllRepositoriesStates (`/api/v1/backupInfrastructure/repositories/states`)<br>GetAllRepositories (`/api/v1/backupInfrastructure/repositories`) | All: complete API-visible repository state IDs; explicit nonempty ExpectedRepositoryIds override. Repository names matched by ID only. |
| MP.VBR.1003 | ComprehensiveAdministrator | GetSecurityAnalyzerSession (`/api/v1/securityAnalyzer/lastRun`) | Veeam-reported analyzer run health and recency only; no Windows OS instance inspected or benchmark validation. |
| MP.VBR.2001 | ComprehensiveAdministrator | GetConfigBackupOptions (`/api/v1/configBackup`) | Server configuration backup |
| MP.VBR.2002 | ComprehensiveAdministrator | GetConfigBackupOptions (`/api/v1/configBackup`) | Server configuration backup |
| MP.VBR.2003 | ComprehensiveAdministrator | GetConfigBackupOptions (`/api/v1/configBackup`) | Server configuration backup |
| MP.VBR.2010 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | All: API-visible supported backup jobs; explicit nonempty ExpectedJobIds override; typed day-based retention |
| MP.VBR.2011 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | All: API-visible supported backup jobs; explicit nonempty ExpectedJobIds override; verified retention mode; skip only when all assessed jobs are day-based |
| MP.VBR.2012 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | All: API-visible supported backup jobs; explicit nonempty ExpectedJobIds override; configured required weekday coverage |
| MP.VBR.2013 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | All: API-visible supported backup jobs; explicit nonempty ExpectedJobIds override; health-check enablement only |
| MP.VBR.2014 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | Opt-in Tags; All discovers applicable VMware and Hyper-V jobs, legacy preference VMware only; explicit nonempty IDs override; no resolved-asset inventory claim |
| MP.VBR.2015 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | Opt-in JSON assigns every expected job once; All discovers all API-visible supported jobs after JSON shape validation; explicit nonempty IDs override |
| MP.VBR.2016 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | Explicit CatchAllJobId or unique exact CatchAllJobName resolves one visible job independently of ExpectedJobIds; configured day retention and weekday schedule only |
| MP.VBR.3001 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`)<br>GetAllBackups (`/api/v1/backups`)<br>GetAllBackupObjects (`/api/v1/backupObjects`)<br>GetBackupObjects (`/api/v1/backups/{id}/objects`)<br>GetBackupObjectRestorePointsWithFiltering (`/api/v1/backupObjects/{id}/restorePoints`) | All: API-visible supported jobs and up to 100 unique objects from up to 32 correlated backups; nonempty IDs override per axis; no authoritative asset-coverage claim |
| MP.VBR.3002 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`)<br>GetAllSessions (`/api/v1/sessions`) | All: API-visible supported backup jobs verified enabled by typed job detail; explicit nonempty IDs override discovery but still exclude known disabled jobs. Unknown enablement is unresolved and does not request history; bounded latest backup result/retry correlation only for verified enabled jobs. |
| MP.VBR.3003 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`)<br>GetAllSessions (`/api/v1/sessions`) | All: API-visible supported jobs; explicit nonempty IDs override; bounded running backup sessions |
| MP.VBR.3004 | OperationalReader | GetAllRepositoriesStates (`/api/v1/backupInfrastructure/repositories/states`)<br>GetAllRepositories (`/api/v1/backupInfrastructure/repositories`) | All: complete API-visible repository state IDs; explicit nonempty IDs override; meaningful API capacity |
| MP.VBR.3005 | ComprehensiveAdministrator | GetConfigBackupOptions (`/api/v1/configBackup`) | Last successful configuration backup timestamp |
| MP.VBR.3006 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`)<br>GetAllBackups (`/api/v1/backups`)<br>GetBackupObjectRestorePointsWithFiltering (`/api/v1/backupObjects/{id}/restorePoints`)<br>GetAllBackupObjects (`/api/v1/backupObjects`)<br>GetBackupObjects (`/api/v1/backups/{id}/objects`) | All: supported jobs and up to 100 unique per-backup objects; nonempty IDs override per axis; listed points partitioned by correlated job |
| MP.VBR.3007 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`)<br>GetAllBackups (`/api/v1/backups`)<br>GetBackupObjectRestorePointsWithFiltering (`/api/v1/backupObjects/{id}/restorePoints`)<br>GetAllBackupObjects (`/api/v1/backupObjects`)<br>GetBackupObjects (`/api/v1/backups/{id}/objects`) | All: supported jobs and up to 100 unique per-backup objects; nonempty IDs override per axis; UTC-date coverage in one correlated job history |
| MP.VBR.4001 | ComprehensiveAdministrator | GetConfigBackupOptions (`/api/v1/configBackup`) | Configuration backup encryption setting |
| MP.VBR.4010 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | All: API-visible supported jobs; explicit nonempty IDs override; current job encryption setting |
| MP.VBR.4011 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | All: API-visible supported jobs; explicit nonempty ExpectedJobIds override; informational application-aware review always Investigate. Report explicit ClassifiedApplicationJobIds and typed setting; only known SQL Server or Active Directory workload applicability is advised, never inferred. |
| MP.VBR.4020 | ComprehensiveAdministrator | GetSecurityAnalyzerSession (`/api/v1/securityAnalyzer/lastRun`)<br>GetBestPracticesComplianceResult (`/api/v1/securityAnalyzer/bestPractices`) | Aggregate Veeam-reported best-practices results only; no per-Windows-practice or OS validation. |
| MP.VBR.4030 | ComprehensiveAdministrator | ViewAllUsers (`/api/v1/security/users`) | Complete bounded VBR users/groups inventory; advisory role, service-account and MFA review; no OS-account enablement inference. |
| MP.VBR.4031 | ComprehensiveAdministrator | ViewAllApplications (`/api/v1/security/applications`) | REST 1.3-rev3 application inventory; advisory ownership, roles and secret-expiry metadata review; no secret values collected. |
| MP.VBR.4032 | OperationalReader |  | Connector-recorded authentication method, server endpoint, API revision, connection time and TLS for this run; no token decoding or additional request. |
| MP.VBR.5010 | ComprehensiveAdministrator |  | Always skipped: WDigest host validation not implemented; no OS instance inspected. |
| MP.VBR.5011 | ComprehensiveAdministrator |  | Always skipped: LSA protected-process runtime validation not implemented; no OS instance inspected. |
| MP.VBR.5012 | ComprehensiveAdministrator |  | Always skipped: Credential Guard runtime validation not implemented; no OS instance inspected. |
| MP.VBR.5013 | ComprehensiveAdministrator |  | Always skipped: effective SMB configuration validation not implemented; no OS instance inspected. |
| MP.VBR.5014 | ComprehensiveAdministrator |  | Always skipped: effective Windows Firewall validation not implemented; no OS instance inspected. |
| MP.VBR.5015 | ComprehensiveAdministrator |  | Always skipped: Defender or approved alternative validation not implemented; no OS instance inspected. |
| MP.VBR.5016 | ComprehensiveAdministrator |  | Always skipped: local Administrators allowlist validation not implemented; no OS instance inspected. |

OperationalReader maps to documented Backup Viewer access for these common reads. ComprehensiveAdministrator maps to Backup Administrator. These are pack profile labels. Neither profile nor permission metadata is a substitute for live object-visibility verification.

The read-only inventory helper uses GetAllJobs, GetAllRepositories, GetAllBackups, GetBackupObjects. It returns candidate IDs for manual scope approval, requires selected jobs for protected objects, and reports caps or incomplete collections explicitly. It does not grant roles, write configuration or start backups.

Reader mode does not send administrator-only requests: those controls return Investigate. An actual required GET returning 403 is Error. No role fallback, credential merging, or privilege elevation occurs.
