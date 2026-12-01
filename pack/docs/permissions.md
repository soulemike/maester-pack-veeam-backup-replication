# Permission matrix

Generated from `catalog/permissions.json` and `catalog/endpoints.json`. Public schema verification is not a live RBAC probe. Custom permission IDs and edition/visibility behavior remain unverified.

All assessment operations below are GET reads. Backup Administrator is nevertheless a privileged, writable account role. Its use requires explicit opt-in; a GET-only pack does not make that account read-only.

| Test | Profile | GET operations | Required visibility |
| --- | --- | --- | --- |
| MP.VBR.1001 | ComprehensiveAdministrator | GetServerInfo (`/api/v1/serverInfo`) | Configured VBR origin; installation ID/build |
| MP.VBR.1002 | OperationalReader | GetAllRepositoriesStates (`/api/v1/backupInfrastructure/repositories/states`)<br>GetAllRepositories (`/api/v1/backupInfrastructure/repositories`) | Explicit ExpectedRepositoryIds; repository names matched by ID |
| MP.VBR.2001 | ComprehensiveAdministrator | GetConfigBackupOptions (`/api/v1/configBackup`) | Server configuration backup |
| MP.VBR.2002 | ComprehensiveAdministrator | GetConfigBackupOptions (`/api/v1/configBackup`) | Server configuration backup |
| MP.VBR.2003 | ComprehensiveAdministrator | GetConfigBackupOptions (`/api/v1/configBackup`) | Server configuration backup |
| MP.VBR.2010 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | Explicit ExpectedJobIds; typed day-based retention |
| MP.VBR.2011 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | Explicit ExpectedJobIds; typed point-count retention |
| MP.VBR.2012 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | Explicit ExpectedJobIds; configured required weekday coverage |
| MP.VBR.2013 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | Explicit ExpectedJobIds; health-check enablement only |
| MP.VBR.2014 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | Generic Tags preference for selected VMware and Hyper-V job IDs; legacy preference VMware only; unsupported/cross-platform selectors remain Investigate; no resolved-asset inventory claim |
| MP.VBR.2015 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | Opt-in JSON assigns every explicitly expected job exactly once among distinct classes; per-class day retention and weekday configuration only |
| MP.VBR.2016 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | Explicit CatchAllJobId or unique exact CatchAllJobName resolves one visible job independently of ExpectedJobIds; configured day retention and weekday schedule only |
| MP.VBR.3001 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`)<br>GetAllBackups (`/api/v1/backups`)<br>GetAllBackupObjects (`/api/v1/backupObjects`)<br>GetBackupObjects (`/api/v1/backups/{id}/objects`)<br>GetBackupObjectRestorePointsWithFiltering (`/api/v1/backupObjects/{id}/restorePoints`) | Explicit expected jobs and at most 100 deduplicated protected objects; points correlated through backupId/jobId; names matched by ID with a bounded per-backup fallback |
| MP.VBR.3002 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`)<br>GetAllSessions (`/api/v1/sessions`) | Explicit ExpectedJobIds; latest unambiguous backup session/retry chain |
| MP.VBR.3003 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`)<br>GetAllSessions (`/api/v1/sessions`) | Explicit ExpectedJobIds; running backup sessions |
| MP.VBR.3004 | OperationalReader | GetAllRepositoriesStates (`/api/v1/backupInfrastructure/repositories/states`)<br>GetAllRepositories (`/api/v1/backupInfrastructure/repositories`) | Explicit ExpectedRepositoryIds; meaningful API capacity; repository names matched by ID |
| MP.VBR.3005 | ComprehensiveAdministrator | GetConfigBackupOptions (`/api/v1/configBackup`) | Last successful configuration backup timestamp |
| MP.VBR.3006 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`)<br>GetAllBackups (`/api/v1/backups`)<br>GetBackupObjectRestorePointsWithFiltering (`/api/v1/backupObjects/{id}/restorePoints`)<br>GetAllBackupObjects (`/api/v1/backupObjects`)<br>GetBackupObjects (`/api/v1/backups/{id}/objects`) | Explicit expected jobs/objects; at most 100 deduplicated objects; listed point IDs correlated through backupId/jobId and partitioned by job; bounded display-only names |
| MP.VBR.3007 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`)<br>GetAllBackups (`/api/v1/backups`)<br>GetBackupObjectRestorePointsWithFiltering (`/api/v1/backupObjects/{id}/restorePoints`)<br>GetAllBackupObjects (`/api/v1/backupObjects`)<br>GetBackupObjects (`/api/v1/backups/{id}/objects`) | Explicit expected jobs/objects; at most 100 deduplicated objects; opted-in UTC-date coverage in one correlated job history; bounded display-only names |
| MP.VBR.4001 | ComprehensiveAdministrator | GetConfigBackupOptions (`/api/v1/configBackup`) | Configuration backup encryption setting |
| MP.VBR.4010 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | Explicit ExpectedJobIds; current job encryption setting |
| MP.VBR.4011 | OperationalReader | GetAllJobs (`/api/v1/jobs`)<br>GetJob (`/api/v1/jobs/{id}`) | Explicit ExpectedJobIds and ClassifiedApplicationJobIds |

OperationalReader maps to documented Backup Viewer access for these common reads. ComprehensiveAdministrator maps to Backup Administrator. These are pack profile labels. Neither profile nor permission metadata is a substitute for live object-visibility verification.

The read-only inventory helper uses GetAllJobs, GetAllRepositories, GetAllBackups, GetBackupObjects. It returns candidate IDs for manual scope approval, requires selected jobs for protected objects, and reports caps or incomplete collections explicitly. It does not grant roles, write configuration or start backups.

Reader mode does not send administrator-only requests: those controls return Investigate. An actual required GET returning 403 is Error. No role fallback, credential merging, or privilege elevation occurs.
