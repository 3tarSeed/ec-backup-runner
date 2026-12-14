# Encrypted offsite backup runner

This repository contains generic tooling only. Application source, configuration values, credentials, member data, archives and private recovery identities do not belong here.

## Status

Synthetic safety checks and an encrypted database/media restore rehearsal have passed on a standard public GitHub-hosted runner. This is not evidence of a production backup or production restore. Production is not armed; daily scheduling and automatic retention remain disabled pending credential handover and verified cutover.

## Access boundary

The production workflow accepts only fixed manual operations on this exact repository and main branch. Its offsite-backups environment permits main and no tags. Workflow permissions are contents:read; checkout uses an immutable action commit with persisted credentials disabled. Jobs use standard ubuntu-24.04, a pinned official PostgreSQL image, a 20-minute timeout and serialized execution. There is no private-repository checkout, artifact upload, cache, application deployment or Netlify integration.

Four existing environment secrets are approved: EC_BACKUP_SOURCE_DSN (dedicated read-only source login), EC_BACKUP_STORAGE_CONFIG (existing read/list Storage configuration), EC_BACKUP_DRIVE_CONFIG (existing dedicated backup authorization), EC_BACKUP_AGE_RECIPIENT (public encryption recipient only). Never place the private age identity on an unattended runner. The source's private signing key remains in its provider Vault; the runner requests a scoped one-hour Storage session.

Private environment variables supply EC_SOURCE_REF, EC_SCHEMAS, EC_MEDIA_BUCKETS, EC_DRIVE_ROOT_ID and EC_RESTORE_PINNED. EC_BACKUP_ARMED must be unset until cutover. The Drive root is a code restriction, not an OAuth security boundary.

## Validation and activation

1. Keep credentials out of synthetic validation. The rehearsal creates loopback-only disposable PostgreSQL databases, local media, a temporary encryption identity and local offsite storage. It restores rows, RLS policy and byte-identical media, and rejects corrupted ciphertext.
2. Populate only the four approved environment secrets from existing owner custody. GitHub saved secrets are write-only and cannot be copied by reading their settings pages. Do not rotate or broaden access merely to migrate them.
3. Review repository owner/write access, branch controls, workflow source and private runtime scope. Verify manual check, backup, downloaded ciphertext hashes and an owner-controlled isolated restore. Production decryption requires a separately controlled private identity; synthetic success does not close that gate.
4. Review the exact retention preview. Retention is limited to 30 days, the newest two complete pairs per kind and a verified pinned restore set. All deletion must use recoverable Drive Trash; never empty Trash. The current workflow only previews retention.
5. Disable the prior writer's production schedule before enabling this runner's daily 05:37 UTC schedule. Repository concurrency groups do not serialize separate repositories. Preserve the prior code for rollback, and do not run both writers.
6. Update only the workflow reference in the existing private independent freshness monitor after a successful cutover; retain its existing metadata-only/mail/trigger scopes. Observe a natural backup and monitor execution before certifying automation.

No payments, refunds, simulation changes, new paid infrastructure or Netlify builds are part of this runner.
