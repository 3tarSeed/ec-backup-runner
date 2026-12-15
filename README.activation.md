# Encrypted offsite backup runner

This public repository contains generic tooling only. Application source, configuration values, credentials, member data, archives and private recovery identities do not belong here.

## Activation status — December 14, 2026

Production backup and an owner-approved isolated restore have been verified. The legacy writer is disabled. The dedicated daily schedule is enabled at **05:37 UTC** (12:37 AM Eastern in December); its first natural scheduled execution remains pending. A manual success must not be described as proof that the scheduler ran.

Evidence:
- [Production database and media backup](https://github.com/3tarSeed/ec-backup-runner/actions/runs/49440007353): encrypted archives read back from Drive and verified before completion markers; freshness passed.
- [Isolated restore final verification](https://github.com/3tarSeed/ec-backup-runner/actions/runs/49444473590): database rows and sequence positions matched, 145 base tables and 3 views, 134 RLS tables, 69 policies, 150 foreign keys and 124 functions; all 26 media objects matched bytes, hashes and MIME types, with five buckets still private. The preceding replacement run restored the data but failed its final table-count assertion; the linked read-only verification corrected the base-table/view distinction without repeating replacement.
- The temporary isolated-restore environment and its five secrets were removed after verification. The one-time restore workflow is disabled. The private recovery identity remains in owner custody, outside unattended automation.

This closes the exercised database/media restore scope, not full-service disaster recovery or the wider application release audit.

## Permanent access boundary

The production workflow accepts fixed manual operations and its daily schedule only on this exact repository and main branch. The offsite-backups environment permits main and no tags. Workflow permissions are contents:read; checkout uses an immutable action commit with persisted credentials disabled. Jobs use standard ubuntu-24.04, a pinned official PostgreSQL image, a 20-minute timeout and serialized execution. There is no private-repository checkout, artifact upload, cache, application deployment or Netlify integration.

Only four existing environment secrets are retained: EC_BACKUP_SOURCE_DSN (dedicated read-only source login), EC_BACKUP_STORAGE_CONFIG (existing read/list Storage configuration), EC_BACKUP_DRIVE_CONFIG (dedicated Drive backup authorization), and EC_BACKUP_AGE_RECIPIENT (public encryption recipient only). Never place the private age identity on an unattended runner. The source's private signing key remains in its provider Vault; the runner requests a scoped one-hour Storage session.

Seven environment variables supply source, schema, bucket, Drive-root and pinned-set configuration plus explicit backup and retention arming. Values remain private. The Drive root is a code restriction, not an OAuth security boundary. GitHub saved secrets are write-only; settings pages cannot recover them.

## Retention and monitoring

Retention is armed only after a successful new backup and freshness check. It preserves 30 days, the newest two complete pairs per kind and the pinned restore-tested set. Eligible files move only to recoverable Drive Trash; the runner never empties Trash. Inspect retention-preview before any future policy change. The pre-cutover preview found zero eligible pairs.

The existing independent hourly Apps Script freshness monitor remains metadata-only, with its existing mail and trigger scopes. Its workflow reference now points to this runner. A natural hourly execution already observed the new verified archive pair as healthy. Confirm a natural daily backup and the following monitor execution before certifying end-to-end scheduling.

## Recovery and rollback

Use the owner-controlled recovery documentation and separately held private identity for any future restore. Obtain approval for the exact isolated target and replacement scope before introducing temporary restore access. Verify ciphertext integrity, database data and sequences, RLS/policies/foreign keys/functions, media bytes/MIME and private bucket state. Remove temporary credentials and disable the one-time workflow afterward; never overwrite the source as a test.

The prior writer's code is retained for rollback, but its workflow is disabled. Disable this writer before re-enabling the prior one; repository concurrency does not serialize different repositories. Do not run both writers.

No payments, refunds, simulation changes, paid infrastructure or Netlify builds are part of this runner.
