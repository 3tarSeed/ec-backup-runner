#!/usr/bin/env python3
"""Fixed, isolated recovery of an explicitly approved fixture."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile
import backup


def configure():
    c = json.loads(backup.setting('EC_RESTORE_CONFIG'))
    backup.require(set(c) == {'source_ref','recovery_ref','marker','schemas','buckets','database_run','media_run','old_tables','old_objects'}, 'Unexpected restore configuration')
    backup.require(backup.REF.fullmatch(c['source_ref']) and backup.REF.fullmatch(c['recovery_ref']) and c['source_ref'] != c['recovery_ref'], 'Recovery must be isolated')
    backup.require(c['old_tables'] == 148 and c['old_objects'] == 26, 'Fixture replacement scope differs from approval')
    for name in ('database_run','media_run'):
        backup.require(backup.RUN.fullmatch(c[name]), 'Invalid approved snapshot')
    for env, key in [('EC_SOURCE_REF','source_ref'),('EC_RECOVERY_REF','recovery_ref'),('EC_RECOVERY_MARKER','marker'),('EC_SCHEMAS','schemas'),('EC_MEDIA_BUCKETS','buckets')]:
        os.environ[env] = c[key]
    backup.LIVE = c['source_ref']
    backup.require(len(backup.schemas()) == 1 and len(backup.buckets()) == 5, 'Unexpected recovery scope')
    backup.require(not os.environ.get('EC_SOURCE_DSN') and not os.environ.get('EC_SOURCE_MEDIA_REMOTE'), 'Source credentials are forbidden in recovery')
    return c


def target_state(target, schema):
    names = ','.join("'" + b + "'" for b in backup.buckets())
    query = "SELECT json_build_object('tables',(SELECT count(*) FROM information_schema.tables WHERE table_schema='" + schema + "'),'objects',(SELECT count(*) FROM storage.objects WHERE bucket_id IN (" + names + ")),'private_buckets',(SELECT count(*) FROM storage.buckets WHERE id IN (" + names + ") AND NOT public))"
    return json.loads(backup.sql(target, query))


def canonical_data(sql):
    # Compare COPY records as a multiset per table and sequence positions.
    # Ignore dump timestamps, comments and randomized psql restrict markers.
    blocks, sequence = {}, []
    current = None
    for line in sql.splitlines():
        if current is None:
            if line.startswith(b'COPY ') and line.endswith(b' FROM stdin;'):
                current = line
                blocks[current] = []
            elif line.startswith(b'SELECT pg_catalog.setval('):
                sequence.append(line)
        elif line == b'\\.':
            current = None
        else:
            blocks[current].append(line)
    backup.require(current is None, 'Incomplete COPY data')
    digest = hashlib.sha256()
    for table, rows in sorted(blocks.items()):
        digest.update(table + b'\n')
        for row in sorted(rows): digest.update(row + b'\n')
    for line in sorted(sequence): digest.update(line + b'\n')
    return digest.hexdigest(), sum(len(rows) for rows in blocks.values()), len(blocks)



def toc_count(toc, kind, schema):
    return len(re.findall(r'^\d+;\s+\d+\s+\d+\s+(?:'+kind+r')\s+'+re.escape(schema)+r'\s+',toc,re.M))

def validate_media_archive(path):
    records, manifest = {}, None
    limit = int(backup.setting('EC_RECOVERY_MEDIA_MAX_BYTES'))
    backup.require(limit > 0, 'Invalid recovery media size limit')
    with tarfile.open(path,mode='r|gz') as tar:
        for member in tar:
            key = backup.safe_key(member.name)
            backup.require(member.isfile() and manifest is None and key not in records, 'Invalid media archive')
            with tar.extractfile(member) as data:
                if key == 'manifest.json':
                    backup.require(member.size <= 128*1024*1024, 'Media manifest too large')
                    manifest = json.load(data)
                else:
                    backup.require(member.size <= limit, 'Media exceeds isolated recovery size limit')
                    records[key] = (member.size,backup.digest(data))
    backup.require(manifest and manifest['version'] == 1 and manifest['buckets'] == backup.buckets(), 'Backup media scope differs')
    expected = {}
    for item in manifest['objects']:
        bucket, key = item['bucket'], backup.safe_key(item['key'])
        name = 'objects/'+bucket+'/'+key
        mime = item.get('mime') or 'application/octet-stream'
        backup.require(bucket in backup.buckets() and backup.SUPABASE_OBJECT_KEY.fullmatch(key), 'Unsupported recovery object scope or key')
        backup.require(name not in expected and name in records and records[name] == (item['size'],item['sha256']), 'Media checksum or manifest mismatch')
        backup.require(item['size'] <= limit and not any(c in mime for c in '\0\r\n'), 'Unsupported recovery media metadata')
        expected[name] = mime
    backup.require(set(records) == set(expected), 'Media manifest incomplete')
    return manifest

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('operation', choices=['check','restore','verify'])
    args = parser.parse_args()
    c = configure()
    target = backup.recovery()  # TLS, distinct project and private marker.
    schema = backup.schemas()[0]
    before = target_state(target, schema)
    backup.require(before == {'tables':c['old_tables'],'objects':c['old_objects'],'private_buckets':5}, 'Recovery fixture changed; no replacement permitted')
    media = backup.remote('EC_RECOVERY_MEDIA_REMOTE','s3',backup.project(True))
    inventory = {b:backup.inventory(backup.join(media,b)) for b in backup.buckets()}
    backup.require(sum(len(items) for items in inventory.values()) == c['old_objects'], 'Storage fixture differs from approval')
    external = backup.sql(target, "SELECT (SELECT count(*) FROM pg_constraint k JOIN pg_class a ON a.oid=k.confrelid JOIN pg_namespace an ON an.oid=a.relnamespace JOIN pg_class b ON b.oid=k.conrelid JOIN pg_namespace bn ON bn.oid=b.relnamespace WHERE k.contype='f' AND an.nspname='"+schema+"' AND bn.nspname <> '"+schema+"') + (SELECT count(*) FROM pg_depend d JOIN pg_rewrite r ON d.classid='pg_rewrite'::regclass AND r.oid=d.objid JOIN pg_class v ON v.oid=r.ev_class JOIN pg_namespace vn ON vn.oid=v.relnamespace JOIN pg_class a ON d.refclassid='pg_class'::regclass AND a.oid=d.refobjid JOIN pg_namespace an ON an.oid=a.relnamespace WHERE an.nspname='"+schema+"' AND vn.nspname <> '"+schema+"')")
    backup.require(external.strip() == '0', 'Other schemas depend on the recovery fixture; replacement blocked')
    print('PASS isolated TLS, marker, private buckets and exact approved fixture scope')
    if args.operation == 'check': return
    os.umask(0o077)
    scratch = Path(backup.setting('EC_SCRATCH'))
    with tempfile.TemporaryDirectory(dir=scratch) as temporary:
        base = Path(temporary)
        db, objects = base/'db', base/'media'
        db.mkdir(); objects.mkdir()
        dump = backup.load_snapshot('db', c['database_run'], db)
        archive = backup.load_snapshot('media', c['media_run'], objects)
        manifest = validate_media_archive(archive)
        expected_data = canonical_data(backup.command(['pg_restore','--data-only','--no-owner','--file=-',str(dump)]))
        toc = backup.command(['pg_restore','--list',str(dump)]).decode()
        expected_tables = toc_count(toc,'TABLE',schema)
        expected_views = toc_count(toc,'VIEW',schema)
        backup.require(expected_tables > 0 and expected_data[2] > 0, 'Database archive has no application data')
        print('PASS both approved archives downloaded, integrity checked and decrypted')
        if args.operation == 'restore':
            # Recheck immediately before replacing only the owner-approved fixture.
            backup.require(target_state(target,schema) == before, 'Target drifted before replacement')
            for bucket in backup.buckets():
                backup.require(backup.inventory(backup.join(media,bucket)) == inventory[bucket], 'Media drifted before replacement')
            for bucket, files in inventory.items():
                for key in files:
                    backup.command(['rclone','deletefile','--retries','1',backup.join(media,bucket+'/'+key)])
                backup.require(not backup.inventory(backup.join(media,bucket)), 'Approved media cleanup incomplete')
            backup.sql(target, 'DROP SCHEMA "'+schema+'" CASCADE')
            restored = base/'restored'; restored.mkdir()
            backup.restore_database(c['database_run'], restored)
        actual_data = canonical_data(backup.command(['pg_dump','--data-only','--no-owner','--schema='+schema], env=backup.pg_config(backup.setting('EC_RECOVERY_DSN'),backup.project(True),True)))
        backup.require(actual_data == expected_data, 'Restored database data or sequence positions differ')
        if args.operation == 'restore':
            restored_media = base/'restored-media'; restored_media.mkdir()
            backup.restore_media(c['media_run'], restored_media)
        else:
            expected_objects = {(x['bucket'],x['key']):x for x in manifest['objects']}
            actual_objects = {(b,k):v for b,items in inventory.items() for k,v in items.items()}
            backup.require(set(actual_objects) == set(expected_objects), 'Recovery object list differs from archive')
            for location, item in expected_objects.items():
                path = base/'verify-object'
                backup.fetch(backup.join(media,location[0]+'/'+location[1]),path)
                backup.require(path.stat().st_size == item['size'] and backup.sha(path) == item['sha256'], 'Recovery media bytes differ from archive')
                path.unlink()
        after = target_state(target,schema)
        backup.require(after['tables'] == expected_tables + expected_views and after['objects'] == len(manifest['objects']) and after['private_buckets'] == 5, 'Restored counts or bucket privacy differ')
        metadata_rows = json.loads(backup.sql(target,"SELECT coalesce(json_agg(json_build_object('bucket',bucket_id,'key',name,'mime',metadata->>'mimetype')),'[]'::json) FROM storage.objects WHERE bucket_id IN (" + ','.join("'"+b+"'" for b in backup.buckets()) + ")"))
        actual_mime = {(x['bucket'],x['key']):x['mime'] for x in metadata_rows}
        expected_mime = {(x['bucket'],x['key']):x.get('mime') or 'application/octet-stream' for x in manifest['objects']}
        backup.require(actual_mime == expected_mime, 'Restored media MIME metadata differs')
        stats_query = "SELECT json_build_object('tables',(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='"+schema+"' AND relkind IN ('r','p')),'rls_tables',(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='"+schema+"' AND relkind IN ('r','p') AND relrowsecurity),'policies',(SELECT count(*) FROM pg_policies WHERE schemaname='"+schema+"'),'foreign_keys',(SELECT count(*) FROM pg_constraint k JOIN pg_namespace n ON n.oid=k.connamespace WHERE n.nspname='"+schema+"' AND contype='f'),'functions',(SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='"+schema+"' AND prokind IN ('f','p')))"
        stats = json.loads(backup.sql(target,stats_query))
        for name, kind in [('rls_tables','ROW SECURITY'),('policies','POLICY'),('foreign_keys','FK CONSTRAINT'),('functions','(?:FUNCTION|PROCEDURE)')]:
            expected = toc_count(toc,kind,schema)
            backup.require(stats[name] == expected, 'Restored schema security or routine counts differ from archive')
        print('PASS database COPY rows and sequence positions match the decrypted archive')
        print('PASS all media bytes, hashes, MIME metadata and private buckets match')
        print('Verified database statistics: '+json.dumps(stats,sort_keys=True))
        print('Verified objects: '+str(after['objects']))

if __name__ == '__main__':
    try: main()
    except (backup.BackupError, ValueError, OSError, KeyError, TypeError, tarfile.TarError) as exc:
        print('Restore stopped: '+(str(exc) if isinstance(exc,backup.BackupError) else type(exc).__name__), file=sys.stderr)
        sys.exit(1)
