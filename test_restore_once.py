import os
import unittest
from unittest.mock import patch
import json
import backup
import restore_once

class RestoreComparisonTests(unittest.TestCase):
    def test_copy_rows_are_compared_without_dump_comments_or_order(self):
        a=b"-- header\nCOPY app.t (id, value) FROM stdin;\n1\ta\n2\tb\n\\.\nSELECT pg_catalog.setval('app.s', 3, true);\n"
        b=b"-- other header\nCOPY app.t (id, value) FROM stdin;\n2\tb\n1\ta\n\\.\nSELECT pg_catalog.setval('app.s', 3, true);\n"
        self.assertEqual(restore_once.canonical_data(a),restore_once.canonical_data(b))
        self.assertEqual(restore_once.canonical_data(a)[1:],(2,1))
    def test_missing_or_duplicate_rows_and_changed_sequences_are_rejected(self):
        data=b"COPY app.t (id) FROM stdin;\n1\n2\n\\.\nSELECT pg_catalog.setval('app.s', 3, true);\n"
        for changed in [data.replace(b'2\n',b''),data.replace(b'2\n',b'1\n'),data.replace(b'3, true',b'4, true')]:
            self.assertNotEqual(restore_once.canonical_data(data),restore_once.canonical_data(changed))
    def test_incomplete_copy_is_rejected(self):
        with self.assertRaises(backup.BackupError):
            restore_once.canonical_data(b'COPY app.t (id) FROM stdin;\n1\n')

class RestoreScopeTests(unittest.TestCase):
    def config(self):
        return {'source_ref':'a'*20,'recovery_ref':'b'*20,'marker':'a'*32,'schemas':'example_app','buckets':'one,two,three,four,five','database_run':'20260101T000000Z-aaaaaaaaaaaa','media_run':'20260101T000001Z-bbbbbbbbbbbb','old_tables':148,'old_objects':26}
    def test_source_credentials_are_forbidden(self):
        with patch.dict(os.environ,{'EC_RESTORE_CONFIG':json.dumps(self.config()),'EC_SOURCE_DSN':'never-pass-production'},clear=True):
            with self.assertRaises(backup.BackupError):restore_once.configure()
    def test_same_project_is_rejected(self):
        c=self.config();c['recovery_ref']=c['source_ref']
        with patch.dict(os.environ,{'EC_RESTORE_CONFIG':json.dumps(c)},clear=True):
            with self.assertRaises(backup.BackupError):restore_once.configure()
    def test_changed_fixture_counts_are_rejected(self):
        for key in ['old_tables','old_objects']:
            c=self.config();c[key]+=1
            with patch.dict(os.environ,{'EC_RESTORE_CONFIG':json.dumps(c)},clear=True):
                with self.assertRaises(backup.BackupError):restore_once.configure()
    def test_extra_configuration_and_bad_run_ids_are_rejected(self):
        for key,value in [('extra','not-approved'),('database_run','../unsafe')]:
            c=self.config();c[key]=value
            with patch.dict(os.environ,{'EC_RESTORE_CONFIG':json.dumps(c)},clear=True):
                with self.assertRaises(backup.BackupError):restore_once.configure()


class RestorePreflightTests(unittest.TestCase):
    def test_toc_count_excludes_table_data_and_other_schemas(self):
        toc='1; 0 0 TABLE example_app t owner'+chr(10)+'2; 0 0 TABLE DATA example_app t owner'+chr(10)+'3; 0 0 TABLE another_app t owner'
        self.assertEqual(restore_once.toc_count(toc,'TABLE','example_app'),1)
        toc += chr(10)+'4; 0 0 VIEW example_app report owner'
        self.assertEqual(restore_once.toc_count(toc,'TABLE','example_app')+restore_once.toc_count(toc,'VIEW','example_app'),2)
    def validate(self, payload=b'data', key='sample.txt', checksum=None, mime='text/plain', duplicate=False):
        import io, tarfile, tempfile, hashlib
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'media.tar.gz'
            item={'bucket':'bucket','key':key,'size':len(payload),'sha256':checksum or hashlib.sha256(payload).hexdigest(),'mime':mime}
            manifest={'version':1,'buckets':['bucket'],'objects':[item]+([item] if duplicate else [])}
            with tarfile.open(path,'w:gz') as archive:
                entry=tarfile.TarInfo('objects/bucket/'+key);entry.size=len(payload)
                archive.addfile(entry,io.BytesIO(payload))
                raw=json.dumps(manifest).encode()
                entry=tarfile.TarInfo('manifest.json');entry.size=len(raw)
                archive.addfile(entry,io.BytesIO(raw))
            with patch.dict(os.environ,{'EC_MEDIA_BUCKETS':'bucket','EC_RECOVERY_MEDIA_MAX_BYTES':'8'}):
                return restore_once.validate_media_archive(path)
    def test_valid_archive_is_fully_checked(self):
        self.assertEqual(len(self.validate()['objects']),1)
    def test_oversized_media_is_rejected_before_cleanup(self):
        with self.assertRaises(backup.BackupError):self.validate(payload=b'x'*9)
    def test_corruption_and_duplicate_manifest_items_are_rejected(self):
        with self.assertRaises(backup.BackupError):self.validate(checksum='0'*64)
        with self.assertRaises(backup.BackupError):self.validate(duplicate=True)
    def test_unsupported_keys_and_mime_are_rejected(self):
        with self.assertRaises(backup.BackupError):self.validate(key='unsupported'+chr(0x1f30d)+'.txt')
        with self.assertRaises(backup.BackupError):self.validate(mime='text/plain'+chr(10))

if __name__=='__main__':unittest.main()
