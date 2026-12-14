import contextlib
from datetime import datetime, timedelta, timezone
import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch
import backup

class BackupPreflightTests(unittest.TestCase):
    def setUp(self):
        live = patch.object(backup, "LIVE", "a" * 20)
        live.start()
        self.addCleanup(live.stop)
        self.readonly = True
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.env = patch.dict(os.environ, {
            'EC_SOURCE_REF': backup.LIVE, 'EC_BACKUP_ARMED': backup.LIVE,
            'EC_SOURCE_DSN': 'postgresql://backup_reader:synthetic@db.' + backup.LIVE + '.supabase.co/postgres',
            'EC_SCHEMAS': 'example_app', 'EC_PG_CA_FILE': '/synthetic/ca.crt',
            'EC_DRIVE_ROOT_ID': 'synthetic-backup-folder', 'EC_MEDIA_BUCKETS': 'activity-images', 'EC_OFFSITE_REMOTE': 'drive',
            'EC_SOURCE_MEDIA_REMOTE': 'storage', 'EC_SCRATCH': self.temp.name,
        }, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.admin = False
        self.writes = False
        self.free = 20 * 1024**3
        self.folder = 'synthetic-backup-folder'
        self.files = {}
        self.calls = []
        for target, replacement in [('remote', self.remote), ('sql', self.sql),
                                    ('command', self.command), ('inventory', self.inventory)]:
            mocked = patch.object(backup, target, side_effect=replacement)
            mocked.start()
            self.addCleanup(mocked.stop)
    def remote(self, variable, backend, ref=None):
        return backend + ':'
    def sql(self, env, query):
        if "current_setting('transaction_read_only')" in query:
            return 'on' if self.readonly else 'off'
        if 'rolsuper' in query:
            return 't' if self.admin else 'f'
        if 'has_table_privilege' in query:
            return '1' if self.writes else '0'
        if 'pg_total_relation_size' in query:
            return '1024'
        if 'count(*) FROM pg_namespace' in query:
            return '1'
        raise AssertionError(query)
    def command(self, args, **kwargs):
        self.calls.append(args)
        if args[1:3] == ['config', 'show']:
            return ('root_folder_id = ' + self.folder + '\n').encode()
        if args[1] == 'about':
            return json.dumps({'free': self.free}).encode()
        raise AssertionError(args)
    def inventory(self, base):
        if base == 'drive:db' or base == 'drive:media':
            return self.files
        return {'synthetic': {'Size': 64}}
    def quiet(self, action):
        with contextlib.redirect_stdout(io.StringIO()):
            action()
    def test_approved_readonly_source_and_capacity(self):
        self.quiet(backup.preflight)
        self.assertFalse(any('delete' in str(c) for c in self.calls))
    def test_administrator_is_rejected(self):
        self.admin = True
        with self.assertRaisesRegex(backup.BackupError, 'dedicated read-only'):
            backup.preflight()
    def test_readwrite_source_session_is_rejected(self):
        self.readonly = False
        with self.assertRaisesRegex(backup.BackupError, 'read-only transactions'):
            backup.preflight()
    def test_writable_role_is_rejected(self):
        self.writes = True
        with self.assertRaisesRegex(backup.BackupError, 'write privileges'):
            backup.preflight()
    def test_wrong_drive_folder_is_rejected(self):
        self.folder = 'unrelated-personal-folder'
        with self.assertRaisesRegex(backup.BackupError, 'Drive folder'):
            backup.preflight()
    def test_low_quota_fails_without_deleting_backups(self):
        self.free = 5 * 1024**3
        with self.assertRaisesRegex(backup.BackupError, 'Drive capacity'):
            backup.preflight()
        self.assertFalse(any('delete' in str(c) for c in self.calls))
    def test_disarmed_source_is_rejected(self):
        os.environ['EC_BACKUP_ARMED'] = 'not-the-approved-project'
        with self.assertRaisesRegex(backup.BackupError, 'not armed'):
            backup.preflight()
    def test_daily_freshness_and_stale_snapshots(self):
        os.environ['EC_DB_MAX_AGE_HOURS'] = '30'
        os.environ['EC_MEDIA_MAX_AGE_HOURS'] = '30'
        for hours, stale in [(24, False), (31, True)]:
            stamp = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime('%Y%m%dT%H%M%SZ')
            run = stamp + '-abcdef123456'
            self.files = {run + '.age': {}, run + '.ok': {}}
            if stale:
                with self.assertRaisesRegex(backup.BackupError, 'stale'):
                    backup.check()
            else:
                self.quiet(backup.check)
    def test_freshness_limit_validation(self):
        os.environ['EC_DB_MAX_AGE_HOURS'] = '0'
        with self.assertRaisesRegex(backup.BackupError, 'freshness limit'):
            backup.check()


class SafeCommandErrorTests(unittest.TestCase):
    def test_known_connection_failures_have_fixed_labels(self):
        cases = {b"certificate verify failed": "TLS certificate verification", b"password authentication failed": "database authentication", b"could not translate host name": "DNS resolution", b"connection refused": "network connection", b"unsupported startup parameter": "pooler startup parameter", b"permission denied": "database permission", b"private arbitrary error": "unclassified tool failure"}
        for stderr, expected in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(backup.command_failure(stderr), expected)

    def test_failed_command_never_reports_raw_error_or_credentials(self):
        secret = b"postgresql://private:DO_NOT_LOG@example.invalid/database"
        result = type("Result", (), {"returncode": 2, "stdout": b"", "stderr": b"password authentication failed " + secret})()
        with patch("backup.subprocess.run", return_value=result):
            with self.assertRaises(backup.BackupError) as caught:
                backup.command(["psql", "-XAtw"])
        self.assertEqual(str(caught.exception), "psql command failed (2): database authentication")
        self.assertNotIn("DO_NOT_LOG", str(caught.exception))

if __name__ == '__main__':
    unittest.main()
