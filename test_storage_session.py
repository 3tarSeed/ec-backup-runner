import base64
import configparser
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import backup

class StorageSessionTests(unittest.TestCase):
    def setUp(self):
        live=patch.object(backup,"LIVE","a"*20)
        live.start(); self.addCleanup(live.stop)
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'rclone.conf'
        self.path.write_text('[ec-private-drive]\ntype = drive\nclient_secret = synthetic%secret\n[ec-source-storage]\ntype = s3\n')
        self.path.chmod(0o600)
        env=patch.dict(os.environ,{'RCLONE_CONFIG':str(self.path),'EC_SOURCE_MEDIA_REMOTE':'ec-source-storage','EC_SOURCE_REF':backup.LIVE,'EC_SOURCE_DSN':'synthetic'},clear=True)
        env.start(); self.addCleanup(env.stop)
        now=int(datetime.now(timezone.utc).timestamp())
        self.claims={'iss':'supabase','aud':'authenticated','ref':backup.LIVE,'role':'ec_media_backup','jti':'ec-offsite-backup-v1','exp':now+3600}
        for name,value in [('project',lambda:backup.LIVE),('pg_config',lambda *args:{}),('sql',lambda *args:self.token())]:
            mocked=patch.object(backup,name,side_effect=value); mocked.start(); self.addCleanup(mocked.stop)
    def token(self):
        payload=base64.urlsafe_b64encode(json.dumps(self.claims).encode()).decode().rstrip('=')
        return 'header.'+payload+'.signature'
    def test_scoped_session_and_drive_config_preserved(self):
        backup.refresh_source_storage_session()
        config=configparser.ConfigParser(interpolation=None); config.read(self.path)
        self.assertEqual(config['ec-private-drive']['client_secret'],'synthetic%secret')
        self.assertEqual(config['ec-source-storage']['session_token'],self.token())
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
    def test_privileged_role_is_rejected(self):
        self.claims['role']='service_role'
        with self.assertRaises(backup.BackupError): backup.refresh_source_storage_session()
    def test_different_project_is_rejected(self):
        self.claims['ref']='differentproject'
        with self.assertRaises(backup.BackupError): backup.refresh_source_storage_session()
    def test_stale_session_is_rejected(self):
        self.claims['exp']=1
        with self.assertRaises(backup.BackupError): backup.refresh_source_storage_session()
    def test_long_lived_session_is_rejected(self):
        self.claims['exp']+=86400
        with self.assertRaises(backup.BackupError): backup.refresh_source_storage_session()
    def test_public_configuration_is_rejected(self):
        self.path.chmod(0o644)
        with self.assertRaises(backup.BackupError): backup.refresh_source_storage_session()

if __name__=='__main__': unittest.main()
