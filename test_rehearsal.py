"""End-to-end synthetic backup/restore; no external credentials or networks."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import backup

class SyntheticRestoreTests(unittest.TestCase):
    def test_database_and_media_round_trip_with_ephemeral_key(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            data = root / "postgres"
            socket = root / "socket"
            socket.mkdir()
            backup.command(["initdb", "-D", str(data), "-A", "trust", "--no-locale"])
            backup.command(["pg_ctl", "-D", str(data), "-l", str(root / "postgres.log"), "-o", "-h 127.0.0.1 -p 55432 -k " + str(socket), "-w", "start"])
            try:
                db = dict(os.environ, PGHOST="127.0.0.1", PGPORT="55432", PGUSER="postgres", PGDATABASE="postgres")
                backup.sql(db, "CREATE DATABASE synthetic_source")
                backup.sql(db, "CREATE DATABASE synthetic_target")
                source = dict(db, PGDATABASE="synthetic_source")
                target = dict(db, PGDATABASE="synthetic_target")
                marker = "a" * 32
                backup.sql(source, "CREATE SCHEMA example_app; CREATE TABLE example_app.records (id integer PRIMARY KEY, value text NOT NULL); INSERT INTO example_app.records VALUES (1, 'synthetic only'); ALTER TABLE example_app.records ENABLE ROW LEVEL SECURITY; CREATE POLICY synthetic_policy ON example_app.records FOR SELECT USING (true)")
                backup.sql(target, "CREATE SCHEMA backup_guard; CREATE TABLE backup_guard.restore_target (marker text); INSERT INTO backup_guard.restore_target VALUES ('" + marker + "')")
                key = root / "ephemeral.key"
                backup.command(["age-keygen", "-o", str(key)])
                key.chmod(0o600)
                recipient = backup.command(["age-keygen", "-y", str(key)]).decode().strip()
                config = root / "rclone.conf"
                config.write_text("[synthetic]\ntype = local\n")
                config.chmod(0o600)
                dirs = {name: root / name for name in ("source", "offsite", "recovery", "scratch")}
                for path in dirs.values(): path.mkdir(mode=0o700)
                for kind in ("db", "media"): (dirs["offsite"] / kind).mkdir()
                for name in ("source", "recovery"): (dirs[name] / "example-media").mkdir()
                sample = dirs["source"] / "example-media" / "synthetic.txt"
                sample.write_bytes(b"synthetic media only")
                env = {"EC_LOCAL_REHEARSAL": "1", "EC_SCHEMAS": "example_app", "EC_MEDIA_BUCKETS": "example-media", "EC_SOURCE_DSN": "postgresql://postgres@127.0.0.1:55432/synthetic_source", "EC_RECOVERY_DSN": "postgresql://postgres@127.0.0.1:55432/synthetic_target", "EC_RECOVERY_MARKER": marker, "EC_AGE_RECIPIENT": recipient, "EC_AGE_IDENTITY_FILE": str(key), "RCLONE_CONFIG": str(config)}
                for name, path in (("EC_SOURCE_MEDIA_REMOTE", dirs["source"]), ("EC_OFFSITE_REMOTE", dirs["offsite"]), ("EC_RECOVERY_MEDIA_REMOTE", dirs["recovery"])):
                    env[name] = "synthetic"
                    env[name + "_ROOT"] = str(path)
                with patch.dict(os.environ, env), patch.object(backup, "LIVE", "a" * 20), contextlib.redirect_stdout(io.StringIO()):
                    for kind in ("db", "media"):
                        backup.save_snapshot(kind, dirs["scratch"])
                    runs = {}
                    for kind in ("db", "media"):
                        metadata = list((dirs["offsite"] / kind).glob("*.ok"))
                        self.assertEqual(len(metadata), 1)
                        record = json.loads(metadata[0].read_text())
                        archive = metadata[0].with_suffix(".age")
                        self.assertEqual(record["sha256"], backup.sha(archive))
                        self.assertTrue(archive.read_bytes().startswith(b"age-encryption.org/v1"))
                        runs[kind] = record["run"]
                    for kind, action in (("db", backup.restore_database), ("media", backup.restore_media)):
                        with tempfile.TemporaryDirectory(dir=dirs["scratch"]) as scratch:
                            action(runs[kind], Path(scratch))
                    self.assertEqual(backup.sql(target, "SELECT value FROM example_app.records").strip(), "synthetic only")
                    self.assertEqual(backup.sql(target, "SELECT relrowsecurity FROM pg_class WHERE oid = 'example_app.records'::regclass").strip(), "t")
                    self.assertEqual(backup.sql(target, "SELECT count(*) FROM pg_policies WHERE schemaname = 'example_app'").strip(), "1")
                    restored = dirs["recovery"] / "example-media" / "synthetic.txt"
                    self.assertEqual(restored.read_bytes(), sample.read_bytes())
                    # Damaged ciphertext must fail before decryption/restoration.
                    archive = next((dirs["offsite"] / "media").glob("*.age"))
                    with archive.open("ab") as file: file.write(b"corruption")
                    with tempfile.TemporaryDirectory(dir=dirs["scratch"]) as scratch:
                        with self.assertRaisesRegex(backup.BackupError, "integrity"):
                            backup.load_snapshot("media", runs["media"], Path(scratch))
            finally:
                backup.command(["pg_ctl", "-D", str(data), "-m", "immediate", "-w", "stop"])

if __name__ == "__main__": unittest.main()
