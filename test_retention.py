import copy
from datetime import datetime, timedelta, timezone
import json
import os
import unittest
from unittest.mock import patch
import backup
import retention

NOW = datetime(2027, 2, 1, 12, tzinfo=timezone.utc)


def run_at(days, suffix="123456789abc"):
    return (NOW - timedelta(days=days)).strftime("%Y%m%dT%H%M%SZ") + "-" + suffix


def fixture(days=(0, 1, 30, 31, 40)):
    inventories, markers = {}, {}
    for kind in ("db", "media"):
        files = inventories[kind] = {}
        for run in [retention.PINNED[kind]] + [run_at(day) for day in days]:
            files[run + ".ok"] = {"Path": run + ".ok", "Size": 150}
            files[run + ".age"] = {"Path": run + ".age", "Size": 2048}
            markers[(kind, run)] = {"kind": kind, "run": run, "size": 2048, "sha256": "a" * 64}
    return inventories, markers


class RetentionTests(unittest.TestCase):
    def setUp(self):
        pins = patch.object(retention, "PINNED", {"db": "20260101T000000Z-aaaaaaaaaaaa", "media": "20260101T000001Z-bbbbbbbbbbbb"})
        pins.start()
        self.addCleanup(pins.stop)

    def test_30_days_two_recent_and_verified_restore_set_are_preserved(self):
        files, markers = fixture()
        plan = retention.plan_retention(files, markers, NOW)
        self.assertEqual({(x["kind"], x["run"]) for x in plan["trash"]},
                         {(kind, run_at(day)) for kind in ("db", "media") for day in (31, 40)})
        kept = {(x["kind"], x["run"]) for x in plan["keep"]}
        for kind in ("db", "media"):
            self.assertIn((kind, retention.PINNED[kind]), kept)
            self.assertIn((kind, run_at(30)), kept)
        files, markers = fixture((0, 40))
        self.assertEqual(retention.plan_retention(files, markers, NOW)["trash"], [])

    def test_missing_pinned_set_or_either_fresh_kind_blocks_all_removal(self):
        for kind in ("db", "media"):
            files, markers = fixture()
            del files[kind][retention.PINNED[kind] + ".age"]
            with self.assertRaises(backup.BackupError): retention.plan_retention(files, markers, NOW)
            files, markers = fixture((2, 40))
            with self.assertRaises(backup.BackupError): retention.plan_retention(files, markers, NOW)

    def test_exactly_30_hours_is_stale(self):
        files, markers = fixture((1.25, 40))
        with self.assertRaises(backup.BackupError): retention.plan_retention(files, markers, NOW)

    def test_orphan_unknown_and_nested_files_are_not_candidates(self):
        files, markers = fixture()
        for kind in ("db", "media"):
            files[kind][run_at(90) + ".age"] = {"Size": 100}
            files[kind][run_at(91) + ".ok"] = {"Size": 100}
            files[kind]["unrelated.txt"] = {"Size": 100}
        plan = retention.plan_retention(files, markers, NOW)
        self.assertEqual(len(plan["trash"]), 4)
        with patch.object(backup, "command", return_value=json.dumps([{"Path":"nested/file.age"}]).encode()):
            with self.assertRaises(backup.BackupError): retention.read_inventory("approved:", "db")

    def test_bad_sizes_marker_mismatch_and_future_timestamps_block_cleanup(self):
        for mutation in (lambda f,m: f["db"][run_at(31)+".age"].update(Size=0),
                         lambda f,m: f["media"][run_at(31)+".ok"].update(Size=5000),
                         lambda f,m: m[("db",run_at(31))].update(kind="media"),
                         lambda f,m: m[("db",run_at(31))].update(size=True),
                         lambda f,m: m[("db",run_at(31))].update(sha256="bad")):
            files, markers = fixture(); mutation(files,markers)
            with self.assertRaises(backup.BackupError): retention.plan_retention(files,markers,NOW)
        files,markers=fixture((-1,0,40))
        with self.assertRaises(backup.BackupError): retention.plan_retention(files,markers,NOW)
        with self.assertRaises(ValueError): retention.stamp("20270230T120000Z-123456789abc")

    def test_duplicate_names_and_wrong_drive_root_are_rejected(self):
        with patch.object(backup,"command",return_value=b'[{"Path":"same"},{"Path":"same"}]'):
            with self.assertRaises(backup.BackupError): retention.read_inventory("approved:","db")
        with patch.object(backup,"local",return_value=False), patch.object(backup,"remote",return_value="approved:"), \
             patch.object(backup,"setting",return_value="approved"), patch.object(backup,"command",return_value=b"root_folder_id = wrong"):
            with self.assertRaises(backup.BackupError): retention.drive_base()
        with patch.object(backup,"local",return_value=True):
            with self.assertRaises(backup.BackupError): retention.drive_base()

    def test_marker_reads_are_bounded(self):
        with patch.object(backup,"command",return_value=b"x"*4097) as command:
            with self.assertRaises(backup.BackupError): retention.read_marker("approved:","db",run_at(40))
            self.assertEqual(command.call_args.args[0][1:4],["cat","--count","4097"])

    def execution(self, apply=False, drift=False, fail_delete=False):
        files,markers=fixture(); plan=retention.plan_retention(files,markers,NOW)
        calls=[]; self.last_calls=calls; scans=0
        def inspect(base,now):
            nonlocal scans
            scans+=1
            current=copy.deepcopy(files)
            if drift and scans>1: current["db"]["new-upload.age"]={"Size":123}
            return copy.deepcopy(plan),current,copy.deepcopy(markers)
        def command(args):
            calls.append(args)
            if fail_delete: raise backup.BackupError("Synthetic trash failure")
            path=args[-1].split(":",1)[1];kind,name=path.split("/")
            del files[kind][name]
            return b""
        with patch.object(retention,"drive_base",return_value="approved:"), patch.object(retention,"inspect",side_effect=inspect), \
             patch.object(retention,"read_inventory",side_effect=lambda base,kind:copy.deepcopy(files[kind])), \
             patch.object(backup,"command",side_effect=command), patch.object(backup,"project",return_value=backup.LIVE):
            result=retention.execute(apply)
        return calls,result

    def test_preview_never_calls_delete(self):
        calls,result=self.execution();self.assertEqual(calls,[]);self.assertEqual(len(result["trash"]),4)

    def test_apply_requires_explicit_arming(self):
        with patch.dict(os.environ,{"EC_BACKUP_RETENTION_ARMED":""}):
            with self.assertRaises(backup.BackupError): self.execution(apply=True)

    def test_changed_inventory_aborts_before_any_deletion(self):
        with patch.dict(os.environ,{"EC_BACKUP_RETENTION_ARMED":retention.ARM}):
            with self.assertRaises(backup.BackupError): self.execution(apply=True,drift=True)
            self.assertEqual(self.last_calls,[])

    def test_armed_apply_only_trashes_exact_pairs_marker_first(self):
        with patch.dict(os.environ,{"EC_BACKUP_RETENTION_ARMED":retention.ARM}):
            calls,result=self.execution(apply=True)
        self.assertEqual(len(calls),8)
        for index,item in enumerate(result["trash"]):
            for offset,suffix in enumerate(("ok","age")):
                self.assertEqual(calls[index*2+offset],["rclone","deletefile","--drive-use-trash=true","--retries","1",f'approved:{item["kind"]}/{item["run"]}.{suffix}'])
        self.assertFalse(any("purge" in call or "cleanup" in call for call in calls))

    def test_delete_failure_stops_immediately(self):
        with patch.dict(os.environ,{"EC_BACKUP_RETENTION_ARMED":retention.ARM}):
            with self.assertRaises(backup.BackupError): self.execution(apply=True,fail_delete=True)
            self.assertEqual(len(self.last_calls),1)


if __name__ == "__main__":
    unittest.main()
