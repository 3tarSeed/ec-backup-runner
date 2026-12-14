#!/usr/bin/env python3
"""Keep 30 days, two recent pairs and the tested recovery set; trash only."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
import re
import sys
import backup

FOLDER = os.environ.get("EC_DRIVE_ROOT_ID", "")
ARM = "keep-30-days-trash-only-v1"
PINNED = json.loads(os.environ.get("EC_RESTORE_PINNED", "{}"))
NAME = re.compile(r"(\d{8}T\d{6}Z-[a-f0-9]{12})\.(age|ok)")


def stamp(run):
    backup.require(backup.RUN.fullmatch(run), "Invalid retention run ID")
    return datetime.strptime(run.split("-")[0], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)


def drive_base():
    backup.require(not backup.local(), "Retention never operates on local rehearsal files")
    base = backup.remote("EC_OFFSITE_REMOTE", "drive")
    raw = backup.command(["rclone", "config", "show", backup.setting("EC_OFFSITE_REMOTE")]).decode()
    folder = re.search(r"^root_folder_id\s*=\s*(\S+)\s*$", raw, re.M)
    backup.require(folder and folder[1] == FOLDER, "Unexpected retention Drive folder")
    return base


def read_inventory(base, kind):
    rows = json.loads(backup.command(["rclone", "lsjson", "--files-only", backup.join(base, kind)]))
    backup.require(isinstance(rows, list) and len(rows) <= 10000, "Invalid retention inventory")
    files = {}
    for row in rows:
        path = row.get("Path")
        backup.require(isinstance(path, str) and "/" not in path and "\\" not in path,
                       "Unexpected nested retention path")
        backup.require(path not in files, "Duplicate Drive filenames require owner review")
        files[path] = row
    return files


def read_marker(base, kind, run):
    raw = backup.command(["rclone", "cat", "--count", "4097", backup.join(base, f"{kind}/{run}.ok")])
    backup.require(len(raw) <= 4096, "Oversized retention marker")
    value = json.loads(raw)
    backup.require(isinstance(value, dict), "Invalid retention marker")
    return value


def plan_retention(inventories, markers, now):
    plan, kept = [], []
    for kind in ("db", "media"):
        files = inventories[kind]
        complete = []
        for path in sorted(files):
            match = NAME.fullmatch(path)
            if not match or match[2] != "ok":
                continue
            run = match[1]
            age = files.get(run + ".age")
            if age is None:
                continue  # Leave orphan/partial and unknown files untouched.
            marker = markers[(kind, run)]
            size = age.get("Size")
            backup.require(type(size) is int and size > 0 and type(files[path].get("Size")) is int
                           and 0 < files[path]["Size"] <= 4096, "Invalid backup pair size")
            backup.require(marker.get("kind") == kind and marker.get("run") == run
                           and type(marker.get("size")) is int and marker["size"] == size
                           and isinstance(marker.get("sha256"), str) and backup.SHA.fullmatch(marker["sha256"]),
                           "Invalid or mismatched retention marker")
            when = stamp(run)
            backup.require(when <= now, "Future backup timestamp blocks retention")
            complete.append((when, run, size + files[path]["Size"]))
        complete.sort(reverse=True)
        backup.require(complete and 0 <= (now - complete[0][0]).total_seconds() < 30 * 3600,
                       "Fresh completed database and media backups are required before retention")
        backup.require(any(run == PINNED[kind] for _, run, _ in complete),
                       "The verified restore set is missing; retention is blocked")
        protected = {run for _, run, _ in complete[:2]} | {PINNED[kind]}
        for when, run, size in complete:
            item = {"kind": kind, "run": run, "bytes": size}
            if when >= now - timedelta(days=30) or run in protected:
                kept.append(item)
            else:
                plan.append(item)
    return {"trash": plan, "keep": kept}


def inspect(base, now):
    inventories, markers = {}, {}
    for kind in ("db", "media"):
        files = inventories[kind] = read_inventory(base, kind)
        for path in files:
            match = NAME.fullmatch(path)
            if match and match[2] == "ok" and match[1] + ".age" in files:
                markers[(kind, match[1])] = read_marker(base, kind, match[1])
    return plan_retention(inventories, markers, now), inventories, markers


def execute(apply=False):
    base = drive_base()
    plan, before, markers = inspect(base, datetime.now(timezone.utc))
    print(json.dumps({"mode": "trash" if apply else "preview", "keepDays": 30,
                      "minimumPairsPerKind": 2, "pinned": PINNED, "plan": plan}, sort_keys=True))
    if not apply:
        return plan
    backup.require(os.environ.get("EC_BACKUP_RETENTION_ARMED") == ARM,
                   "Retention is not armed; preview only")
    backup.require(backup.project() == backup.LIVE, "Retention source must be the approved production project")
    # Re-read both folders and every marker before any removal; abort on drift.
    second, current, current_markers = inspect(base, datetime.now(timezone.utc))
    backup.require(plan == second and before == current and markers == current_markers,
                   "Drive changed after preview; retention stopped without removal")
    for item in plan["trash"]:
        kind, run = item["kind"], item["run"]
        # Marker first: interruption leaves an orphan archive, never a false completion.
        for suffix in ("ok", "age"):
            path = f"{kind}/{run}.{suffix}"
            backup.command(["rclone", "deletefile", "--drive-use-trash=true", "--retries", "1",
                            backup.join(base, path)])
            backup.require(path.split("/")[1] not in read_inventory(base, kind),
                           "Trash removal was not confirmed; stop for owner review")
        print(f"Moved completed {kind} pair {run} to Drive Trash (recoverable in Drive)")
    return plan


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="Move reviewed eligible pairs to Drive Trash only")
    execute(parser.parse_args().apply)


if __name__ == "__main__":
    try:
        main()
    except (backup.BackupError, ValueError, OSError, KeyError, TypeError) as exc:
        print("Retention stopped: " + (str(exc) if isinstance(exc, backup.BackupError) else type(exc).__name__), file=sys.stderr)
        sys.exit(1)
