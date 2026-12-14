#!/usr/bin/env python3
"""Create encrypted Drive snapshots and restore them into an isolated target."""
import argparse
import base64
import configparser
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import parse_qs, unquote, urlsplit
from uuid import uuid4

LIVE = os.environ.get("EC_SOURCE_REF", "")
REF = re.compile(r"[a-z0-9]{20}")
RUN = re.compile(r"\d{8}T\d{6}Z-[a-f0-9]{12}")
SHA = re.compile(r"[a-f0-9]{64}")
# Match the Supabase Storage object-key character set used by the recovery endpoint.
SUPABASE_OBJECT_KEY = re.compile(r"[A-Za-z0-9_/!.*'() &$=@;:+,?-]+")
BLOCKED_SCHEMAS = {"public", "auth", "storage", "cron", "vault", "backup_guard", "information_schema"}


def require(condition, message):
    if not condition:
        raise BackupError(message)


def setting(name):
    value = os.environ.get(name)
    require(value, f"Missing {name}")
    return value


def local():
    return os.environ.get("EC_LOCAL_REHEARSAL") == "1"


def command_failure(stderr):
    # Classify locally; never include raw stderr, connection URIs, SQL or tokens.
    message = (stderr or b"").decode("utf-8", errors="replace").lower()
    groups = (
        ("TLS certificate verification", ("certificate verify failed", "certificate verification failed", "root certificate", "server certificate", "self-signed certificate")),
        ("database authentication", ("password authentication failed", "no password supplied", "tenant or user not found")),
        ("DNS resolution", ("could not translate host name", "name or service not known")),
        ("network connection", ("connection timed out", "timeout expired", "connection refused", "network is unreachable")),
        ("pooler startup parameter", ("unsupported startup parameter",)),
        ("database permission", ("permission denied",)),
        ("OAuth refresh authorization", ("invalid_grant", "invalid_client", "failed to refresh token", "token expired", "expired token")),
        ("remote authorization", ("accessdenied", "access denied", "unauthorized", "forbidden", "signaturedoesnotmatch", "invalidaccesskeyid", "invalidtoken", "invalid jwt", "insufficientpermissions", "insufficient permission", "insufficient authentication scopes")),
        ("remote missing folder or bucket", ("nosuchbucket", "directory not found", "file not found", "couldn't find root directory")),
        ("remote configuration", ("didn't find section", "failed to decrypt", "couldn't decode", "missing client", "empty token", "oauth token")),
        ("remote API disabled", ("has not been used in project", "accessnotconfigured", "api is disabled")),

    )
    for label, patterns in groups:
        if any(pattern in message for pattern in patterns):
            return label
    return "unclassified tool failure"


def command(args, *, env=None, out=subprocess.PIPE):
    result = subprocess.run(args, env=env, stdout=out, stderr=subprocess.PIPE)
    require(result.returncode == 0, f"{args[0]} command failed ({result.returncode}): {command_failure(result.stderr)}")
    return result.stdout


def refresh_source_storage_session():
    path = Path(setting("RCLONE_CONFIG"))
    info = path.stat()
    require(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
            "Storage configuration must be private")
    conf = configparser.ConfigParser(interpolation=None)
    conf.read(path)
    name = setting("EC_SOURCE_MEDIA_REMOTE")
    require(conf.has_section(name) and conf[name].get("type") == "s3",
            "Missing source Storage configuration")
    database = pg_config(setting("EC_SOURCE_DSN"), project(), True)
    token = sql(database, "SELECT ec_backup_private.storage_session()").strip()
    require(re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token),
            "Invalid scoped Storage session")
    try:
        raw = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
    except (ValueError, TypeError):
        raise BackupError("Invalid scoped Storage claims")
    now = int(datetime.now(timezone.utc).timestamp())
    require(claims.get("role") == "ec_media_backup" and claims.get("ref") == setting("EC_SOURCE_REF")
            and claims.get("iss") == "supabase" and claims.get("aud") == "authenticated"
            and claims.get("jti") == "ec-offsite-backup-v1"
            and isinstance(claims.get("exp"), int) and now + 1800 <= claims["exp"] <= now + 3660,
            "Storage session must be short-lived and limited to the backup role")
    conf.set(name, "session_token", token)
    # File stays in mode-0600 ephemeral scratch; never print the session or config.
    with path.open("w") as output:
        conf.write(output)


def remote(variable, backend, ref=None):
    name = setting(variable)
    require(re.fullmatch(r"[A-Za-z0-9_-]+", name), "Invalid rclone remote name")
    # Capture privately; never print config output (it includes credentials).
    # config show supports the existing Ubuntu rclone; redacted requires newer releases.
    if variable == "EC_SOURCE_MEDIA_REMOTE" and not local():
        refresh_source_storage_session()
    raw = command(["rclone", "config", "show", name]).decode()
    conf = dict(re.findall(r"^([a-z_]+)[ \t]*=[ \t]*([^\r\n]*?)[ \t]*$", raw, re.M))
    synthetic_drive = backend == "drive" and os.environ.get("EC_SYNTHETIC_DRIVE") == "1"
    if local() and not synthetic_drive:
        require(conf.get("type") == "local", "Local rehearsal requires a local rclone remote")
        return f"{name}:{Path(setting(variable + '_ROOT')).resolve()}"
    require(conf.get("type") == backend, "Incorrect rclone backend")
    if backend == "drive":
        require(conf.get("root_folder_id"), "Drive remote must be rooted in the designated private folder")
    else:
        endpoint = urlsplit(conf.get("endpoint", ""))
        require(endpoint.scheme == "https" and endpoint.hostname == f"{ref}.storage.supabase.co"
                and endpoint.path.rstrip("/") == "/storage/v1/s3", "Storage endpoint does not match the project")
    return f"{name}:"


def join(base, key):
    return base + ("" if base.endswith(":") else "/") + key


def scope(variable, pattern):
    values = setting(variable).split(",")
    require(len(set(values)) == len(values) and all(re.fullmatch(pattern, x) for x in values),
            f"Invalid {variable} allowlist")
    return values


def schemas():
    values = scope("EC_SCHEMAS", r"[a-z_][a-z0-9_]*")
    require(not (set(values) & BLOCKED_SCHEMAS) and not any(x.startswith("pg_") for x in values),
            "Use a reviewed application-only schema allowlist")
    return values


def buckets():
    return scope("EC_MEDIA_BUCKETS", r"[a-z0-9][a-z0-9_-]{0,62}")


def project(restore=False):
    if local():
        return ""
    source = setting("EC_SOURCE_REF")
    require(REF.fullmatch(source), "Invalid source project reference")
    if restore:
        target = setting("EC_RECOVERY_REF")
        require(REF.fullmatch(target) and target not in (LIVE, source), "Recovery project must be isolated")
        return target
    require(setting("EC_BACKUP_ARMED") == source, "Source backups are not armed")
    return source


def pg_config(dsn, ref, readonly):
    uri = urlsplit(dsn)
    host = uri.hostname or ""
    user = unquote(uri.username or "")
    database = unquote(uri.path[1:])
    options = parse_qs(uri.query, keep_blank_values=True, strict_parsing=True) if uri.query else {}
    require(uri.scheme in ("postgres", "postgresql") and user and database and not uri.fragment
            and set(options) <= {"sslmode"}, "Invalid PostgreSQL connection URI")
    if local():
        require(host in ("127.0.0.1", "::1") and not ref, "Rehearsal accepts loopback only")
    else:
        require(uri.port in (None, 5432) and (host == f"db.{ref}.supabase.co" or
                (host.endswith(".pooler.supabase.com") and user.endswith("." + ref))),
                "PostgreSQL endpoint does not match the project")
    config = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    config.update(PGHOST=host, PGPORT=str(uri.port or 5432), PGUSER=user, PGDATABASE=database,
                  PGPASSWORD=unquote(uri.password or ""), PGCONNECT_TIMEOUT="10",
                  PGSSLMODE="disable" if local() else "verify-full")
    if not local():
        config["PGSSLROOTCERT"] = setting("EC_PG_CA_FILE")
    if readonly:
        config["PGOPTIONS"] = "-c default_transaction_read_only=on -c statement_timeout=2700000"
    return config


def recovery():
    dsn = setting("EC_RECOVERY_DSN")
    require(LIVE not in dsn and dsn != os.environ.get("EC_SOURCE_DSN"), "Unsafe recovery connection")
    target = pg_config(dsn, project(True), False)
    marker = setting("EC_RECOVERY_MARKER")
    require(re.fullmatch(r"[a-f0-9]{32,64}", marker), "Invalid isolation marker")
    require(sql(target, "SELECT marker FROM backup_guard.restore_target").splitlines() == [marker],
            "Recovery database marker mismatch")
    return target


def sql(env, query):
    return command(["psql", "-XAtw", "-v", "ON_ERROR_STOP=1", "-c", query], env=env).decode()


def digest(stream, algorithm="sha256"):
    result = hashlib.new(algorithm)
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        result.update(block)
    return result.hexdigest()


def sha(path):
    with path.open("rb") as stream:
        return digest(stream)


def upload(path, destination, flags=()):
    command(["rclone", "copyto", "--immutable", "--checksum", *flags, str(path), destination])
    with subprocess.Popen(["rclone", "cat", destination], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        checksum = digest(process.stdout)
        require(process.wait() == 0 and checksum == sha(path), "Remote readback checksum failed")


def encrypt(path, producer):
    recipient = setting("EC_AGE_RECIPIENT")
    require(recipient.startswith("age1"), "Expected an age X25519 public recipient")
    with path.open("xb") as out, subprocess.Popen(
            ["age", "-r", recipient], stdin=subprocess.PIPE, stdout=out,
            stderr=subprocess.DEVNULL) as age:
        try:
            producer(age.stdin)
        finally:
            age.stdin.close()
        require(age.wait() == 0, "Encryption failed")


def dump(path, _scratch):
    database = pg_config(setting("EC_SOURCE_DSN"), project(), True)
    args = ["pg_dump", "--no-password", "--format=custom", "--strict-names", "--lock-wait-timeout=5s"]
    args.extend("--schema=" + name for name in schemas())
    encrypt(path, lambda stream: command(args, env=database, out=stream))


def safe_key(key):
    require(isinstance(key, str) and key and not any(c in key for c in "\\\0\r\n")
            and all(part not in ("", ".", "..") for part in key.split("/")), "Unsafe object key")
    return key


def inventory(base):
    rows = json.loads(command(["rclone", "lsjson", "-R", "--files-only", "--hash", base]))
    files = {}
    for row in rows:
        key = safe_key(row["Path"])
        require(key not in files and row["Size"] >= 0, "Ambiguous inventory")
        files[key] = {k: row.get(k) for k in ("Size", "ModTime", "MimeType", "Hashes")}
    return files


def fetch(source, path):
    with path.open("wb") as out:
        command(["rclone", "cat", source], out=out)


def archive_media(path, scratch):
    base = remote("EC_SOURCE_MEDIA_REMOTE", "s3", project())
    listed = {bucket: inventory(join(base, bucket)) for bucket in buckets()}
    manifest = {"version": 1, "buckets": list(listed), "objects": []}
    obj, manifest_file = scratch / "object", scratch / "manifest.json"

    def pack(stream):
        with tarfile.open(fileobj=stream, mode="w|gz") as tar:
            for bucket, items in listed.items():
                for key, info in sorted(items.items()):
                    fetch(join(base, f"{bucket}/{key}"), obj)
                    require(obj.stat().st_size == info["Size"], "Source object changed")
                    for algorithm, expected in (info["Hashes"] or {}).items():
                        algorithm = algorithm.lower().replace("-", "")
                        if algorithm in ("md5", "sha1", "sha256") and expected:
                            with obj.open("rb") as file:
                                require(digest(file, algorithm) == expected.lower(),
                                        "Source checksum mismatch")
                    manifest["objects"].append({"bucket": bucket, "key": key, "size": info["Size"],
                                                "sha256": sha(obj), "mime": info["MimeType"]})
                    tar.add(obj, arcname=f"objects/{bucket}/{key}")
                    obj.unlink()
            require(all(inventory(join(base, b)) == listed[b] for b in listed),
                    "Storage inventory changed during backup")
            manifest_file.write_text(json.dumps(manifest, ensure_ascii=False))
            tar.add(manifest_file, arcname="manifest.json")
    encrypt(path, pack)


def save_snapshot(kind, scratch):
    base = remote("EC_OFFSITE_REMOTE", "drive")
    run = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:12]
    path = scratch / (run + ".age")
    (dump if kind == "db" else archive_media)(path, scratch)
    upload(path, join(base, f"{kind}/{path.name}"))
    marker = scratch / (run + ".ok")
    marker.write_text(json.dumps({"kind": kind, "run": run, "sha256": sha(path), "size": path.stat().st_size}))
    upload(marker, join(base, f"{kind}/{marker.name}"))
    print(f"Verified {kind} backup {run} ({path.stat().st_size} encrypted bytes)")


def load_snapshot(kind, run, scratch):
    require(RUN.fullmatch(run), "Invalid backup run ID")
    base = remote("EC_OFFSITE_REMOTE", "drive")
    marker = json.loads(command(["rclone", "cat", "--count", "4096", join(base, f"{kind}/{run}.ok")]))
    require(marker["kind"] == kind and marker["run"] == run and SHA.fullmatch(marker["sha256"]),
            "Invalid backup marker")
    path, plain = scratch / "snapshot.age", scratch / "snapshot"
    fetch(join(base, f"{kind}/{run}.age"), path)
    require(path.stat().st_size == marker["size"] and sha(path) == marker["sha256"],
            "Backup failed integrity verification")
    with plain.open("xb") as out:
        command(["age", "-d", "-i", setting("EC_AGE_IDENTITY_FILE"), str(path)], out=out)
    return plain


def restore_database(run, scratch):
    target = recovery()
    names = ",".join(f"'{name}'" for name in schemas())
    require(not sql(target, f"SELECT nspname FROM pg_namespace WHERE nspname IN ({names})").strip(),
            "Recovery already contains an application schema")
    snapshot = load_snapshot("db", run, scratch)
    command(["pg_restore", "--no-password", "--no-owner", "--exit-on-error", "--single-transaction",
             "--dbname", target["PGDATABASE"], str(snapshot)], env=target)
    print(f"Restored database snapshot {run} into the isolated target")


def restore_media(run, scratch):
    recovery()  # A media restore also requires the isolated database marker.
    base = remote("EC_RECOVERY_MEDIA_REMOTE", "s3", project(True))
    if local():
        target = Path(setting("EC_RECOVERY_MEDIA_REMOTE_ROOT")).resolve()
        for variable in ("EC_SOURCE_MEDIA_REMOTE_ROOT", "EC_OFFSITE_REMOTE_ROOT"):
            forbidden = Path(setting(variable)).resolve()
            require(target != forbidden and target not in forbidden.parents and forbidden not in target.parents,
                    "Recovery media path overlaps a source or backup directory")
    snapshot = load_snapshot("media", run, scratch)
    names = buckets()
    obj = scratch / "object"
    records = {}
    manifest = None

    with tarfile.open(snapshot, mode="r|gz") as tar:
        for member in tar:
            key = safe_key(member.name)
            require(member.isfile() and manifest is None and key not in records, "Invalid media archive")
            with tar.extractfile(member) as data:
                if key == "manifest.json":
                    require(member.size <= 128 * 1024 * 1024, "Media manifest too large")
                    manifest = json.load(data)
                else:
                    records[key] = (member.size, digest(data))
    require(manifest and manifest["version"] == 1 and manifest["buckets"] == names, "Media scope mismatch")
    target_limit = None
    if not local() and (raw_limit := os.environ.get("EC_RECOVERY_MEDIA_MAX_BYTES")) is not None:
        require(re.fullmatch(r"[1-9][0-9]{0,14}", raw_limit), "Invalid recovery media size limit")
        target_limit = int(raw_limit)
    expected = {}
    for item in manifest["objects"]:
        bucket = item["bucket"]
        require(bucket in names, "Unexpected bucket")
        object_key = safe_key(item["key"])
        key = f"objects/{bucket}/{object_key}"
        mime = item.get("mime") or "application/octet-stream"
        require(key not in expected and key in records and records[key] == (item["size"], item["sha256"])
                and not any(char in mime for char in "\0\r\n"), "Invalid media checksum or metadata")
        if not local():
            require(SUPABASE_OBJECT_KEY.fullmatch(object_key),
                    f"Supabase recovery does not accept object key {bucket}/{object_key!r}")
            require(target_limit is None or records[key][0] <= target_limit,
                    f"Object exceeds the configured recovery limit: {bucket}/{object_key!r}")
        expected[key] = mime
    require(set(records) == set(expected), "Media manifest is incomplete")
    for bucket in names:
        require(not inventory(join(base, bucket)), "Recovery bucket must be empty")
    with tarfile.open(snapshot, mode="r|gz") as tar:
        for member in tar:
            if member.name == "manifest.json":
                break
            with tar.extractfile(member) as data, obj.open("wb") as out:
                shutil.copyfileobj(data, out)
            flags = () if local() else ("--metadata", "--metadata-set", "content-type=" + expected[member.name])
            upload(obj, join(base, member.name.removeprefix("objects/")), flags)
    print(f"Restored and verified {len(expected)} objects from {run}")


def preflight():
    require(not local(), "Production preflight requires a hosted source")
    project()
    base = remote("EC_OFFSITE_REMOTE", "drive")
    redacted = command(["rclone", "config", "show", setting("EC_OFFSITE_REMOTE")]).decode()
    folder = re.search(r"^root_folder_id\s*=\s*(\S+)\s*$", redacted, re.M)
    require(folder and folder[1] == setting("EC_DRIVE_ROOT_ID"),
            "Unexpected backup Drive folder")
    database = pg_config(setting("EC_SOURCE_DSN"), project(), True)
    require(sql(database, "SELECT current_setting('transaction_read_only')").strip() == "on",
            "Backup source session must enforce read-only transactions")
    # Supabase-owned pg_net queues have unavoidable PUBLIC ACLs. No app write
    # privilege is exempted; every source command also uses read-only PGOPTIONS.
    require(sql(database, "SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication FROM pg_roles WHERE rolname=current_user").strip() == "f",
            "Use a dedicated read-only backup role, not an administrator")
    require(sql(database, "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema' AND c.relkind IN ('r','p','v','m','f') AND has_schema_privilege(current_user,n.oid,'USAGE') AND NOT (n.nspname='net' AND c.relname IN ('_http_response','http_request_queue') AND c.relowner=(SELECT oid FROM pg_roles WHERE rolname='supabase_admin')) AND has_table_privilege(current_user,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')").strip() == "0",
            "Backup role has write privileges")
    names = ",".join(f"'{name}'" for name in schemas())
    count = sql(database, f"SELECT count(*) FROM pg_namespace WHERE nspname IN ({names})").strip()
    require(count == str(len(schemas())), "A required application schema is missing")
    database_bytes = int(sql(database, f"SELECT coalesce(sum(pg_total_relation_size(c.oid)),0) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ({names}) AND c.relkind IN ('r','m')").strip())
    storage = remote("EC_SOURCE_MEDIA_REMOTE", "s3", project())
    media_bytes = sum(sum(item["Size"] for item in inventory(join(storage, bucket)).values()) for bucket in buckets())
    quota = json.loads(command(["rclone", "about", base, "--json"]))
    free = quota.get("free")
    # Reserve 5 GiB in Drive, plus twice the current uncompressed source estimate.
    require(isinstance(free, int) and free >= 5 * 1024**3 + 2 * (database_bytes + media_bytes),
            "Insufficient verified Drive capacity; stop rather than delete old backups")
    scratch_free = shutil.disk_usage(setting("EC_SCRATCH")).free
    require(scratch_free >= 1024**3 + 2 * (database_bytes + media_bytes),
            "Insufficient runner scratch capacity")
    print("PASS approved Drive folder, read-only source role, schema scope and capacity")

def check():
    base = remote("EC_OFFSITE_REMOTE", "drive")
    now = datetime.now(timezone.utc)
    limits = []
    for kind, default in (("db", "2"), ("media", "30")):
        raw = os.environ.get("EC_" + kind.upper() + "_MAX_AGE_HOURS", default)
        require(re.fullmatch(r"[1-9][0-9]?", raw), "Invalid backup freshness limit")
        limits.append((kind, int(raw)))
    for kind, max_hours in limits:
        files = inventory(join(base, kind))
        completed = [p[:-3] for p in files if p.endswith(".ok") and RUN.fullmatch(p[:-3])
                     and p[:-3] + ".age" in files]
        require(completed, f"No completed {kind} backups")
        run = max(completed)
        stamp = datetime.strptime(run.split("-")[0], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        require(0 <= (now - stamp).total_seconds() < max_hours * 3600, f"{kind} backups are stale")
        print(f"Latest completed {kind} backup: {run}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("backup-db", "backup-media", "restore-db", "restore-media", "check", "preflight"))
    parser.add_argument("run", nargs="?")
    args = parser.parse_args()
    require(args.action.startswith("restore-") == (args.run is not None), "Restore requires one run ID")
    os.umask(0o077)
    base = Path(setting("EC_SCRATCH")).resolve()
    info = base.stat()
    require(base.is_dir() and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
            "Scratch must be a private directory owned by the runner")
    with (base / (args.action + ".lock")).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(dir=base, prefix="run-") as path:
            scratch = Path(path)
            if args.action == "preflight":
                preflight()
            elif args.action == "check":
                check()
            elif args.action.startswith("backup-"):
                save_snapshot(args.action[7:], scratch)
            elif args.action == "restore-db":
                restore_database(args.run, scratch)
            else:
                restore_media(args.run, scratch)


class BackupError(Exception):
    pass


if __name__ == "__main__":
    try:
        main()
    except BackupError as exc:
        print(f"Backup tooling failed: {exc}", file=sys.stderr)
        sys.exit(1)
    except (ValueError, OSError, KeyError, TypeError, tarfile.TarError) as exc:
        print(f"Backup tooling failed: {type(exc).__name__}", file=sys.stderr)
        sys.exit(1)
