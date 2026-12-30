"""Online SQLite snapshot utility with a tamper-evident manifest, optional encryption, and retention pruning.

Uses sqlite3.Connection.backup() so a live database can be snapshotted safely (no file-copy races). Each snapshot
gets a sibling <name>.manifest.json carrying a SHA-256 of the snapshot bytes, the plaintext DB digest, size and
timestamp, so `verify()` can prove the snapshot has not changed. With encrypt=True the snapshot is sealed at rest
through app.security.crypto (AES-GCM). Snapshots older than the retention window (default 30 days) are pruned.

CLI:
    python -m app.security.backup --backup  --db data/education.db --dir data/backups [--encrypt]
    python -m app.security.backup --verify  --dir data/backups
    python -m app.security.backup --restore <snapshot> --target data/restored.db

Reports RPO (age of the most recent good snapshot = worst-case data loss) and, on restore, RTO (measured restore
duration)."""
import argparse
import hashlib
import json
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

RETENTION_DAYS = 30


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _db_digest(db_path: Path) -> str:
    """Stable digest of the logical contents (the .dump text), independent of page layout."""
    c = sqlite3.connect(db_path)                 # a sqlite 'with' manages the transaction, not closing (Windows locks the file)
    try:
        return hashlib.sha256("\n".join(c.iterdump()).encode("utf-8")).hexdigest()
    finally:
        c.close()


def backup(db_path, dest_dir, encrypt: bool = False) -> dict:
    db_path, dest_dir = Path(db_path), Path(dest_dir)
    if not db_path.exists():
        raise FileNotFoundError(f"database not found: {db_path}")
    dest_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    tmp = dest_dir / f"{db_path.stem}-{stamp}.sqlite"

    t0 = time.perf_counter()
    src = sqlite3.connect(db_path)
    try:
        dst = sqlite3.connect(tmp)
        with dst:
            src.backup(dst)           # online hot backup
        dst.close()
    finally:
        src.close()
    db_digest = _db_digest(tmp)
    raw = tmp.read_bytes()

    if encrypt:
        from app.security import crypto
        snap = dest_dir / f"{db_path.stem}-{stamp}.sqlite.enc"
        snap.write_bytes(crypto.encrypt_bytes(raw, aad=db_digest.encode()))
        tmp.unlink()
    else:
        snap = tmp

    stored = snap.read_bytes()
    manifest = {"snapshot": snap.name, "created": datetime.now(timezone.utc).isoformat(), "encrypted": encrypt,
                "bytes": len(stored), "sha256": _sha256(stored), "db_digest": db_digest,
                "source": str(db_path), "backup_ms": round((time.perf_counter() - t0) * 1000, 2)}
    (dest_dir / f"{snap.name}.manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    manifest["pruned"] = prune(dest_dir)
    return manifest


def _manifests(dest_dir) -> list[tuple[Path, dict]]:
    out = []
    for mf in sorted(Path(dest_dir).glob("*.manifest.json")):
        try:
            out.append((mf, json.loads(mf.read_text(encoding="utf-8"))))
        except (ValueError, OSError):
            pass
    return out


def verify(dest_dir=None, snapshot=None) -> dict:
    """Recompute each snapshot's SHA-256 and compare to its manifest. Pass a single snapshot or a directory."""
    results = []
    if snapshot:
        snap = Path(snapshot)
        mf = snap.with_name(snap.name + ".manifest.json")
        manifests = [(mf, json.loads(mf.read_text(encoding="utf-8")))] if mf.exists() else []
    else:
        manifests = _manifests(dest_dir)
    for mf, m in manifests:
        snap = mf.parent / m["snapshot"]
        if not snap.exists():
            results.append({"snapshot": m["snapshot"], "valid": False, "reason": "snapshot file missing"})
            continue
        ok = _sha256(snap.read_bytes()) == m["sha256"] and snap.stat().st_size == m["bytes"]
        results.append({"snapshot": m["snapshot"], "valid": ok, "created": m["created"],
                        "reason": "intact" if ok else "sha256/size mismatch - snapshot altered"})
    newest = max((m for _, m in manifests), key=lambda m: m["created"], default=None)
    rpo = None
    if newest:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(newest["created"])).total_seconds()
        rpo = round(age, 1)
    return {"snapshots": results, "all_valid": all(r["valid"] for r in results) if results else True,
            "count": len(results), "rpo_seconds": rpo}


def restore(snapshot, target) -> dict:
    """Restore a snapshot to `target`, verifying integrity first. Returns RTO (restore duration) and the digest."""
    snapshot, target = Path(snapshot), Path(target)
    mf = snapshot.with_name(snapshot.name + ".manifest.json")
    manifest = json.loads(mf.read_text(encoding="utf-8")) if mf.exists() else {}
    data = snapshot.read_bytes()
    if manifest and _sha256(data) != manifest.get("sha256"):
        raise ValueError("refusing to restore: snapshot SHA-256 does not match its manifest (tampered or corrupt)")
    t0 = time.perf_counter()
    if manifest.get("encrypted"):
        from app.security import crypto
        data = crypto.decrypt_bytes(data, aad=manifest.get("db_digest", "").encode())
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    rto = round((time.perf_counter() - t0) * 1000, 2)
    digest = _db_digest(target)
    ok = (not manifest) or digest == manifest.get("db_digest")
    return {"restored_to": str(target), "rto_ms": rto, "db_digest": digest,
            "integrity": "verified" if ok else "digest mismatch after restore"}


def prune(dest_dir, days: int = RETENTION_DAYS) -> list:
    cutoff = time.time() - days * 86400
    removed = []
    for mf, m in _manifests(dest_dir):
        try:
            created = datetime.fromisoformat(m["created"]).timestamp()
        except ValueError:
            continue
        if created < cutoff:
            snap = mf.parent / m["snapshot"]
            snap.unlink(missing_ok=True)
            mf.unlink(missing_ok=True)
            removed.append(m["snapshot"])
    return removed


def _cli(argv=None) -> int:
    p = argparse.ArgumentParser(prog="backup", description="Online SQLite snapshot / verify / restore.")
    p.add_argument("--backup", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--restore", metavar="SNAPSHOT")
    p.add_argument("--db", default="data/education.db")
    p.add_argument("--dir", default="data/backups")
    p.add_argument("--target", default="data/restored.db")
    p.add_argument("--encrypt", action="store_true")
    p.add_argument("--days", type=int, default=RETENTION_DAYS)
    args = p.parse_args(argv)
    if args.backup:
        print(json.dumps(backup(args.db, args.dir, encrypt=args.encrypt), indent=2))
    elif args.verify:
        r = verify(args.dir)
        print(json.dumps(r, indent=2))
        return 0 if r["all_valid"] else 1
    elif args.restore:
        print(json.dumps(restore(args.restore, args.target), indent=2))
    else:
        p.print_help()
    return 0


if __name__ == "__main__":
    import sys as _sys
    _sys.exit(_cli())
