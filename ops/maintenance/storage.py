"""LightShield-only cleanup of known regenerated synthetic output and bytecode.

No runtime release deletion is implemented: there are no deployed releases.
Run dry by default. Never invoke this from untrusted PR code.
"""
import argparse
import contextlib
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from datetime import datetime, timezone

ROOT = Path("/home/lightworld/workspaces/lightshield-ai")
LEGACY = Path("/var/lib/lightshield-ci")
CONTROL = LEGACY / "control"
LOCKS = (Path("/var/lib/lightworld-ci/control/scheduler.lock"),
         CONTROL / "run.lock", CONTROL / "storage-maintenance.lock")
OUTPUTS = {"evaluation.json", "report.json", "index.html", "lab-summary.json",
           "investigations.json", "custody-summary.json"}
ORIGIN = "https://github.com/christianagbotah/lightshield-ai.git"


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args], text=True).strip()


def within(path, base):
    return path == str(base) or path.startswith(str(base) + "/")


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def safe_path(p, *, directory=False):
    require(p.resolve(strict=True) == p, "Symlink or unexpected path: " + str(p))
    st = p.lstat()
    require(st.st_uid == os.geteuid() and st.st_dev == ROOT.stat().st_dev,
            "Unexpected owner or device: " + str(p))
    require(stat.S_ISDIR(st.st_mode) if directory else
            stat.S_ISREG(st.st_mode) and st.st_nlink == 1,
            "Unexpected file type/link count: " + str(p))
    return st


def ancestors():
    out = {os.getpid()}
    pid = os.getppid()
    while pid > 1 and pid not in out:
        out.add(pid)
        try:
            pid = int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[1])
        except FileNotFoundError:
            break
    return out


def check_processes():
    own = ancestors()
    for p in Path("/proc").iterdir():
        if not p.name.isdecimal() or int(p.name) in own:
            continue
        try:
            paths = []
            for name in ("cwd", "exe", "root"):
                try:
                    paths.append(os.readlink(p / name))
                except FileNotFoundError:
                    pass
            try:
                for fd in (p / "fd").iterdir():
                    try:
                        paths.append(os.readlink(fd))
                    except FileNotFoundError:
                        pass
            except FileNotFoundError:
                pass
            try:
                for line in (p / "maps").read_text().splitlines():
                    parts = line.split(maxsplit=5)
                    if len(parts) == 6:
                        paths.append(parts[5])
            except FileNotFoundError:
                pass
            cmd = (p / "cmdline").read_bytes().replace(b"\0", b" ")
            if (any(within(x, ROOT) or within(x, LEGACY) for x in paths)
                or str(ROOT).encode() in cmd or str(LEGACY).encode() in cmd):
                raise RuntimeError("Active project reference: PID " + p.name)
        except (FileNotFoundError, ProcessLookupError):
            continue


def candidates():
    tracked = set(git("ls-files").splitlines())
    magic = {"311": importlib.util.MAGIC_NUMBER}
    legacy_python = Path("/usr/bin/python3.9")
    if legacy_python.is_file():
        magic["39"] = bytes.fromhex(subprocess.check_output(
            [str(legacy_python), "-I", "-B", "-c",
             "import importlib.util; print(importlib.util.MAGIC_NUMBER.hex())"],
            text=True).strip())
    files = []
    directories = []
    build = ROOT / "build"
    if build.exists() or build.is_symlink():
        safe_path(build, directory=True)
        for f in sorted(build.iterdir()):
            if f.name not in OUTPUTS:
                continue
            safe_path(f)
            require(f.stat().st_size <= 2_000_000, "Unexpected output size")
            if f.suffix == ".json":
                body = json.loads(f.read_text())
                if f.name == "investigations.json":
                    require(isinstance(body, list) and all(
                        isinstance(x, dict) and "graph" in x and "triage" in x for x in body),
                        "Unexpected investigation output")
                else:
                    require(isinstance(body, dict) and body.get("mode") == "SYNTHETIC_ONLY",
                            "Not synthetic output")
            else:
                require("synthetic" in f.read_text().lower(), "Not synthetic output")
            files.append(f)
        directories.append(build)
    for name in ("lightshield", "tests"):
        top = ROOT / name
        safe_path(top, directory=True)
        for current, dirs, _ in os.walk(top, followlinks=False):
            for d in list(dirs):
                sub = Path(current) / d
                safe_path(sub, directory=True)
                if d != "__pycache__":
                    continue
                dirs.remove(d)
                directories.append(sub)
                for f in sorted(sub.iterdir()):
                    match = re.fullmatch(r"([A-Za-z0-9_]+)\.cpython-(39|311)(?:\.opt-[0-9]+)?\.pyc", f.name)
                    if not match or match[2] not in magic:
                        continue
                    source = sub.parent / (match[1] + ".py")
                    if not source.is_file() or str(source.relative_to(ROOT)) not in tracked:
                        continue
                    safe_path(source)
                    safe_path(f)
                    with f.open("rb") as stream:
                        require(stream.read(4) == magic[match[2]], "Unknown bytecode")
                    files.append(f)
    for f in files:
        rel = str(f.relative_to(ROOT))
        require(rel not in tracked and subprocess.run(
            ["git", "-C", str(ROOT), "check-ignore", "-q", "--", rel]).returncode == 0,
            "Not ignored generated output: " + rel)
    return files, directories


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    require(os.geteuid() == 0, "Authorized root operator required")
    safe_path(ROOT, directory=True)
    safe_path(LEGACY, directory=True)
    safe_path(CONTROL, directory=True)
    require(stat.S_IMODE(CONTROL.stat().st_mode) & 0o077 == 0,
            "Cleanup report directory must be private")
    require(git("remote", "get-url", "origin") == ORIGIN, "Wrong repository")
    require(not git("status", "--porcelain", "--untracked-files=normal"), "Dirty checkout")
    require(len(git("worktree", "list", "--porcelain").split("worktree ")) == 2,
            "Multiple worktrees need separate review")
    with contextlib.ExitStack() as stack:
        for path in LOCKS:
            # Do not recreate the shared or legacy scheduler lock if missing.
            flags = os.O_RDWR | os.O_NOFOLLOW
            if path == LOCKS[-1]:
                flags |= os.O_CREAT
            fd = os.open(path, flags, 0o600)
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o077,
                    "Unexpected lock ownership or mode")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_processes()
        files, dirs = candidates()
        groups = {}
        removed = []
        for f in files:
            st = safe_path(f)
            key = str(f.parent)
            groups[key] = groups.get(key, 0) + st.st_blocks * 512
            if args.apply:
                f.unlink()
                removed.append(str(f))
        removed_dirs = []
        if args.apply:
            for p in sorted(dirs, key=lambda p: len(p.parts), reverse=True):
                if p.exists() and not any(p.iterdir()):
                    safe_path(p, directory=True)
                    p.rmdir()
                    removed_dirs.append(str(p))
        report = {"utc": datetime.now(timezone.utc).isoformat(),
                  "mode": "apply" if args.apply else "dry-run",
                  "candidate_file_allocated_bytes": groups,
                  "removed_file_count": len(removed), "removed_files": removed,
                  "removed_empty_directories": removed_dirs,
                  "release_pruning": "not applicable; no runtime release deletion authorized by this script"}
        if args.apply:
            dest = CONTROL / ("storage-audit-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + ".json")
            with os.fdopen(os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as f:
                json.dump(report, f, indent=2)
                f.write("\n")
            report["private_report"] = str(dest)
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
