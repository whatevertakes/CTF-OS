"""Local OSS research ledger, separate from CTF solve and submission state."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import resource
import subprocess
import uuid
from pathlib import Path

from ctf_os.config import EngineConfig
from ctf_os.director.leases import LeaseBroker, LeaseError
from ctf_os.director.resources import ResourceVector
from ctf_os.models import utc_now
from ctf_os.store.atomic import atomic_write_json, atomic_write_text, read_json
from ctf_os.store.locks import FileLock


class ResearchError(ValueError):
    pass


def _directory(config: EngineConfig, name: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", name) or name in {".", ".."}:
        raise ResearchError("invalid research ID")
    return config.state_root / "research" / name


def _load(directory: Path) -> dict:
    state = read_json(directory / "state.json")
    if state.get("schema") != 1 or state.get("mode") != "oss-research":
        raise ResearchError("invalid research state")
    return state


def _save(directory: Path, state: dict) -> None:
    state["updated_at"] = utc_now()
    atomic_write_json(directory / "state.json", state)


def create(config: EngineConfig, name: str, source: Path, version: str) -> dict:
    if not version.strip() or len(version) > 200:
        raise ResearchError("exact source version is required")
    source = source.absolute()
    if source.is_symlink() or not source.is_dir() or source.resolve() != source:
        raise ResearchError("source must be a real local directory without symlink components")
    directory = _directory(config, name)
    directory.mkdir(parents=True, exist_ok=True)
    with FileLock(directory / ".lock") as lock:
        lock.acquire()
        if (directory / "state.json").exists():
            raise ResearchError("research ID already exists")
        revision = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"],
                                  capture_output=True, text=True, check=False)
        dirty = subprocess.run(["git", "-C", str(source), "status", "--porcelain"],
                               capture_output=True, text=True, check=False)
        state = {"schema": 1, "mode": "oss-research", "id": name,
                 "status": "open", "source": str(source), "version": version,
                 "git_commit": revision.stdout.strip() if revision.returncode == 0 else None,
                 "git_dirty": bool(dirty.stdout) if dirty.returncode == 0 else None,
                 "created_at": utc_now(), "notes": [], "hypotheses": [],
                 "observations": [], "runs": [], "review": None}
        _save(directory, state)
        return state


def inventory(config: EngineConfig, name: str) -> dict:
    directory = _directory(config, name)
    with FileLock(directory / ".lock") as lock:
        lock.acquire()
        state = _load(directory)
        source = Path(state["source"])
        directories: list[str] = []
        documents: list[str] = []
        file_count = 0
        for base, names, files in os.walk(source, followlinks=False):
            names[:] = sorted(n for n in names if n != ".git" and
                              not (Path(base) / n).is_symlink())
            relative = Path(base).relative_to(source)
            directories.append(str(relative))
            for filename in sorted(files):
                path = Path(base) / filename
                if path.is_symlink() or not path.is_file():
                    continue
                file_count += 1
                if filename.lower().endswith((".md", ".rst", ".txt")) or filename.lower() in {"readme", "license"}:
                    documents.append(str(path.relative_to(source)))
                if file_count + len(directories) > 20000:
                    raise ResearchError("source inventory exceeds 20000 entries")
        result = {"at": utc_now(), "directories": directories,
                  "documents": documents, "file_count": file_count}
        state["inventory"] = result
        _save(directory, state)
        return result


def update(config: EngineConfig, name: str, kind: str, statement: str,
           evidence: str | None = None) -> dict:
    if not statement.strip() or len(statement) > 10000:
        raise ResearchError("statement must be 1..10000 characters")
    directory = _directory(config, name)
    with FileLock(directory / ".lock") as lock:
        lock.acquire()
        state = _load(directory)
        if state["status"] != "open":
            raise ResearchError("research is closed")
        if kind == "observation":
            if not evidence:
                raise ResearchError("observation requires a run ID")
            run = next((r for r in state["runs"] if r["id"] == evidence), None)
            if run is None or run["status"] not in {"passed", "failed"}:
                raise ResearchError("evidence must reference a completed run")
        record = {"id": uuid.uuid4().hex[:12], "text": statement,
                  "created_at": utc_now()}
        if kind == "observation":
            record["run_id"] = evidence
            record["stdout_sha256"] = run["stdout_sha256"]
            record["stderr_sha256"] = run["stderr_sha256"]
        state[{"note": "notes", "hypothesis": "hypotheses",
               "observation": "observations"}[kind]].append(record)
        _save(directory, state)
        return record


def status(config: EngineConfig, name: str) -> dict:
    return _load(_directory(config, name))


PROJECT_RECORDS = ("notes", "hypotheses", "observations", "runs")
MAX_PINS = 4


def records(state: dict):
    for section in PROJECT_RECORDS:
        for entry in state.get(section, []):
            yield section, entry


def get_record(config: EngineConfig, name: str, record_id: str) -> dict:
    for section, entry in records(status(config, name)):
        if entry["id"] == record_id:
            return {"section": section, "record": entry}
    raise ResearchError("unknown project record ID")


def pin_record(config: EngineConfig, name: str, record_id: str, *, remove: bool) -> list[str]:
    directory = _directory(config, name)
    with FileLock(directory / ".lock") as lock:
        lock.acquire()
        state = _load(directory)
        pins = state.setdefault("context_pins", [])
        if remove and record_id in pins:
            pins.remove(record_id)
        elif not remove and record_id not in pins:
            if not any(entry["id"] == record_id for _, entry in records(state)):
                raise ResearchError("unknown project record ID")
            if len(pins) >= MAX_PINS:
                raise ResearchError(f"at most {MAX_PINS} project records can be pinned")
            pins.append(record_id)
        _save(directory, state)
        return pins


def _process_start(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


# Keep memory for host services while allowing the research pool to use every CPU.
HOST_MEMORY_RESERVE_MIB = 2048


def _memory_mib(field: str) -> int:
    for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
        if line.startswith(field + ":"):
            return int(line.split()[1]) // 1024
    raise ResearchError(f"cannot determine host {field}")


def host_capacity() -> ResourceVector:
    return ResourceVector(
        cpu=os.cpu_count() or 1,
        memory_mib=max(0, _memory_mib("MemTotal") - HOST_MEMORY_RESERVE_MIB),
        gpu=1,
    )


def _broker() -> LeaseBroker:
    return LeaseBroker(
        Path.home() / ".local/state/wt-research-engine/leases", host_capacity(), resize_idle=True,
    )


def host_resources() -> dict:
    snapshot = _broker().status()
    return {"capacity": snapshot.capacity.as_dict(), "reserved": snapshot.used.as_dict(),
            "available": snapshot.available.as_dict(), "queued": snapshot.queued,
            "host_memory_reserve_mib": HOST_MEMORY_RESERVE_MIB,
            "observed_host": {"memory_available_mib": _memory_mib("MemAvailable"),
                              "load_average": list(os.getloadavg())}}


def _remove_owned_container(record: dict, cidfile: Path) -> None:
    token = record.get("container_token")
    if token is None:
        _remove_container(cidfile)
        return
    if not re.fullmatch(r"[a-f0-9]{32}", token):
        raise ResearchError("invalid research container token")
    containers = subprocess.run(
        ["docker", "ps", "-aq", "--no-trunc", "--filter", f"label=wt.research.run={token}"],
        capture_output=True, text=True, check=False, timeout=15,
    )
    if containers.returncode:
        raise ResearchError("could not enumerate owned research containers")
    containers = containers.stdout.split()
    if len(containers) > 1 or any(not re.fullmatch(r"[a-f0-9]{64}", cid) for cid in containers):
        raise ResearchError("ambiguous research container ownership")
    if containers:
        _remove_container_id(containers[0])
    cidfile.unlink(missing_ok=True)


def _release_orphan(record: dict) -> None:
    owner = record.get("container_token")
    if owner is None:
        return
    broker = _broker()
    for lease in broker.status().leases:
        if lease.owner == owner:
            broker.release_orphaned_durable(lease.lease_id, owner=owner, missing_ok=True)


def _remove_container(cidfile: Path) -> None:
    if not cidfile.exists():
        return
    container_id = cidfile.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{64}", container_id):
        raise ResearchError("invalid research container ID")
    _remove_container_id(container_id)
    cidfile.unlink(missing_ok=True)


def _remove_container_id(container_id: str) -> None:
    result = subprocess.run(
        ["docker", "rm", "-f", container_id], capture_output=True, text=True,
        timeout=15, check=False,
    )
    if result.returncode and "No such container:" not in result.stderr:
        raise ResearchError("could not confirm research container removal")


def stop(config: EngineConfig, name: str, run_id: str) -> dict:
    directory = _directory(config, name)
    with FileLock(directory / ".lock") as lock:
        lock.acquire()
        state = _load(directory)
        run = next((item for item in state["runs"] if item["id"] == run_id), None)
        if run is None or run["status"] != "running":
            raise ResearchError("run is not active")
        cidfile = directory / f".container-{run_id}.id"
        if not cidfile.is_file():
            raise ResearchError("container ID not published; retry after launch")
        _remove_owned_container(run, cidfile)
        run["stop_requested"] = True
        _save(directory, state)
        return run


def recover(config: EngineConfig, name: str) -> dict:
    directory = _directory(config, name)
    with FileLock(directory / ".lock") as lock:
        lock.acquire()
        state = _load(directory)
        changed = False
        for record in state["runs"]:
            if record["status"] != "running":
                continue
            if record.get("owner_start") is None or _process_start(record["owner_pid"]) == record["owner_start"]:
                continue  # Leave active or unverifiable parallel jobs untouched.
            run_dir = directory / "runs" / record["id"]
            # The Docker create client inherits the launch lock descriptor.
            # Recovery cannot race past a still-running create client.
            with FileLock(run_dir / ".launch.lock", timeout=15) as launch:
                launch.acquire()
                _remove_owned_container(record, directory / f'.container-{record["id"]}.id')
            _release_orphan(record)
            for stream in ("stdout", "stderr"):
                path = run_dir / f"{stream}.bin"
                path.touch(exist_ok=True)
                record[stream] = str(path)
                record[f"{stream}_sha256"] = _hash_file(path)
                record[f"{stream}_bytes"] = path.stat().st_size
            record.update(status="interrupted", finished_at=utc_now(), exit_code=None)
            changed = True
        if changed:
            _save(directory, state)
        return state


def verify(config: EngineConfig, name: str) -> dict:
    state = status(config, name)
    checked = []
    for run in state["runs"]:
        if run["status"] == "running":
            checked.append({"id": run["id"], "ok": False, "reason": "running or interrupted"})
            continue
        paths = [Path(run["stdout"]), Path(run["stderr"])]
        expected = [run["stdout_sha256"], run["stderr_sha256"]]
        ok = all(path.is_file() and _hash_file(path) == digest
                 for path, digest in zip(paths, expected))
        checked.append({"id": run["id"], "ok": ok})
    return {"ok": all(item["ok"] for item in checked), "runs": checked}


def close(config: EngineConfig, name: str, review: str) -> dict:
    if not review.strip():
        raise ResearchError("human review is required")
    directory = _directory(config, name)
    with FileLock(directory / ".lock") as lock:
        lock.acquire()
        state = _load(directory)
        if state["status"] != "open":
            raise ResearchError("research is already closed")
        if any(r["status"] == "running" for r in state["runs"]):
            raise ResearchError("a run is still active; inspect and recover first")
        state["status"] = "closed"
        state["review"] = {"text": review, "at": utc_now()}
        _save(directory, state)
        return state


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def run(
    config: EngineConfig, name: str, command: list[str], timeout: int | None,
    *, gpu: bool = False, cpus: int | None = None, memory_gib: int | None = None,
) -> dict:
    if not command or (timeout is not None and timeout < 1):
        raise ResearchError("command and a positive timeout (if specified) required")
    if (cpus is not None and cpus < 1) or (memory_gib is not None and memory_gib < 1):
        raise ResearchError("CPU and memory requests must be positive")
    if not config.research_image_digest:
        raise ResearchError("pin research.image_digest before running research")
    directory = _directory(config, name)
    broker = _broker()
    available = broker.status().available
    memory_headroom = max(0, _memory_mib("MemAvailable") - HOST_MEMORY_RESERVE_MIB)
    resources = ResourceVector(
        cpu=cpus if cpus is not None else available.cpu,
        memory_mib=(memory_gib * 1024 if memory_gib is not None
                    else min(available.memory_mib, memory_headroom)),
        gpu=int(gpu),
    )
    if resources.cpu == 0 or resources.memory_mib == 0:
        raise ResearchError("host research budget unavailable; retry after an active job finishes")
    token = uuid.uuid4().hex
    run_id = token[:12]
    run_dir = directory / "runs" / run_id
    with FileLock(directory / ".lock") as lock:
        lock.acquire()
        state = _load(directory)
        if state["status"] != "open":
            raise ResearchError("research is closed")
        (run_dir / "work").mkdir(parents=True)
        record = {"id": run_id, "status": "running", "command": command,
                  "started_at": utc_now(), "owner_pid": os.getpid(),
                  "owner_start": _process_start(os.getpid()),
                  "image": config.research_image_digest,
                  "container_token": token, "allocation": resources.as_dict(),
                  "timeout_seconds": timeout}
        state["runs"].append(record)
        _save(directory, state)
    source = state["source"]
    cidfile = directory / f".container-{run_id}.id"
    argv = ["docker", "create", "--pull", "never", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--network", "none",
            "--label", f"wt.research.run={token}", "--cpus", str(resources.cpu),
            "--memory", f"{resources.memory_mib}m", "--memory-swap", f"{resources.memory_mib}m",
            "--pids-limit", "512",
            "--read-only", "--mount", f"type=bind,src={source},dst=/source,readonly",
            "--mount", f"type=bind,src={run_dir / 'work'},dst=/work", "-w", "/work"]
    if gpu:
        argv.extend(("--device", "nvidia.com/gpu=0"))
    argv.extend((config.research_image_digest, *command))
    output = run_dir / "stdout.bin"
    error = run_dir / "stderr.bin"
    lease = None
    create_attempted = False
    exit_code, outcome = None, "interrupted"
    try:
        lease = broker.acquire(resources, timeout=0, owner=token, durable=True)
        if lease is None:
            outcome = "rejected"
            raise ResearchError("host research budget unavailable; retry after an active job finishes")
        if _memory_mib("MemAvailable") < resources.memory_mib + HOST_MEMORY_RESERVE_MIB:
            outcome = "rejected"
            raise ResearchError("host available memory is below requested memory plus 2 GiB headroom")
        with output.open("wb") as out, error.open("wb") as err:
            launch_fd = os.open(run_dir / ".launch.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(launch_fd, fcntl.LOCK_EX)
                create_attempted = True
                created = subprocess.run(
                    argv, stdout=subprocess.PIPE, stderr=err, timeout=30, text=True,
                    check=True, pass_fds=(launch_fd,),
                )
            finally:
                # Do not explicitly unlock. A surviving Docker client owns this
                # same open file description until it leaves the create phase.
                os.close(launch_fd)
            container_id = created.stdout.strip()
            if not re.fullmatch(r"[a-f0-9]{64}", container_id):
                raise ResearchError("Docker did not return a valid container ID")
            atomic_write_text(cidfile, container_id + "\n", mode=0o600)
            result = subprocess.run(["docker", "start", "-a", container_id], stdout=out,
                                    stderr=err, timeout=timeout, check=False, preexec_fn=_limit_output)
        exit_code = result.returncode
        outcome = "passed" if exit_code == 0 else "failed"
    except subprocess.TimeoutExpired:
        outcome = "timed_out"
    except (subprocess.CalledProcessError, LeaseError) as exc:
        outcome = "failed"
        raise ResearchError("research container or reservation failed") from exc
    finally:
        for path in (output, error):
            path.touch(exist_ok=True)
        with FileLock(directory / ".lock") as lock:
            lock.acquire()
            state = _load(directory)
            record = next(r for r in state["runs"] if r["id"] == run_id)
            if create_attempted:
                try:
                    _remove_owned_container(record, cidfile)
                except BaseException:
                    if lease is not None:
                        lease.retain_for_recovery()
                    raise
            if lease is not None:
                lease.release()
            if record.get("stop_requested") and outcome != "passed":
                outcome = "interrupted"
            record.update(status=outcome, exit_code=exit_code, finished_at=utc_now(),
                          stdout=str(output), stderr=str(error),
                          stdout_sha256=_hash_file(output), stderr_sha256=_hash_file(error),
                          stdout_bytes=output.stat().st_size, stderr_bytes=error.stat().st_size)
            _save(directory, state)
    return record


def _limit_output() -> None:
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, 16 * 1024 * 1024))
