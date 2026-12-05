"""Bounded local execution primitives. Importing this module performs no probes."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import time
import tempfile

from integration.harness import contracts as c

GIB = 1024**3
LIMIT = 256 * 1024


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def private_dir(path):
    path = Path(path)
    for part in (path, *path.parents):
        c.require(not part.is_symlink(), "symlink directory")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    s = path.stat()
    c.require(s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700, "directory ownership/mode")
    return path


def read_private(path, limit=None):
    path = Path(path)
    limit = limit or (8 * 1024**2 if path.name in {'observations.json', 'run.json', 'incomplete.json'} else 2 * 1024**2)
    data = c.read_artifact(path.parent, path.name, limit)
    info = path.stat(follow_symlinks=False)
    c.require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600, "private file ownership/mode")
    c.require(len(data) <= limit, "private file overflow")
    return data


def write_private(path, value):
    path = Path(path)
    private_dir(path.parent)
    c.safe_path(str(path), path.parent)
    data = json.dumps(value, sort_keys=True, indent=2).encode() + b"\n"
    if len(data) > 2*1024**2:
        data = json.dumps(value, sort_keys=True, separators=(',', ':')).encode() + b"\n"
    limit = 8 * 1024**2 if path.name in {'observations.json', 'run.json', 'incomplete.json'} else 2 * 1024**2
    c.require(len(data) <= limit, "record overflow")
    fd, name = tempfile.mkstemp(prefix=path.name+".",suffix=".new",dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


class CommandFailure(c.Invalid):
    pass


class Interrupted(c.Invalid):
    pass


class Executor:
    """No shell, bounded pipes, process-group cancellation and monotonic deadlines."""
    def __init__(self, environment, clock=time.monotonic, popen=None):
        self.environment = environment
        self.clock = clock
        self.popen = popen
        self.records = []
        self.interrupted = False

    def signal(self, signum, _frame):
        self.interrupted = True
        raise Interrupted("controlled signal interruption")

    def run(self, operation, argv, timeout=20, stdin=None, tick=None, allow_failure=False):
        c.require(type(argv) is list and argv and all(type(v) is str and "\x00" not in v for v in argv), "invalid argv")
        c.require(Path(argv[0]).is_absolute() and 0 < timeout <= 720, "unbounded command")
        c.require(not self.interrupted, "interrupted executor")
        c.require(stdin is None or len(stdin) <= 8192, "input overflow")
        start = self.clock()
        record = dict(operation=operation, started_at=utc(), finished_at=None, duration_ms=0,
                      exit_code=None, timed_out=False, truncated=False, interrupted=False)
        self.records.append(record)
        proc = None
        data = bytearray()
        try:
            launch = self.popen or subprocess.Popen
            proc = launch(argv, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=self.environment,
                              start_new_session=True, shell=False)
            if stdin is not None:
                c.require(len(stdin) <= 8192, "input overflow")
                proc.stdin.write(stdin)
                proc.stdin.close()
            with selectors.DefaultSelector() as selector:
                os.set_blocking(proc.stdout.fileno(), False)
                selector.register(proc.stdout, selectors.EVENT_READ)
                while selector.get_map():
                    if self.clock() - start >= timeout:
                        record["timed_out"] = True
                        raise CommandFailure("command deadline")
                    if tick:
                        tick()
                    for key, _ in selector.select(timeout=0.1):
                        chunk = os.read(key.fd, 8192)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        if len(data) + len(chunk) > LIMIT:
                            record["truncated"] = True
                            raise CommandFailure("command output overflow")
                        data.extend(chunk)
            proc.wait(timeout=max(0.01, timeout-(self.clock()-start)))
            record["exit_code"] = proc.returncode
            if proc.returncode != 0 and not allow_failure:
                raise CommandFailure("command nonzero exit")
            return bytes(data)
        except subprocess.TimeoutExpired:
            record["timed_out"] = True
            raise CommandFailure("command deadline") from None
        except (Interrupted, KeyboardInterrupt):
            record["interrupted"] = True
            raise
        finally:
            if proc is not None:
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                proc.wait(timeout=5)
                proc.stdout.close()
                record["exit_code"] = proc.returncode
            record["finished_at"] = utc()
            record["duration_ms"] = max(0, int((self.clock()-start)*1000))


def filesystem(path):
    """Native Linux mount metadata only; no file contents in Docker storage are read."""
    path = Path(path)
    for part in (path, *path.parents):
        c.require(not part.is_symlink(), "filesystem symlink")
    mounts = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left, right = line.split(" - ", 1)
        fields, tail = left.split(), right.split()
        mount = Path(fields[4].replace("\\040", " "))
        if path.is_relative_to(mount):
            mounts.append((len(mount.parts), tail[0], tail[1]))
    c.require(mounts, "filesystem metadata unavailable")
    _, kind, source = max(mounts)
    c.require(kind in {"btrfs", "ext4", "xfs"}, "disk-backed filesystem required")
    usage = os.statvfs(path)
    return dict(available_bytes=usage.f_bavail*usage.f_frsize,
                capacity_bytes=usage.f_blocks*usage.f_frsize,
                backing_sha256=hashlib.sha256(source.encode()).hexdigest())


class Sampler:
    """Peaks are sampled observations, never guaranteed maxima."""
    def __init__(self, probe, budget, clock=time.monotonic):
        self.probe, self.budget, self.clock = probe, budget, clock
        self.samples = []
        self.last = None
        self.started = clock()
        self.pressure_since = None
        self.taking = False

    def take(self, phase, enforce=True):
        self.taking = True
        try:
            sample = self.probe()
        finally:
            self.taking = False
        c.require(len(self.samples) < 2000, "sample limit")
        base = self.samples[0] if self.samples else sample
        sample = dict(sample, phase=phase, observed_at=utc(), elapsed_ms=int((self.clock()-self.started)*1000))
        sample["incremental_memory_bytes"] = max(0, base["available_memory_bytes"]-sample["available_memory_bytes"])
        shared = sample["scratch_backing_sha256"] == sample["docker_backing_sha256"]
        deltas = [max(0, base[k]-sample[k]) for k in ("scratch_available_bytes", "docker_available_disk_bytes")]
        sample["incremental_disk_bytes"] = max(deltas) if shared else sum(deltas)
        self.samples.append(sample)
        self.last = self.clock()
        if enforce:
            c.require(sample["incremental_disk_bytes"] <= self.budget["max_incremental_disk_bytes"], "disk ceiling")
            c.require(min(sample["scratch_available_bytes"], sample["docker_available_disk_bytes"]) >= self.budget["reserve_disk_bytes"], "disk reserve")
            pressure = sample["available_memory_bytes"] < 2*GIB or sample["incremental_memory_bytes"] > 8*GIB
            self.pressure_since = (self.pressure_since if self.pressure_since is not None else self.clock()) if pressure else None
            c.require(self.pressure_since is None or self.clock()-self.pressure_since < 30, "sustained memory pressure")
            c.require(self.clock()-self.started <= 1500, "workload deadline")
        return sample

    def tick(self):
        if not self.taking and (self.last is None or self.clock()-self.last >= 5):
            self.take("interval")

    def summary(self):
        c.require(self.samples, "no samples")
        return dict(peak_sampled_memory_bytes=max(s["incremental_memory_bytes"] for s in self.samples),
                    peak_sampled_disk_bytes=max(s["incremental_disk_bytes"] for s in self.samples),
                    final_memory_delta_bytes=self.samples[-1]["available_memory_bytes"]-self.samples[0]["available_memory_bytes"],
                    final_scratch_free_delta_bytes=self.samples[-1]['scratch_available_bytes']-self.samples[0]['scratch_available_bytes'],
                    final_docker_free_delta_bytes=self.samples[-1]['docker_available_disk_bytes']-self.samples[0]['docker_available_disk_bytes'],
                    retained_disk_delta_estimate_bytes=self.samples[-1]['incremental_disk_bytes'],
                    sample_interval_seconds=5, true_peak_known=False)


def daemon_budget(host_available, cpus, proc=Path('/proc'), cgroups=Path('/sys/fs/cgroup')):
    """Conservative native-daemon cgroup bounds; missing observations fail closed."""
    def cpu_set(value):
        numbers = set()
        for field in value.split(','):
            bounds = field.split('-')
            c.require(len(bounds) in {1,2} and all(x.isdecimal() for x in bounds), 'invalid effective CPU set')
            low, high = int(bounds[0]), int(bounds[-1])
            c.require(low <= high and high < 4096, 'invalid effective CPU range')
            numbers.update(range(low, high+1))
        c.require(numbers, 'empty effective CPU set')
        return numbers
    available, cores, observed = host_available, cpus, False
    groups = []
    for path in proc.iterdir():
        if not path.name.isdecimal():continue
        try:
            if (path/'comm').read_text().strip() != 'dockerd':continue
            line = next(v for v in (path/'cgroup').read_text().splitlines() if v.startswith('0::'))
            relative = Path(line[3:].lstrip('/'))
            c.require('..' not in relative.parts,'unsafe cgroup path')
            groups.append(cgroups/relative)
        except (FileNotFoundError,ProcessLookupError):continue
    c.require(groups,'native daemon cgroup unavailable')
    for group in groups:
        for parent in (group,*group.parents):
            if not parent.is_relative_to(cgroups):continue
            if (parent/'memory.max').exists():
                cap = (parent/'memory.max').read_text().strip()
                current = int((parent/'memory.current').read_text())
                observed = True
                if cap != 'max':available = min(available,max(0,int(cap)-current))
                if (parent/'memory.high').exists():
                    high = (parent/'memory.high').read_text().strip()
                    if high != 'max':available = min(available,max(0,int(high)-current))
            if (parent/'cpu.max').exists():
                quota,period = (parent/'cpu.max').read_text().split()
                if quota != 'max':cores = min(cores,int(quota)//int(period))
            if (parent/'cpuset.cpus.effective').exists():
                cores = min(cores,len(cpu_set((parent/'cpuset.cpus.effective').read_text().strip())))
    c.require(observed,'daemon memory bounds unobserved')
    return available,cores


def allocated_blocks(directory):
    """Stat only owned scratch entries; never follow links or read file contents."""
    total = count = 0
    for parent,dirs,files in os.walk(directory,followlinks=False):
        for name in [*dirs,*files]:
            path=Path(parent)/name
            c.require(not path.is_symlink(),'scratch symlink')
            total += path.stat(follow_symlinks=False).st_blocks*512
            count += 1
            c.require(count <= 10000,'scratch inventory bound')
    return total
