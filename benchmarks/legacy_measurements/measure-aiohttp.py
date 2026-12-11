"""Measure three offline aiohttp package upgrades on the Ubuntu measurement clone."""
import json
import os
import select
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import urlopen

LAB = Path.home() / "security-lab/aiohttp-demo"
WHEELS = Path.home() / "ceng374-olcum/aiohttp"
URL = "http://127.0.0.1:8080/public/hello.txt"


def run(*args):
    result = subprocess.run(args, cwd=LAB, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    if result.returncode:
        raise RuntimeError(result.stdout or f"{args[0]} exited {result.returncode}")
    return result.stdout


def version(python):
    return run(python, "-c", "import aiohttp; print(aiohttp.__version__)").strip()


def launch(python):
    with (LAB / "server.log").open("ab") as log:
        proc = subprocess.Popen([python, "server.py"], cwd=LAB, stdin=subprocess.DEVNULL,
                                stdout=log, stderr=log, start_new_session=True)
    (LAB / "server.pid").write_text(f"{proc.pid}\n")
    return proc


def wait_ready(proc):
    deadline = monotonic() + 10
    while monotonic() < deadline and proc.poll() is None:
        try:
            with urlopen(URL, timeout=0.5) as response:
                if response.status == 200 and response.read().strip() == b"Public page works." and proc.poll() is None:
                    return
        except (URLError, TimeoutError, ConnectionError):
            pass
        sleep(0.2)
    raise RuntimeError("Server readiness failed. Inspect server.log.")


def prepare():
    original = LAB / ".venv/bin/python"
    if version(original) != "3.9.2":
        raise RuntimeError("Expected the original lab environment at 3.9.2.")
    for release in ("3.9.1", "3.9.2"):
        if not list(WHEELS.glob(f"aiohttp-{release}-*.whl")):
            raise RuntimeError(f"Missing local wheel for {release}.")

    trial = Path(tempfile.mkdtemp(prefix="trial-", dir=WHEELS))
    print(f"Run directory: {trial}", flush=True)
    # Invoke the copied interpreter directly. Installed console scripts may
    # retain the original interpreter path in their shebangs.
    shutil.copytree(original.parents[1], trial / "venv", symlinks=True)
    python = trial / "venv/bin/python"
    prefix = Path(run(python, "-c", "import sys; print(sys.prefix)").strip())
    if prefix.resolve() != (trial / "venv").resolve() or (prefix / "lib").resolve().parent != prefix.resolve():
        raise RuntimeError("Could not confirm a private package environment.")
    install = [python, "-m", "pip", "install", "--disable-pip-version-check",
               "--no-index", "--find-links", WHEELS]
    run(*install, "--no-deps", "aiohttp==3.9.1")
    return trial, python, install


def apply(trial, python, install):
    original = LAB / ".venv/bin/python"
    record = {"environment": "Ubuntu Olcum", "wheel_source": "local wheel directory",
              "baseline": "3.9.1", "target": "3.9.2", "steps": {},
              "check_passed": False, "repair_seconds": None}
    try:
        start = monotonic()
        if version(python) != "3.9.1":
            raise RuntimeError("Incorrect starting version.")
        record["update_output"] = run(*install, "aiohttp==3.9.2")
        if version(python) != "3.9.2":
            raise RuntimeError("Incorrect target version.")
        record["steps"]["update"] = monotonic() - start

        pid = int((LAB / "server.pid").read_text())
        with os.fdopen(os.pidfd_open(pid), "rb", buffering=0) as handle:
            proc_dir = Path("/proc") / str(pid)
            args = (proc_dir / "cmdline").read_bytes().split(b"\0")
            if (proc_dir / "cwd").resolve() != LAB.resolve() or args[1:2] != [b"server.py"]:
                raise RuntimeError("PID does not identify the lab server.")
            start = monotonic()
            poller = select.poll()
            poller.register(handle, select.POLLIN)
            signal.pidfd_send_signal(handle.fileno(), signal.SIGTERM)
            if not poller.poll(10000):
                raise RuntimeError("Previous server did not exit.")
        proc = None
        try:
            proc = launch(python)
            wait_ready(proc)
            record["steps"]["restart"] = monotonic() - start
            start = monotonic()
            if version(python) != "3.9.2":
                raise RuntimeError("Unexpected version during final check.")
            check = run(python, "check.py")
            record["check_output"] = check
            if not all(text in check for text in ("Normal function: PASS", "Security check: PASS")):
                raise RuntimeError(check)
            record["steps"]["check"] = monotonic() - start
        except BaseException:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
            wait_ready(launch(original))
            raise
        record["check_passed"] = True
        record["repair_seconds"] = sum(record["steps"].values())
    finally:
        (trial / "measurement.json").write_text(json.dumps(record, indent=2) + "\n")
    print(record["check_output"].strip())
    print(f"Verified repair: {record['repair_seconds']:.6f} s")
    print(f"Record: {trial / 'measurement.json'}")
    return record["repair_seconds"]


if __name__ == "__main__":
    samples = []
    for number in range(1, 4):
        print(f"Trial {number}/3", flush=True)
        samples.append(apply(*prepare()))
    print("Cached trials (s):", ", ".join(f"{value:.6f}" for value in samples))
