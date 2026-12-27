"""Public HKDS residual checks. Each invocation owns a fresh evidence directory."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys

case = sys.argv[1]
out = Path("evidence")
out.mkdir()
src = Path("Source/HKDS")
fixture = Path("Assurance/Qualification")
units = sorted(src.glob("*.c"))
meta = dict(case=case, source=os.getenv("SOURCE"), workflow=os.getenv("GITHUB_WORKFLOW_SHA"),
            run=os.getenv("GITHUB_RUN_ID"), attempt=os.getenv("GITHUB_RUN_ATTEMPT"),
            image=os.getenv("ImageVersion"), platform=platform.platform(), commands=[], passed=False)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(args, name, **options):
    proc = subprocess.run(args, capture_output=True, timeout=180, **options)
    meta["commands"].append(dict(args=args, exit=proc.returncode))
    (out / (name + ".log")).write_bytes(proc.stdout + proc.stderr)
    require(proc.returncode == 0, name + " failed, see retained log")
    return proc.stdout.decode().splitlines()


def build(name, sources, flags):
    run(["gcc-14", "-std=c11", "-g", "-I" + str(src), *flags, *map(str, sources), "-o", name], "build")
    meta["binary_sha256"] = digest(Path(name))


def calibration():
    path = fixture / "calibration.c"
    run(["gcc-14", "-std=c11", "-g", "-O0", "--coverage", "-c", str(path)], "compile")
    run(["gcc-14", "--coverage", "calibration.o", "-o", "calibration"], "link")
    require(run(["./calibration"], "control") == ["PASS selected arm"], "control output")
    run(["gcov-14", "--json-format", "--branch-counts", "--branch-probabilities", "calibration.gcno"], "gcov")
    data = Path("calibration.gcov.json.gz")
    data.rename(out / data)
    lines = json.loads(gzip.decompress((out / data).read_bytes()))["files"][0]["lines"]
    counts = {line["line_number"]: line["count"] for line in lines}
    text = path.read_text().splitlines()
    for marker, count in [('puts("PASS selected arm");', 1), ('puts("FAIL unselected arm");', 0)]:
        require(counts[text.index(next(s for s in text if marker in s)) + 1] == count, marker)
    require(sorted(b["count"] for line in lines for b in line["branches"]) == [0, 1], "branch calibration")
    meta["verdicts"] = ["gcc14_line_branch_control"]


def faults():
    build(case, [*units, fixture / "faults.c"], ["-O1", "-fno-omit-frame-pointer", "-no-pie",
          "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-Wl,--wrap=utils_memory_aligned_alloc"])
    settings = dict(ASAN_OPTIONS="detect_leaks=1:halt_on_error=1", UBSAN_OPTIONS="halt_on_error=1")
    meta["instrumentation"] = settings
    lines = run(["./faults"], "contracts", env={**os.environ, **settings})
    expected = ["PASS entropy preservation", "PASS allocation decline", "PASS partial disposal"]
    require(lines[1:] == expected + ["Passed 3 of 3 checks."], "fault verdicts")
    meta["verdicts"] = expected


def synchronized():
    build(case, [src / "utils.c", src / "hkds_queue.c", fixture / "synchronized.c"],
          ["-O1", "-pthread", "-fsanitize=thread", "-fno-omit-frame-pointer", "-no-pie"])
    settings = dict(TSAN_OPTIONS="halt_on_error=1:exitcode=66")
    meta["instrumentation"] = settings
    run(["gcc-14", "-std=c11", "-O1", "-g", "-pthread", "-fsanitize=thread", "-no-pie",
         str(fixture / "control.c"), "-o", "control"], "control-build")
    meta["control_sha256"] = digest(Path("control"))
    require(run(["./control"], "control", env={**os.environ, **settings}) == ["PASS synchronized control"],
            "synchronized control")
    meta["control_verdict"] = "synchronized_clean"
    lines = run(["./synchronized"], "threads", env={**os.environ, **settings})
    require(lines[1:] == ["PASS synchronized ownership", "Passed 1 of 1 checks."], "thread verdict")
    meta["verdicts"] = ["synchronized_ownership"]


def loopback():
    build(case, [*units, Path("Assurance/Tests/hkds_endpoint.c")], ["-O2", "-mno-avx"])
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(15)
        with socket.create_connection(listener.getsockname(), 15) as client, listener.accept()[0] as server:
            client.setblocking(True)
            server.setblocking(True)
            issuer = subprocess.run(["./loopback", "issue"], stdout=server, stderr=subprocess.PIPE, timeout=30)
            server.shutdown(socket.SHUT_WR)
            sender = subprocess.run(["./loopback", "send"], stdin=client, stdout=client, stderr=subprocess.PIPE, timeout=30)
            client.shutdown(socket.SHUT_WR)
            receiver = subprocess.run(["./loopback", "receive"], stdin=server, capture_output=True, timeout=30)
            (out / "roles.log").write_bytes(issuer.stderr + sender.stderr + receiver.stderr)
            for proc in (issuer, sender, receiver):
                meta["commands"].append(dict(args=proc.args, exit=proc.returncode))
                require(proc.returncode == 0 and proc.stderr.strip() == b"PASS endpoint " + proc.args[1].encode(), proc.args[1])
            require(receiver.stdout == b"" and server.recv(1) == client.recv(1) == b"", "TCP end of stream")
    meta["verdicts"] = ["tcp4_authenticated_exchange"]


try:
    require(len(units) == 7, "production source inventory")
    meta["sources"] = {str(p): digest(p) for p in [*units, *sorted(src.glob("*.h")), *fixture.glob("*.c"),
                        Path(__file__).resolve().relative_to(Path.cwd()), Path("Assurance/Tests/hkds_endpoint.c")]}
    meta["compiler"] = run(["gcc-14", "--version"], "compiler")[0]
    meta["gcov"] = run(["gcov-14", "--version"], "gcov-version")[0]
    if case == "calibration":
        calibration()
    elif case == "faults":
        faults()
    elif case == "synchronized":
        synchronized()
    elif case == "loopback":
        loopback()
    else:
        raise ValueError(case)
    meta["passed"] = True
    print("PASS", case, meta["verdicts"])
finally:
    (out / "results.json").write_text(json.dumps(meta, indent=2) + "\n")
    (out / "SHA256SUMS").write_text("".join(digest(p) + "  " + p.name + "\n" for p in sorted(out.iterdir())))
