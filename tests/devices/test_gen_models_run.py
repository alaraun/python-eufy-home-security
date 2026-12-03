"""A settings-generator run (scripts/gen_models.py, ``_generate_all``) writes every model
that builds, reports each one that fails and what each printed, in model order whatever
order the models finish in, and exits 1 at the end; the same for one job in process and
for several in worker processes."""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gen_models = _load("gen_models")
# By path, not as a package module: the several-job scripts below load this file alone.
_routing_spec = importlib.util.spec_from_file_location(
    "routing_input", Path(__file__).with_name("routing_input.py")
)
assert _routing_spec is not None
assert _routing_spec.loader is not None
routing_input = importlib.util.module_from_spec(_routing_spec)
_routing_spec.loader.exec_module(routing_input)
PNS = ["T9ZZ1", "T9ZZ2", "T9ZZ3", "T9ZZ4", "T9ZZ5"]  # product codes named nowhere
ORDER_GATE: Path | None = None  # set: the first model finishes only after the last one

# Several jobs fork worker processes: that runs in a fresh interpreter without the test
# runner's threads, as on the command line.
SEVERAL_JOBS = """
import importlib.util, os, signal, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("test_gen_models_run", sys.argv[1])
test = importlib.util.module_from_spec(spec)
spec.loader.exec_module(test)
test.gen_models.generate = test._fake_generate
test.gen_models.DRIVERS.close()  # as an earlier run leaves it
tmp = Path(sys.argv[2])
(tmp / "parent-pid").write_text(str(os.getpid()))
test.ORDER_GATE = tmp / "last-model-done"
rc = test.gen_models._generate_all(test._args(tmp, 3), tmp, tmp / "out", quiet=False)
(tmp / "sigterm-after").write_text(str(signal.getsignal(signal.SIGTERM) is signal.SIG_DFL))
sys.exit(rc)
"""


def _fake_generate(pn: str, *_: Any, **__: Any) -> tuple[dict[str, Any], dict[str, int]]:
    if gen_models.DRIVERS._closed:
        raise gen_models.GeneratorError(f"{pn}: driver pool closed")
    if pn == PNS[0] and ORDER_GATE is not None:
        deadline = time.monotonic() + 30
        while not ORDER_GATE.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert ORDER_GATE.exists()
    if pn == PNS[-1]:
        print(f"{pn}: a driver notice", file=sys.stderr)
        if ORDER_GATE is not None:
            ORDER_GATE.touch()
    if pn == "T9ZZ2":
        raise gen_models.CheckError(f"{pn} (SINGLE): 1 codec mismatches")
    if pn == "T9ZZ4":
        raise KeyError("eunmList")
    sigterm_default = int(signal.getsignal(signal.SIGTERM) is signal.SIG_DFL)
    return {"product_code": pn}, {"rw": 1, "pid": os.getpid(), "sigterm_default": sigterm_default}


def _args(tmp_path: Path, jobs: int) -> argparse.Namespace:
    data = tmp_path / "data"
    data.mkdir()
    for name in ("labels", "trees", "titles", "released"):
        (data / f"{name}.json").write_text("{}", encoding="utf-8")
    (data / "shown.json").write_text('{"pages": {}, "cards": {}}', encoding="utf-8")
    return argparse.Namespace(
        product_codes=PNS,
        jobs=jobs,
        app_version="1",
        labels=data / "labels.json",
        trees=data / "trees.json",
        titles=data / "titles.json",
        shown=data / "shown.json",
        released=data / "released.json",
        routing=routing_input.write_routing(data / "routing.json"),
        answers=None,
    )


def _check_run(rc: int, out_dir: Path, out: str, err: str) -> set[int]:
    """Asserts the run's result; returns the ids of the processes that built the models."""
    assert rc == 1
    assert sorted(p.name for p in out_dir.iterdir()) == [
        "INDEX.json",
        "T9ZZ1.json",
        "T9ZZ3.json",
        "T9ZZ5.json",
    ]
    codes = json.loads((out_dir / "INDEX.json").read_text())["codes"]
    assert codes == ["T9ZZ1", "T9ZZ3", "T9ZZ5"]
    assert [line.split()[0] for line in out.splitlines()] == ["T9ZZ1", "T9ZZ3", "T9ZZ5", "total"]
    lines = err.splitlines()
    assert lines[0] == "T9ZZ2 (SINGLE): 1 codec mismatches"
    assert lines[1] == "T9ZZ4: KeyError: 'eunmList'"
    assert lines[2] == "Traceback (most recent call last):"
    assert err.count("Traceback") == 1
    assert lines[-2] == "T9ZZ5: a driver notice"
    assert err.count("notice") == 1
    assert lines[-1] == "check failed, not written: T9ZZ2 T9ZZ4"
    return {int(p) for p in re.findall(r'"pid": (\d+)', out.split("total", maxsplit=1)[0])}


def test_one_job_builds_in_process_and_reports_each_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(gen_models, "generate", _fake_generate)
    gen_models.DRIVERS.close()  # as an earlier run leaves it
    rc = gen_models._generate_all(_args(tmp_path, 1), tmp_path, tmp_path / "out", quiet=False)
    captured = capsys.readouterr()
    assert _check_run(rc, tmp_path / "out", captured.out, captured.err) == {os.getpid()}
    assert gen_models.DRIVERS._closed  # no worker outlives the run


def _seed_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    """A store holding, for each of PNS, one job of an earlier run that the next run does not
    ask; the generator's driver answers ``{}`` per request. Returns the handler and store."""
    handler = tmp_path / "Handle.mix.js"
    handler.write_text("// handler", encoding="utf-8")
    store = tmp_path / "answers"
    fresh = gen_models.answers.AnswerStore(
        store, driver=gen_models.node.DRIVER, runtime=lambda: "v0"
    )
    monkeypatch.setattr(gen_models, "ANSWERS", fresh)
    monkeypatch.setattr(gen_models.DRIVERS, "run", lambda job: [{} for _ in job["requests"]])
    for pn in PNS:
        gen_models.ANSWERS.open(pn)
        gen_models.run_driver(pn, handler, [{"earlier": pn}])
        assert gen_models.ANSWERS.close(ok=True) is None
    return handler, store


def _kept(store: Path) -> dict[str, int]:
    return {pn: len(gen_models.answers.read_records(store / f"{pn}.answers")[0]) for pn in PNS}


@pytest.mark.timeout(60)
def test_a_built_model_keeps_only_its_run_s_answers_and_a_failed_one_its_earlier_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    handler, store = _seed_answers(tmp_path, monkeypatch)
    with (store / "T9ZZ5.answers").open("ab") as damaged:
        damaged.write(b"not a record\n")

    def asking_generate(pn: str, *args: Any, **kwargs: Any) -> Any:
        gen_models.run_driver(pn, handler, [{"now": pn}])
        return _fake_generate(pn, *args, **kwargs)

    monkeypatch.setattr(gen_models, "generate", asking_generate)
    args = _args(tmp_path, 1)
    args.answers = store
    gen_models.DRIVERS.close()  # as an earlier run leaves it
    assert gen_models._generate_all(args, tmp_path, tmp_path / "out", quiet=True) == 1
    err = capsys.readouterr().err
    assert f"answers: 0 jobs replayed, 5 asked of Node, 1 damaged in the store ({store})" in err
    # T9ZZ2 fails with a GeneratorError, T9ZZ4 with another exception
    assert _kept(store) == {"T9ZZ1": 1, "T9ZZ2": 2, "T9ZZ3": 1, "T9ZZ4": 2, "T9ZZ5": 1}


@pytest.mark.timeout(60)
def test_a_run_stopped_by_node_keeps_the_stopping_model_s_earlier_answers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler, store = _seed_answers(tmp_path, monkeypatch)

    def generate(pn: str, *_: Any, **__: Any) -> Any:
        gen_models.run_driver(pn, handler, [{"now": pn}])
        if pn == "T9ZZ2":
            gen_models.run_driver(pn, handler, [{"stop": pn}])
        return {"product_code": pn}, {}

    def run(job: dict[str, Any]) -> list[Any]:
        if "stop" in job["requests"][0]:
            raise gen_models.node.NodeError("every worker died")
        return [{} for _ in job["requests"]]

    monkeypatch.setattr(gen_models, "generate", generate)
    monkeypatch.setattr(gen_models.DRIVERS, "run", run)
    args = _args(tmp_path, 1)
    args.answers = store
    gen_models.DRIVERS.close()  # as an earlier run leaves it
    with pytest.raises(gen_models.node.NodeError, match="T9ZZ2: every worker died"):
        gen_models._generate_all(args, tmp_path, tmp_path / "out", quiet=True)
    assert _kept(store) == {"T9ZZ1": 1, "T9ZZ2": 2, "T9ZZ3": 1, "T9ZZ4": 1, "T9ZZ5": 1}


@pytest.mark.timeout(60)
def test_a_run_whose_node_runtime_cannot_be_asked_says_so_once_and_stores_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    handler, store = _seed_answers(tmp_path, monkeypatch)
    before = {p.name: p.read_bytes() for p in store.iterdir()}

    def no_runtime() -> str:
        raise gen_models.answers.subprocess.CalledProcessError(1, ["node"])

    fresh = gen_models.answers.AnswerStore(store, driver=gen_models.node.DRIVER, runtime=no_runtime)
    monkeypatch.setattr(gen_models, "ANSWERS", fresh)

    def generate(pn: str, *_: Any, **__: Any) -> Any:
        gen_models.run_driver(pn, handler, [{"now": pn}])
        return {"product_code": pn}, {}

    monkeypatch.setattr(gen_models, "generate", generate)
    args = _args(tmp_path, 1)
    args.answers = store
    gen_models.DRIVERS.close()  # as an earlier run leaves it
    assert gen_models._generate_all(args, tmp_path, tmp_path / "out", quiet=True) == 0
    err = capsys.readouterr().err
    assert err.count("answers: cannot ask the Node runtime (") == 1
    assert "answers: cannot ask the Node runtime (node exit 1); no job is stored\n" in err
    assert f"answers: 0 jobs replayed, 0 asked of Node, 5 asked without the store ({store})" in err
    assert {p.name: p.read_bytes() for p in store.iterdir()} == before


def test_a_run_hands_each_model_its_seeded_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each model gets its own keys of the seeded-writes manifest, the others none."""
    manifest = tmp_path / "seeded_writes.json"
    manifest.write_text(json.dumps({PNS[1]: ["k_a", "k_b"]}), encoding="utf-8")
    monkeypatch.setattr(gen_models, "DEFAULT_SEEDED_WRITES", manifest)
    seen: dict[str, list[str]] = {}

    def generate(pn: str, *_: Any, seeded: Any = (), **__: Any) -> Any:
        seen[pn] = list(seeded)
        return {"product_code": pn}, {}

    monkeypatch.setattr(gen_models, "generate", generate)
    gen_models.DRIVERS.close()  # as an earlier run leaves it
    assert gen_models._generate_all(_args(tmp_path, 1), tmp_path, tmp_path / "out", quiet=True) == 0
    assert seen == {pn: (["k_a", "k_b"] if pn == PNS[1] else []) for pn in PNS}


@pytest.mark.timeout(60)
def test_the_runtime_is_asked_before_the_first_model_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Asked in the parent, so the generating processes inherit the answer (one query, one
    notice per run)."""
    events: list[str] = []
    store = tmp_path / "answers"

    def runtime() -> str:
        events.append("runtime")
        return "v0"

    fresh = gen_models.answers.AnswerStore(store, driver=gen_models.node.DRIVER, runtime=runtime)
    monkeypatch.setattr(gen_models, "ANSWERS", fresh)

    def generate(pn: str, *_: Any, **__: Any) -> Any:
        events.append(pn)
        return {"product_code": pn}, {}

    monkeypatch.setattr(gen_models, "generate", generate)
    args = _args(tmp_path, 1)
    args.answers = store
    gen_models.DRIVERS.close()  # as an earlier run leaves it
    assert gen_models._generate_all(args, tmp_path, tmp_path / "out", quiet=True) == 0
    assert events == ["runtime", *PNS]
    events.clear()
    args.answers = None  # --no-answers: Node is never asked about its runtime
    unasked = gen_models.answers.AnswerStore(None, driver=gen_models.node.DRIVER, runtime=runtime)
    monkeypatch.setattr(gen_models, "ANSWERS", unasked)
    assert gen_models._generate_all(args, tmp_path, tmp_path / "out2", quiet=True) == 0
    assert events == PNS


@pytest.mark.timeout(60)
def test_several_jobs_build_in_worker_processes_and_report_each_failure(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-c", SEVERAL_JOBS, __file__, str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=50,
        check=False,
    )
    pids = _check_run(result.returncode, tmp_path / "out", result.stdout, result.stderr)
    assert pids
    assert int((tmp_path / "parent-pid").read_text()) not in pids
    assert (tmp_path / "sigterm-after").read_text() == "True"  # the run's handler is gone
    # a generating process does not take the run's SIGTERM handler
    assert result.stdout.count('"sigterm_default": 1') == 3


# Answers --version as Node of the given version; any other run fails at once.
FAKE_NODE = """#!/bin/sh
if [ "$1" = "--version" ]; then echo @VERSION@; exit 0; fi
if [ "$1" = "-p" ]; then echo '[{}, "UTC", "en-US"]'; exit 0; fi
echo "fake node: broken" >&2
exit 1
"""


def _cli(tmp_path: Path, node_version: str, jobs: int) -> subprocess.CompletedProcess[str]:
    """``gen_models.py`` on three synthetic models, with a fake ``node`` first on PATH."""
    bin_dir, cache = tmp_path / "bin", tmp_path / "cache"
    bin_dir.mkdir()
    (bin_dir / "node").write_text(FAKE_NODE.replace("@VERSION@", node_version), encoding="utf-8")
    (bin_dir / "node").chmod(0o755)
    td = {
        "properties": [{"identifier": "x_on", "access_mode": "RW", "data_type": {"type": "bool"}}]
    }
    for pn in PNS[:3]:
        (cache / pn).mkdir(parents=True)
        (cache / pn / "td.json").write_text(json.dumps(td), encoding="utf-8")
    args = _args(tmp_path, jobs)
    inputs = [
        f"--{name}={getattr(args, name)}"
        for name in ("labels", "trees", "titles", "shown", "released", "routing")
    ]
    paths = [f"--cache={cache}", f"--out={tmp_path / 'out'}", f"--jobs={jobs}"]
    paths.append(f"--answers={tmp_path / 'answers'}")
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_models.py"), *PNS[:3], *inputs, *paths],
        env={**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=50,
        check=False,
    )


@pytest.mark.timeout(60)
@pytest.mark.parametrize("jobs", [1, 3])
def test_a_node_that_fails_every_job_stops_the_run_with_exit_2(tmp_path: Path, jobs: int) -> None:
    result = _cli(tmp_path, "v24.1.0", jobs)
    assert result.returncode == 2
    *notices, cause = result.stderr.splitlines()
    assert cause == "gen_models: T9ZZ1: driver exit 1: fake node: broken (after 2 reruns)"
    assert len(notices) == 2  # the two earlier deaths, one notice each
    assert all("fake node: broken" in line for line in notices)
    assert not (tmp_path / "out").exists() or not any((tmp_path / "out").glob("T9ZZ*.json"))


@pytest.mark.timeout(60)
def test_node_of_another_major_stops_the_run_before_it_starts(tmp_path: Path) -> None:
    result = _cli(tmp_path, "v22.11.0", 3)
    assert result.returncode == 2
    assert result.stderr == (
        "gen_models: node v22.11.0 found; the generators need Node 24.x"
        " (scripts/package.json engines.node)\n"
    )
    assert not (tmp_path / "out").exists()


# Killing the parent of a several-job run: each model runs one job on a fake driver that
# records its pid and answers after argv[3] seconds; each generating process records its
# pid.
PARENT_KILLED = """
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("test_gen_models_run", sys.argv[1])
test = importlib.util.module_from_spec(spec)
spec.loader.exec_module(test)
tmp = Path(sys.argv[2])
test.gen_models.generate = test._driver_generate
test.gen_models.DRIVERS = test.gen_models.node.DriverPool([sys.executable, "-c", test.SLOW_DRIVER, str(tmp), sys.argv[3]])
args = test._args(tmp, 3)
args.product_codes = [f"T9Z{n:02d}" for n in range(300)]
sys.exit(test.gen_models._generate_all(args, tmp, tmp / "out", quiet=True))
"""

SLOW_DRIVER = """
import os, sys, time
open(os.path.join(sys.argv[1], f"driver-{os.getpid()}"), "w").close()
for line in sys.stdin:
    time.sleep(float(sys.argv[2]))
    sys.stdout.write("[]\\n")
    sys.stdout.flush()
"""


def _driver_generate(
    pn: str, cache: Path, *_: Any, **__: Any
) -> tuple[dict[str, Any], dict[str, int]]:
    (cache / f"model-{os.getpid()}").touch()
    gen_models.DRIVERS.run({"handler": pn, "requests": []})
    return {"product_code": pn}, {}


def _alive(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):  # gone before the open, or before the read
        return False
    return stat.rsplit(")", 1)[1].split()[0] != "Z"


def _until(condition: Any, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)
    return True


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="reads /proc")
@pytest.mark.timeout(60)
@pytest.mark.parametrize(
    ("sig", "rc", "job_s"),
    [
        (signal.SIGTERM, 128 + signal.SIGTERM, 0.1),  # the jobs in flight end first
        (signal.SIGKILL, -signal.SIGKILL, 60),  # the busy workers are killed
    ],
)
def test_killing_the_parent_ends_the_generating_processes_and_their_workers(
    tmp_path: Path, sig: int, rc: int, job_s: float
) -> None:
    with (tmp_path / "err").open("w") as err:
        proc = subprocess.Popen(
            [sys.executable, "-c", PARENT_KILLED, __file__, str(tmp_path), str(job_s)],
            stdout=subprocess.DEVNULL,
            stderr=err,
            start_new_session=True,
        )
    try:

        def pids(kind: str) -> list[int]:
            return [int(p.name.split("-")[1]) for p in tmp_path.glob(f"{kind}-*")]

        assert _until(lambda: len(pids("model")) == 3 and len(pids("driver")) == 3, 30)
        os.kill(proc.pid, sig)
        assert proc.wait(timeout=20) == rc
        left = pids("model") + pids("driver")
        assert _until(lambda: not any(_alive(p) for p in left), 15), [p for p in left if _alive(p)]
        assert len(list((tmp_path / "out").glob("*.json"))) < 300  # stopped early
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
