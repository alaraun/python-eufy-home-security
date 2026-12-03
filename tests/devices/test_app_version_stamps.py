"""Every generated file names the one app build its inputs come from
(``scripts/data/app_version.json``), and no generator holds a build of its own."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "src" / "eufy_home_security"
SCRIPTS = ROOT / "scripts"
APP_VERSION = json.loads((SCRIPTS / "data" / "app_version.json").read_text(encoding="utf-8"))[
    "app_version"
]
GENERATED_BY = re.compile(r"scripts/gen_\w+\.py")
STAMP = re.compile(r"eufy (?:Security )?app (\d+(?:\.\d+)+)")


def _generated_modules() -> dict[Path, ast.Module]:
    """Each package module whose docstring names the generator that writes it."""
    out = {}
    for path in sorted(PACKAGE.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        if GENERATED_BY.search(ast.get_docstring(tree) or ""):
            out[path] = tree
    return out


def _assigned(tree: ast.Module, name: str) -> list[object]:
    """The constant values the module's top level assigns to ``name``."""
    found: list[object] = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        if any(isinstance(t, ast.Name) and t.id == name for t in targets):
            found.append(value.value if isinstance(value, ast.Constant) else ast.dump(value))
    return found


def _source_versions(value: object) -> list[object]:
    """Every ``source.app_version`` inside a JSON value."""
    if isinstance(value, list):
        return [v for item in value for v in _source_versions(item)]
    if not isinstance(value, dict):
        return []
    found = [v for item in value.values() for v in _source_versions(item)]
    source = value.get("source")
    if isinstance(source, dict) and "app_version" in source:
        found.append(source["app_version"])
    return found


def test_the_app_build_is_a_version() -> None:
    assert re.fullmatch(r"\d+(?:\.\d+)+", APP_VERSION)


def test_every_generated_module_stamps_the_app_build() -> None:
    modules = _generated_modules()
    stamped = {path.name: _assigned(tree, "APP_VERSION") for path, tree in modules.items()}
    stamped = {name: values for name, values in stamped.items() if values}
    assert {"app_models.py", "_live_open_data.py", "_ptz_data.py"} <= set(stamped)
    assert {name: values for name, values in stamped.items() if values != [APP_VERSION]} == {}
    texts = [
        (path.name, version)
        for path in modules
        for version in STAMP.findall(path.read_text(encoding="utf-8"))
    ]
    assert len({name for name, _ in texts}) >= 2  # app_models.py and _station_config_data.py
    assert [(name, version) for name, version in texts if version != APP_VERSION] == []


def test_every_generated_data_file_stamps_the_app_build() -> None:
    versions = {
        path.relative_to(PACKAGE).as_posix(): _source_versions(
            json.loads(path.read_text(encoding="utf-8"))
        )
        for path in sorted((PACKAGE / "devices" / "data").rglob("*.json"))
    }
    stamped = {name: found for name, found in versions.items() if found}
    assert "devices/data/timezones.json" in stamped
    assert sum(name.startswith("devices/data/models/") for name in stamped) > 100
    assert {name: found for name, found in stamped.items() if set(found) != {APP_VERSION}} == {}


def _own_builds(tree: ast.Module) -> list[str]:
    """App builds a script spells out: a string assigned to an ``*APP_VERSION`` name or
    given as the default of an ``--app-version`` option."""
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign | ast.AnnAssign) and isinstance(node.value, ast.Constant):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id.endswith("APP_VERSION") for t in targets):
                found.append(repr(node.value.value))
        if isinstance(node, ast.Call) and any(
            isinstance(a, ast.Constant) and a.value == "--app-version" for a in node.args
        ):
            found += [
                repr(k.value.value)
                for k in node.keywords
                if k.arg == "default" and isinstance(k.value, ast.Constant)
            ]
    return found


def test_no_generator_holds_an_app_build_of_its_own() -> None:
    found: dict[str, list[str]] = {}
    for path in sorted(SCRIPTS.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        builds = _own_builds(ast.parse(text)) + STAMP.findall(text)
        if builds:
            found[path.name] = builds
    assert found == {}


def test_no_hand_written_module_spells_an_app_build() -> None:
    """A hand-written module names the app build through ``app_models.APP_VERSION``."""
    generated = set(_generated_modules())
    found = {
        path.name: builds
        for path in sorted(PACKAGE.rglob("*.py"))
        if path not in generated and (builds := STAMP.findall(path.read_text(encoding="utf-8")))
    }
    assert found == {}
