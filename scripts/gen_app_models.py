"""Generate ``src/eufy_home_security/devices/app_models.py`` from the eufy app's product tables.

Four source files of the eufy Security app (the build ``scripts/data/app_version.json``
names, or ``--app-version``) name the products:
the device configuration (``device_configuration.json``: per product code its parent in
a category tree, ``T8162`` → ``BatteryCamera`` → ``Camera`` → ``Base``), the model
constants (one ``String`` constant per serial prefix, e.g. ``CAMERA2C = "T8113"``), the
device-type map (``<map>.put(<type>, new String[]{<prefixes>})``, the type an int or a
``TYPE_*`` name) and the device-type ints (the ``TYPE_*`` ints that map refers to by name).
A fifth, the app's station check (the source of the one function that tells a station by
its serial prefix), gives the prefixes the app addresses as a station; a sixth, the app's
view-mode check (the source of the one function that tells, by serial prefix, a device
whose live player adds no view mode to a live open), gives those prefixes. The last three
give the serials and cloud types of each device-row condition of the app's per-station
mode editor: the app's serial helpers (one boolean test of a serial per method), the mode
editor's source (the conditions that call them) and a roles file (JSON: per role name, the
helpers and cloud types one condition of the mode editor ORs, in its order, plus the
skeleton of the source it was written from; written per app build from the mode editor's
source, see :func:`read_editor_roles` and :func:`mode_editor_roles`). The app's mode list (the
source of the method that lists a station's guard modes) and its bundled Remote Config
defaults give the condition the Off mode is added on (:func:`off_mode_rule`).

The output lists, per five-character prefix any of them names: a constant naming it
(the model constant, else the ``TYPE_*`` name of its device type), its device kind,
the cloud ``device_type`` when the map gives one, and its product categories, nearest
first. The kind is the app's product category (:data:`CATEGORY_KINDS`), as the app
decides whether a product shows a camera card and opens a live view. A product the
configuration files under no category takes the kind its constant's name reads as
(:data:`KIND_RULES`); such a prefix whose constants read as different kinds is left out
and reported. The station prefixes are every prefix the station check names, as a
literal or as a model constant (:func:`check_prefixes`), and so are the view-mode
check's. The keep-alive products are the product codes whose configured features
(:func:`feature_products`) hold :data:`PERIOD_PING`: the products whose link the app keeps
alive for a window after a command. The mode-editor serials are, per role, the clauses a
serial fits it by (:func:`helper_clauses`), and its types the cloud types it names. The Off
mode's rule is the station firmware the app adds it from and the prefixes it never adds it
for.
``--check`` compares with the committed module; ``--print-skeleton`` prints the mode
editor's skeleton (:func:`mode_editor_skeleton`) for the roles file and writes nothing.

Runs on a maintainer host (the app's code is not shipped):

    gen_app_models.py --device-config FILE --constants FILE --type-map FILE
                      --device-types FILE --station-check FILE
                      --view-mode-check FILE --serial-helpers FILE
                      --mode-editor FILE --mode-editor-roles FILE --mode-list FILE
                      --remote-config-defaults FILE [--app-version V]
                      [--out FILE] [--check] [--allow-shrink] [--print-skeleton]

It refuses (exit 1, nothing written) when the inputs give no rows, no station prefix, no
view-mode prefix or no keep-alive product, a check whose ``startsWith`` names no
five-character prefix, a role that is no condition of the mode editor, a mode editor
whose skeleton is not the roles file's, a helper it cannot read (:func:`helper_clauses`), a
mode list that adds the Off mode on another condition or a threshold the defaults lack,
or fewer than :data:`SHRINK_MARGIN` of the rows ``--out`` holds unless ``--allow-shrink``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "src" / "eufy_home_security" / "devices" / "app_models.py"
# the app build every generator's inputs come from: scripts/data/app_version.json
DEFAULT_APP_VERSION = json.loads(
    (ROOT / "scripts" / "data" / "app_version.json").read_text(encoding="utf-8")
)["app_version"]
#: The share of ``--out``'s rows a run must keep without ``--allow-shrink``.
SHRINK_MARGIN = 0.9
PREFIX = re.compile(r"T[0-9A-Z]{4}")
#: A product code key of the device configuration (``T8110E``, ``T87B0-V``); every
#: other key is a category label.
PRODUCT_CODE = re.compile(r"T[0-9][0-9A-Z-]*")
#: The configuration's root, which every product and category descends from.
ROOT_CATEGORY = "Base"
#: The configured feature of a product whose link the app keeps alive after a command.
PERIOD_PING = "period_ping"

_CONSTANT = re.compile(r'public static final String ([A-Z0-9_]+) = "([^"]*)";')
_ROW = re.compile(r'^    \("', re.MULTILINE)
_TYPE_INT = re.compile(r"public static final int (TYPE_[A-Za-z0-9_]+) = (\d+);")
_TYPE_PUT = re.compile(
    r"\b[A-Za-z_]\w*\.put\((?:Integer\.valueOf\()?(?:[A-Za-z]\w*\.)?([A-Za-z0-9_]+)\)?, "
    r"new String\[\]\{([^}]*)\}\);"
)
_TYPE_NAME_PREFIX = re.compile(r"^TYPE_(?:DEVICE_)?")
_STRING = re.compile(r'"([^"\\]*)"')
_NAME = re.compile(r"\b([A-Z][A-Z0-9_]*)\b")
#: A ``startsWith`` call's arguments, receiver form or Kotlin's static ``$default`` form.
_STARTS_WITH = re.compile(r"\bstartsWith(?:\$default)?\(([^()]*)\)")

#: Kind by the words of the app's constant name, first match wins. A siren accessory
#: (``SIREN_SENSOR``) is no sensor and a chime (``DOORBELL_CHIME_8028``) no doorbell:
#: they sound, they do not trigger or ring.
KIND_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("other", ("SIREN", "CHIME")),
    ("station", ("STATION",)),
    ("keypad", ("KEYPAD",)),
    ("lock", ("LOCK",)),
    ("doorbell", ("DOORBELL",)),
    ("sensor", ("SENSOR",)),
    ("camera", ("CAM", "CAMERA", "DOGCAM", "FLOODLIGHT", "FLOODLIGHT2", "WALLLIGHT")),
)
OTHER = "other"

#: Kind by the app's product category; the nearest category of a product that is listed
#: here decides, any other category reads as ``other``. A video doorbell and a video lock
#: are cameras to the app too, a siren a sensor (see :data:`KIND_RULES`).
CATEGORY_KINDS: dict[str, str] = {
    "HomeBase": "station",
    "VideoDoorbell": "doorbell",
    "VideoSmartLock": "lock",
    "SmartLock": "lock",
    "SirenSensor": "other",
    "Sensor": "sensor",
    "Camera": "camera",
}

Row = tuple[str, str | None, str, int | None, tuple[str, ...]]
#: A character test of a serial: (index, character, equal). It holds when the serial has
#: that character at that index (``equal``), or has not (not ``equal``; a serial too short
#: for the index has not).
CharTest = tuple[int, str, bool]
#: A serial fits a clause (prefix, minimum length, character tests) when it starts with
#: the prefix, is at least that long and every test holds.
Clause = tuple[str, int, tuple[CharTest, ...]]


def kind_of(constant: str) -> str:
    """The device kind a constant's name reads as (:data:`KIND_RULES`), else ``other``."""
    words = set(constant.split("_"))
    words |= {w.rstrip("0123456789") for w in words}  # CAMERA2C → CAMERA, CAMERA3 → CAMERA
    words |= {re.sub(r"\d.*$", "", w) for w in words}
    for kind, markers in KIND_RULES:
        if words & set(markers):
            return kind
    return OTHER


def category_kind(categories: tuple[str, ...]) -> str | None:
    """The kind of a product with ``categories`` (nearest first, :data:`CATEGORY_KINDS`);
    None for a product under no category."""
    for category in categories:
        if category in CATEGORY_KINDS:
            return CATEGORY_KINDS[category]
    return OTHER if categories else None


def categories(text: str) -> dict[str, tuple[str, ...]]:
    """Each five-character product code of the device configuration with its categories,
    nearest first, the root left out. A product filed under another product (a variant
    code) inherits that product's categories. A parent cycle raises ``ValueError``."""
    entries = json.loads(text)
    label = {key.upper(): key for key in entries}
    parent = {key.upper(): (value.get("parent") or "").upper() for key, value in entries.items()}
    out: dict[str, tuple[str, ...]] = {}
    for key in label:
        if not PRODUCT_CODE.fullmatch(key) or not PREFIX.fullmatch(key):
            continue
        chain: list[str] = []
        seen = {key}
        node = parent[key]
        while node and node in label:
            if node in seen:
                raise ValueError(f"{key}: parent cycle at {label[node]}")
            seen.add(node)
            if not PRODUCT_CODE.fullmatch(node) and label[node] != ROOT_CATEGORY:
                chain.append(label[node])
            node = parent[node]
        out[key] = tuple(chain)
    return out


def feature_products(text: str, feature: str) -> frozenset[str]:
    """The product codes of the device configuration whose features hold ``feature``.

    A key's features are its parent's (as parsed so far: the keys are read in file order),
    plus its ``extras``, less its ``excludes``; keys compare in upper case. Category labels
    are left out of the result."""
    features: dict[str, frozenset[str]] = {}
    for key, value in json.loads(text).items():
        parent = (value.get("parent") or "").upper()
        own = features.get(parent, frozenset()) | set(value.get("extras") or ())
        features[key.upper()] = own - set(value.get("excludes") or ())
    return frozenset(k for k, f in features.items() if PRODUCT_CODE.fullmatch(k) and feature in f)


def constants(text: str) -> dict[str, list[str]]:
    """Each five-character prefix with the constant names that hold it, in file order."""
    found: dict[str, list[str]] = {}
    for name, value in _CONSTANT.findall(text):
        if PREFIX.fullmatch(value):
            found.setdefault(value, []).append(name)
    return found


def type_names(type_ints: str) -> dict[int, str]:
    """Each device type the ints name exactly once, with that name less its ``TYPE_``
    (``TYPE_DEVICE_CAMERA3_PRO = 26`` → ``CAMERA3_PRO``)."""
    names: dict[int, list[str]] = {}
    for name, value in _TYPE_INT.findall(type_ints):
        names.setdefault(int(value), []).append(_TYPE_NAME_PREFIX.sub("", name))
    return {number: listed[0] for number, listed in names.items() if len(listed) == 1}


def device_types(type_map: str, type_ints: str) -> dict[str, int]:
    """Each prefix the device-type map names, with its type; a name the ints do not define
    is skipped. A prefix named under two types raises ``ValueError``."""
    ints = {name: int(value) for name, value in _TYPE_INT.findall(type_ints)}
    out: dict[str, int] = {}
    for key, listed in _TYPE_PUT.findall(type_map):
        number = int(key) if key.isdigit() else ints.get(key)
        if number is None:
            continue
        for prefix in re.findall(r'"([^"]+)"', listed):
            if not PREFIX.fullmatch(prefix):
                continue
            if prefix in out and out[prefix] != number:
                raise ValueError(f"{prefix} is mapped to device types {out[prefix]} and {number}")
            out[prefix] = number
    return out


def check_prefixes(check: str, constants_text: str) -> frozenset[str]:
    """The serial prefixes an app check by serial prefix names: its prefix literals and the
    model constants it refers to by name (resolved through ``constants_text``).

    Raises ValueError where a ``startsWith`` of the check names a literal or a model constant
    that is no five-character prefix (the library compares the serial's first five
    characters)."""
    values = dict(_CONSTANT.findall(constants_text))
    for args in _STARTS_WITH.findall(check):
        for literal in _STRING.findall(args):
            if not PREFIX.fullmatch(literal):
                raise ValueError(f"startsWith literal {literal!r} is no five-character prefix")
        for name in _NAME.findall(args):
            if name in values and not PREFIX.fullmatch(values[name]):
                value = values[name]
                raise ValueError(
                    f"startsWith constant {name} = {value!r} is no five-character prefix"
                )
    found = {s for s in _STRING.findall(check) if PREFIX.fullmatch(s)}
    found |= {values[n] for n in _NAME.findall(check) if PREFIX.fullmatch(values.get(n, ""))}
    return frozenset(found)


# Serial helpers. A helper's body reads as a set of clauses (an OR of ANDs of literals);
# a literal is an atom of the serial and whether it holds. Atoms: ("prefix", p, 0),
# ("len", "", n) for a length of at least n, ("char", c, i), ("empty", "", 0).
Atom = tuple[str, str, int]
Literal = tuple[Atom, bool]
Clauses = set[frozenset[Literal]]

_HELPER = re.compile(
    r"public static (?:final )?boolean (\w+)\((?:final )?(?:java\.lang\.)?String (\w+)\) \{"
)
_CLASS = re.compile(r"\bclass (\w+)")
_TOKEN = re.compile(
    r"\s*(?:(?P<op>\|\||&&|==|!=|>=|>|!|\(|\)|\?|:|;|\{|\})|(?P<char>'[^'\\]')"
    r"|(?P<str>\"[^\"\\]*\")|(?P<num>\d+)|(?P<word>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*))"
)
_TRUE: frozenset[frozenset[Literal]] = frozenset({frozenset()})


def _helper_bodies(helpers: str) -> dict[str, tuple[str, str]]:
    """Each one-string boolean method of ``helpers``: its parameter's name and body."""
    out: dict[str, tuple[str, str]] = {}
    for match in _HELPER.finditer(helpers):
        depth, end = 1, match.end()
        while depth and end < len(helpers):
            depth += {"{": 1, "}": -1}.get(helpers[end], 0)
            end += 1
        out[match.group(1)] = (match.group(2), helpers[match.end() : end - 1])
    return out


def _simplify(clause: frozenset[Literal]) -> frozenset[Literal] | None:
    """``clause`` without the literals its others imply; None when it cannot hold."""
    on = {atom for atom, holds in clause if holds}
    if any((atom, False) in clause for atom in on):
        return None
    prefixes = {atom[1] for atom in on if atom[0] == "prefix"}
    chars: dict[int, str] = {}
    for kind, char, index in on:
        if kind == "char" and chars.setdefault(index, char) != char:
            return None
    if len(prefixes) > 1 or (prefixes and ("empty", "", 0) in on):
        return None
    prefix = next(iter(prefixes), "")
    floor = max([len(prefix), *(index + 1 for index in chars)])
    out: set[Literal] = set()
    for atom, holds in clause:
        kind, char, number = atom
        if kind in ("prefix", "empty") and prefix and not holds:
            continue  # another prefix, an empty serial: implied false
        if kind == "char" and number < len(prefix):
            if (prefix[number] == char) != holds:
                return None
            continue
        if kind == "char" and not holds and number in chars:
            if chars[number] == char:
                return None
            continue
        if kind == "len" and number <= floor:
            if not holds:
                return None
            continue
        out.add((atom, holds))
    return frozenset(out)


def _and(left: Clauses, right: Clauses) -> Clauses:
    out: Clauses = set()
    for a in left:
        for b in right:
            merged = _simplify(a | b)
            if merged is not None:
                out.add(merged)
    return out


def _not(clauses: Clauses) -> Clauses:
    """The negation: an AND, over the clauses, of the OR of each one's negated literals."""
    result: Clauses = set(_TRUE)
    for clause in clauses:
        result = _and(result, {frozenset({(atom, not holds)}) for atom, holds in clause})
    return result


class _Reader:
    """Recursive-descent reader of one helper's body into clauses; a call of another
    helper reads as that helper's clauses."""

    def __init__(
        self,
        name: str,
        bodies: dict[str, tuple[str, str]],
        values: dict[str, str],
        callers: tuple[str, ...] = (),
    ) -> None:
        self.name = name
        self.param, body = bodies[name]
        self.bodies = bodies
        self.values = values
        self.callers = (*callers, name)
        self.tokens: list[tuple[str, str]] = []
        pos, body = 0, body.strip()
        while pos < len(body):
            match = _TOKEN.match(body, pos)
            if match is None or match.end() == pos:
                raise ValueError(f"{name}: cannot read {body[pos : pos + 40]!r}")
            kind = match.lastgroup or ""
            self.tokens.append((kind, match.group(kind)))
            pos = match.end()
        self.pos = 0

    def _fail(self) -> ValueError:
        rest = " ".join(token for _, token in self.tokens[self.pos : self.pos + 8])
        return ValueError(f"{self.name}: cannot read {rest!r}")

    def _peek(self) -> str | None:
        return self.tokens[self.pos][1] if self.pos < len(self.tokens) else None

    def _take(self, *expected: str, kind: str | None = None) -> str:
        if self.pos >= len(self.tokens):
            raise self._fail()
        got_kind, token = self.tokens[self.pos]
        if (expected and token not in expected) or (kind and got_kind != kind):
            raise self._fail()
        self.pos += 1
        return token

    def _bool(self) -> bool:
        return self._take("true", "false") == "true"

    def body(self) -> Clauses:
        """``if (c) { return v; }`` statements, then ``return e;``."""
        if self._peek() == "if":
            self._take("if")
            self._take("(")
            cond = self._expr()
            self._take(")")
            self._take("{")
            self._take("return")
            value = self._bool()
            self._take(";")
            self._take("}")
            taken = cond if value else set()
            return taken | _and(_not(cond), self.body())
        self._take("return")
        result = self._expr()
        self._take(";")
        if self.pos != len(self.tokens):
            raise self._fail()
        return result

    def _expr(self) -> Clauses:
        cond = self._disjunction()
        if self._peek() != "?":
            return cond
        self._take("?")
        then = self._bool()
        self._take(":")
        other = self._bool()
        if then == other:
            return set(_TRUE) if then else set()
        return cond if then else _not(cond)

    def _disjunction(self) -> Clauses:
        out = self._conjunction()
        while self._peek() == "||":
            self._take("||")
            out = out | self._conjunction()
        return out

    def _conjunction(self) -> Clauses:
        out = self._unary()
        while self._peek() == "&&":
            self._take("&&")
            out = _and(out, self._unary())
        return out

    def _unary(self) -> Clauses:
        if self._peek() == "!":
            self._take("!")
            return _not(self._unary())
        if self._peek() == "(":
            self._take("(")
            inner = self._expr()
            self._take(")")
            return inner
        return self._atom()

    def _call(self) -> None:
        self._take("(")
        self._take(self.param)
        self._take(")")

    def _literal(self, atom: Atom) -> Clauses:
        return {frozenset({(atom, True)})}

    def _atom(self) -> Clauses:
        word = self._take(kind="word")
        if word in ("true", "false"):
            return set(_TRUE) if word == "true" else set()
        if word.split(".")[-2:] == ["TextUtils", "isEmpty"]:
            self._call()
            return self._literal(("empty", "", 0))
        if word == f"{self.param}.startsWith":
            self._take("(")
            kind, token = self.tokens[self.pos] if self.pos < len(self.tokens) else ("", "")
            self.pos += 1
            prefix = token[1:-1] if kind == "str" else self.values.get(token.split(".")[-1])
            self._take(")")
            if prefix is None:
                raise self._fail()
            prefix = prefix.upper()  # the library compares a serial in upper case
            if not PREFIX.fullmatch(prefix[:5]):
                raise ValueError(f"{self.name}: startsWith {prefix!r} is no five-character prefix")
            # a longer literal: its prefix and a test of each further character
            atoms = [
                ("prefix", prefix[:5], 0),
                *(("char", c, i) for i, c in enumerate(prefix) if i >= 5),
            ]
            return {frozenset((atom, True) for atom in atoms)}
        if word == f"{self.param}.length":
            self._take("(")
            self._take(")")
            above = self._take(">=", ">") == ">"
            return self._literal(("len", "", int(self._take(kind="num")) + above))
        if word == f"{self.param}.charAt":
            self._take("(")
            index = int(self._take(kind="num"))
            self._take(")")
            equal = self._take("==", "!=") == "=="
            test = self._literal(("char", self._take(kind="char")[1], index))
            return test if equal else _not(test)
        callee = word.split(".")[-1]
        if self._peek() == "(" and "." not in word:
            self._call()
            if callee in self.callers:
                raise ValueError(f"{self.name}: {callee} calls itself")
            if callee not in self.bodies:
                raise ValueError(f"{self.name}: no helper {callee}")
            return _Reader(callee, self.bodies, self.values, self.callers).body()
        self.pos -= 1
        raise self._fail()


def _implied(literal: Literal, clause: frozenset[Literal]) -> bool:
    """Whether every serial that fits ``clause`` fits ``literal``."""
    if literal in clause:
        return True
    (kind, char, index), holds = literal
    return (
        kind == "char"
        and not holds
        and any(
            atom[0] == "char" and atom[2] == index and atom[1] != char and on for atom, on in clause
        )
    )


def _covers(general: frozenset[Literal], special: frozenset[Literal]) -> bool:
    return general != special and all(_implied(lit, special) for lit in general)


def _reduced(clauses: Clauses) -> Clauses:
    """``clauses`` closed under consensus (``a & x | b & !x`` adds ``a & b``), less every
    clause another one covers: the shortest form of the same OR."""
    out = set(clauses)
    grown = True
    while grown:
        grown = False
        out = {c for c in out if not any(_covers(other, c) for other in out)}
        for a in list(out):
            for b in list(out):
                for atom, holds in a:
                    if (atom, not holds) not in b:
                        continue
                    rest = (a - {(atom, holds)}) | (b - {(atom, not holds)})
                    merged = _simplify(rest)
                    if merged is not None and not any(
                        other == merged or _covers(other, merged) for other in out
                    ):
                        out.add(merged)
                        grown = True
    return out


def _as_clause(literals: frozenset[Literal], where: str) -> Clause:
    prefixes = [atom[1] for atom, holds in literals if holds and atom[0] == "prefix"]
    if not prefixes:
        raise ValueError(f"{where}: a case with no serial prefix")
    if any(atom[0] == "len" and not holds for atom, holds in literals):
        raise ValueError(f"{where}: a length upper bound is not supported")
    tests = sorted((atom[2], atom[1], holds) for atom, holds in literals if atom[0] == "char")
    lengths = [atom[2] for atom, holds in literals if atom[0] == "len"]
    return (prefixes[0], max(lengths, default=0), tuple(tests))


def helper_clauses(helpers: str, constants_text: str, names: Iterable[str]) -> tuple[Clause, ...]:
    """The clauses a serial fits when any of the helpers ``names`` holds for it: their
    shortest form (:func:`_reduced`), sorted.

    A helper's body is ``if (c) { return v; }`` statements, then ``return e;``, with ``e``
    built of ``||``, ``&&``, ``!``, ``? true : false``, the serial's ``startsWith`` of a
    literal or a model constant of five characters or more (resolved through
    ``constants_text``; a longer one reads as its prefix and a test of each further
    character), ``length() >= n`` or ``> n``, ``charAt(i) ==`` or ``!=`` a character,
    ``TextUtils.isEmpty`` and calls of other helpers. Raises ValueError for anything else, a
    helper that calls itself or that ``helpers`` lacks, and a case that names no
    five-character prefix or that bounds the serial's length from above.
    """
    bodies = _helper_bodies(helpers)
    values = dict(_CONSTANT.findall(constants_text))
    found: Clauses = set()
    for name in names:
        if name not in bodies:
            raise ValueError(f"no helper {name}")
        found |= _Reader(name, bodies, values).body()
    where = ", ".join(names)
    return tuple(sorted(_as_clause(literals, where) for literals in _reduced(found)))


#: The branch of the mode list that adds the Off mode (6): not in the stored list, a Remote
#: Config threshold the station's firmware reaches, a count above 0 (the station's keypads)
#: and a serial helper that does not hold.
_OFF_MODE = re.compile(
    r"if \(!\w+ && [\w.$]+\(\)\.\w+\(\"(?P<key>\w+)\", [\w.$]+\)"
    r" && [\w.$]+(?:\(\)\.\w+)?\([\w.$]+\) > 0"
    r" && !(?:[\w$]+\.)+(?P<helper>\w+)\([\w.$]+\)\) \{[^{}]*?\.mode = 6;"
)


def off_mode_rule(
    mode_list: str, helpers: str, constants_text: str, defaults: str
) -> tuple[str, frozenset[str]]:
    """The station firmware the app adds the Off mode from and the serial prefixes it never
    adds it for.

    ``mode_list`` names the Remote Config key and the serial helper (:data:`_OFF_MODE`),
    ``defaults`` (the app's bundled Remote Config defaults, XML) the key's value. Raises
    ValueError for a mode list without exactly one such branch, a key the defaults lack or
    give no version, and a helper that tests more than a prefix.
    """
    found = list(_OFF_MODE.finditer(mode_list))
    if len(found) != 1:
        raise ValueError(f"the mode list adds the Off mode in {len(found)} known branches, not 1")
    key, helper = found[0].group("key", "helper")
    value = re.search(rf"<key>\s*{key}\s*</key>\s*<value>\s*([\d.]+)\s*</value>", defaults)
    if value is None:
        raise ValueError(f"the Remote Config defaults give no version for {key}")
    clauses = helper_clauses(helpers, constants_text, [helper])
    if not clauses or any(length or tests for _, length, tests in clauses):
        raise ValueError(f"{helper}: not a test of serial prefixes alone")
    return value.group(1), frozenset(prefix for prefix, *_ in clauses)


#: An operand of a mode editor condition: a serial helper's name or a cloud type.
RoleItem = str | int


class EditorRoles(NamedTuple):
    """The roles file: the mode editor's conditions by role and the fields that pin its
    light decision.

    ``roles``: per role, the operands one condition of the mode editor ORs, in its order
    (a helper's name, or a cloud type the condition compares the device's type with).
    ``light_fields``: the views whose visibility is the light alarm's row.
    ``state_fields``: the device state fields the conditions read (kept in the skeleton).
    ``type_field``: the device's cloud type field. ``skeleton``: :func:`mode_editor_skeleton`
    of the source the roles were written from.
    """

    roles: dict[str, tuple[RoleItem, ...]]
    light_fields: tuple[str, ...]
    state_fields: tuple[str, ...]
    type_field: str
    skeleton: str


def _names(value: object, what: str, *, empty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"the mode editor roles' {what} is no list of names")
    if not value and not empty:
        raise ValueError(f"the mode editor roles name no {what}")
    return tuple(value)


def read_editor_roles(roles_json: str) -> EditorRoles:
    """The roles file (a JSON object: ``roles``, ``light_fields``, ``state_fields``,
    ``type_field``, ``skeleton``); ValueError for one of another shape."""
    try:
        data = json.loads(roles_json)
    except ValueError as exc:
        raise ValueError(f"the mode editor roles are no JSON: {exc}") from None
    if not isinstance(data, dict):
        raise ValueError("the mode editor roles are no JSON object")
    roles = data.get("roles")
    if not isinstance(roles, dict) or not roles:
        raise ValueError("the mode editor roles name no role")
    out: dict[str, tuple[RoleItem, ...]] = {}
    for role, items in roles.items():
        named = tuple(items) if isinstance(items, list) else ()
        if not named or not all(
            isinstance(i, str) or (isinstance(i, int) and not isinstance(i, bool)) for i in named
        ):
            raise ValueError(f"role {role!r}: {items!r} is no condition of the mode editor")
        out[role] = named
    type_field = data.get("type_field")
    skeleton = data.get("skeleton")
    if not isinstance(type_field, str) or not type_field:
        raise ValueError("the mode editor roles name no type_field")
    if not isinstance(skeleton, str):
        raise ValueError("the mode editor roles hold no skeleton")
    return EditorRoles(
        out,
        _names(data.get("light_fields"), "light_fields"),
        _names(data.get("state_fields", []), "state_fields", empty=True),
        type_field,
        skeleton,
    )


def _type_operand(mode_editor: str, type_field: str) -> str:
    """A pattern of the expressions that read a device's cloud type: the field and every
    ``int`` local the mode editor assigns it to."""
    field = re.escape(type_field)
    names = set(re.findall(r"\bint ([\w$]+) = [\w$.]+\." + field + r";", mode_editor))
    return "|".join([rf"[\w$]+\.{field}", *map(re.escape, sorted(names))])


def _runs(mode_editor: str, helper_class: str, type_field: str) -> set[tuple[RoleItem, ...]]:
    """The conditions of ``mode_editor``: each a run of operands joined only by ``||``, an
    operand a call of ``helper_class`` (its name) or a test that the device's cloud type
    equals a number (the number); a negated call or any other operand ends a run."""
    operand = re.compile(
        r"(?P<neg>!\s*)?(?:[\w$]+\.)*" + re.escape(helper_class) + r"\.(?P<call>\w+)\([\w.$]+\)"
        r"|(?<![\w$.])(?:" + _type_operand(mode_editor, type_field) + r")\s*==\s*(?P<type>\d+)\b"
    )
    runs: set[tuple[RoleItem, ...]] = set()
    run: list[RoleItem] = []
    end = -1
    for match in operand.finditer(mode_editor):
        negated = bool(match.group("neg"))
        if run and (negated or mode_editor[end : match.start()].strip() != "||"):
            runs.add(tuple(run))
            run = []
        call = match.group("call")
        run.append(call if call is not None else int(match.group("type")))
        end = match.end()
        if negated:
            runs.add(tuple(run))
            run = []
    if run:
        runs.add(tuple(run))
    return runs


_COMMENT_OR_STRING = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:[^"\\\n]|\\.)*"', re.DOTALL)


def mode_editor_skeleton(mode_editor: str, helper_class: str, spec: EditorRoles) -> str:
    """The mode editor reduced to what its light decision reads, as one line of tokens.

    In source order: each call of ``helper_class`` (``!`` when negated) as the roles that
    name it (``a/b``; ``?`` for a helper no role names, so a build that only renames
    helpers keeps the skeleton once the roles are rewritten), each comparison of the
    device's cloud type with a number (``t==20``, ``t!=1``), each read of a state field
    (``s0``, ``!s0``: its index in ``state_fields``), each visibility write of a light
    field (``L0=<argument>``), ``if``, ``else``, ``return``, ``||``, ``&&`` and braces;
    comments, strings and every other statement drop out, and so do braces left empty.
    A new or moved branch, a changed type list or type, a moved light write or a changed
    operator changes it; a condition on anything else (a null check, another call or local)
    and a negation of a parenthesised expression do not show.
    """
    source = _COMMENT_OR_STRING.sub('""', mode_editor)
    state = "|".join(map(re.escape, spec.state_fields)) or r"(?!)"
    token = re.compile(
        r"(?P<call>(?P<cneg>!\s*)?(?:[\w$]+\.)*" + re.escape(helper_class) + r"\.(?P<helper>\w+)\()"
        r"|(?P<cmp>(?<![\w$.])(?:" + _type_operand(source, spec.type_field) + r")"
        r"\s*(?P<op>==|!=)\s*(?P<num>\d+)\b)"
        r"|(?P<state>(?P<sneg>!\s*)?(?<![\w$])[\w$]+\.(?P<field>" + state + r")\b)"
        r"|(?P<vis>\b(?P<view>[\w$]+)\.setVisibility\((?P<arg>[^;]*)\)\s*;)"
        r"|(?P<kw>\b(?:if|else|return)\b|\|\||&&|[{}])"
    )
    tags: dict[str, list[str]] = {}
    for role, items in spec.roles.items():
        for item in items:
            if isinstance(item, str):
                tags.setdefault(item, []).append(role)
    out: list[str] = []
    for match in token.finditer(source):
        if match.group("call"):
            tag = "/".join(sorted(set(tags.get(match.group("helper"), ["?"]))))
            out.append(("!" if match.group("cneg") else "") + tag)
        elif match.group("cmp"):
            out.append(f"t{match.group('op')}{match.group('num')}")
        elif match.group("state"):
            index = spec.state_fields.index(match.group("field"))
            out.append(("!" if match.group("sneg") else "") + f"s{index}")
        elif match.group("vis"):
            if match.group("view") in spec.light_fields:
                index = spec.light_fields.index(match.group("view"))
                out.append(f"L{index}={re.sub(r'\s+', '', match.group('arg'))}")
        else:
            out.append(match.group("kw"))
    text, previous = " ".join(out), None
    while text != previous:
        previous, text = text, re.sub(r"\{ \}|\{\}", "", text)
        text = " ".join(text.split())
    return text


def _first_difference(stored: str, found: str) -> str:
    old, new = stored.split(), found.split()
    at = next((i for i, (a, b) in enumerate(zip(old, new, strict=False)) if a != b), None)
    at = min(len(old), len(new)) if at is None else at
    return (
        f"from token {at}: {' '.join(old[at : at + 6])!r} in the roles file, "
        f"{' '.join(new[at : at + 6])!r} in the source"
    )


def mode_editor_roles(
    roles_json: str, mode_editor: str, helper_class: str
) -> dict[str, tuple[RoleItem, ...]]:
    """The roles file's roles (:func:`read_editor_roles`), each checked against the mode
    editor.

    A role names the operands one condition of the mode editor ORs, in its order (see
    :func:`_runs`), and the file's skeleton must equal the source's
    (:func:`mode_editor_skeleton`), so a build that changes the editor's branches, its type
    tests or where it shows the light alarm is refused until the roles are rewritten.
    Raises ValueError for a role that is no such condition, a skeleton that differs and a
    file of another shape.
    """
    spec = read_editor_roles(roles_json)
    runs = _runs(mode_editor, helper_class, spec.type_field)
    for role, items in spec.roles.items():
        if items not in runs:
            raise ValueError(f"role {role!r}: {list(items)!r} is no condition of the mode editor")
    found = mode_editor_skeleton(mode_editor, helper_class, spec)
    if found != spec.skeleton:
        raise ValueError(
            "the mode editor's skeleton differs from the roles file's "
            f"({_first_difference(spec.skeleton, found)}); re-trace the mode editor and "
            "rewrite the roles file"
        )
    return spec.roles


def role_serials(
    roles: dict[str, tuple[RoleItem, ...]], helpers: str, constants_text: str
) -> dict[str, tuple[Clause, ...]]:
    """Each role that names helpers with their clauses (:func:`helper_clauses`), by role
    name; ValueError for a role no serial fits."""
    out: dict[str, tuple[Clause, ...]] = {}
    for role, items in sorted(roles.items()):
        names = [item for item in items if isinstance(item, str)]
        if not names:
            continue
        out[role] = helper_clauses(helpers, constants_text, names)
        if not out[role]:
            raise ValueError(f"role {role!r}: no serial fits {', '.join(names)}")
    return out


def role_types(roles: dict[str, tuple[RoleItem, ...]]) -> dict[str, frozenset[int]]:
    """Each role that tests the cloud type with the types it names, by role name."""
    return {
        role: frozenset(i for i in items if isinstance(i, int))
        for role, items in sorted(roles.items())
        if any(isinstance(i, int) for i in items)
    }


def helper_class(helpers: str) -> str:
    """The class name of the serial helpers' source; ValueError without one."""
    match = _CLASS.search(helpers)
    if match is None:
        raise ValueError("the serial helpers' source names no class")
    return match.group(1)


def build(
    named: dict[str, list[str]],
    types: dict[str, int],
    categorised: dict[str, tuple[str, ...]],
    typed_names: dict[int, str],
) -> tuple[list[Row], list[str]]:
    """The rows ``(prefix, constant, kind, device_type, categories)`` sorted by prefix, and
    the prefixes left out because they have no category and their constants read as
    different kinds.

    The constant is the shortest name reading as the row's kind, a model constant before
    the device type's name; else the shortest model constant, the device type's name or
    None. Under the generic ``Sensor``
    category, which also holds the keypad, a constant reading as a keypad keeps it one.
    """
    rows: list[Row] = []
    conflicts: list[str] = []
    for prefix in sorted(set(named) | set(types) | set(categorised)):
        device_type = types.get(prefix)
        type_name = typed_names.get(device_type) if device_type is not None else None
        names = named.get(prefix) or ([type_name] if type_name else [])
        cats = categorised.get(prefix, ())
        kind = category_kind(cats)
        name_kinds = {kind_of(n) for n in names}
        if kind is None:
            if len(name_kinds) > 1:
                listed = ", ".join(f"{n} ({kind_of(n)})" for n in names)
                conflicts.append(f"{prefix}: {listed}")
                continue
            kind = name_kinds.pop() if name_kinds else OTHER
        elif kind == "sensor" and "keypad" in name_kinds:
            kind = "keypad"
        typed = [type_name] if type_name else []
        choice = (
            [n for n in names if kind_of(n) == kind]
            or [n for n in typed if kind_of(n) == kind]
            or names
        )
        constant = min(choice, key=len) if choice else None
        rows.append((prefix, constant, kind, device_type, cats))
    return rows, conflicts


def _literal(row: Row) -> str:
    prefix, constant, kind, device_type, cats = row
    name = "None" if constant is None else f'"{constant}"'
    chain = "(" + ", ".join(f'"{c}"' for c in cats) + ("," if len(cats) == 1 else "") + ")"
    return f'    ("{prefix}", {name}, "{kind}", {device_type}, {chain}),'


def _clause_literal(clause: Clause) -> str:
    prefix, min_length, tests = clause
    inner = ", ".join(f'({i}, "{c}", {equal})' for i, c, equal in tests)
    return f'("{prefix}", {min_length}, ({inner}{"," if len(tests) == 1 else ""}))'


def render(
    rows: list[Row],
    app_version: str,
    stations: frozenset[str],
    no_view_mode: frozenset[str],
    period_ping: frozenset[str],
    *,
    mode_editor_serials: dict[str, tuple[Clause, ...]],
    mode_editor_types: dict[str, frozenset[int]],
    off_mode: tuple[str, frozenset[str]],
) -> str:
    """The generated module's text."""
    lines = [
        f'"""Product models of the eufy Security app {app_version}: generated by',
        "``scripts/gen_app_models.py``, do not edit.",
        "",
        "Per serial prefix: the app's constant naming it (None where none does), its device",
        "kind, the cloud ``device_type`` from the app's device-type map (None where it gives",
        "none) and the app's product categories, nearest first (empty where the app files",
        "it under none). :data:`APP_STATIONS`: the serial prefixes the app addresses as a",
        "station. :data:`APP_NO_VIEW_MODE`: the serial prefixes whose live player adds no",
        "view mode to a live open. :data:`APP_PERIOD_PING`: the product codes whose link the",
        "app keeps alive for a window after a command. :data:`APP_MODE_EDITOR_SERIALS` and",
        ":data:`APP_MODE_EDITOR_TYPES`: per role of the per-station mode editor's device rows,",
        "the serials and the cloud types of that role. :data:`APP_OFF_MODE_FIRMWARE` and",
        ":data:`APP_NO_OFF_MODE`: the station firmware the app offers the Off guard mode from",
        'and the serial prefixes it never adds it for."""',
        "",
        "from __future__ import annotations",
        "",
        "from collections.abc import Mapping",
        "from types import MappingProxyType",
        "from typing import Final",
        "",
        f'APP_VERSION: Final = "{app_version}"',
        "",
        "# fmt: off",
        "APP_MODELS: Final[tuple[tuple[str, str | None, str, int | None, tuple[str, ...]], ...]] = (",
    ]
    lines += [_literal(row) for row in rows]
    lines += [")", "#: A command to a station of these prefixes itself names channel 255."]
    lines += ["APP_STATIONS: Final[frozenset[str]] = frozenset({"]
    lines += [f'    "{prefix}",' for prefix in sorted(stations)]
    lines += ["})", "#: A live open on a device of these prefixes carries no view mode outside a"]
    lines += ["#: multi-live view (devices/live_view.py ``player_view``)."]
    lines += ["APP_NO_VIEW_MODE: Final[frozenset[str]] = frozenset({"]
    lines += [f'    "{prefix}",' for prefix in sorted(no_view_mode)]
    lines += ["})", "#: Product codes whose link is kept alive for a window after a command"]
    lines += ["#: (devices/model_settings.py ``keepalive_window``)."]
    lines += ["APP_PERIOD_PING: Final[frozenset[str]] = frozenset({"]
    lines += [f'    "{code}",' for code in sorted(period_ping)]
    lines += [
        "})",
        "#: A serial fits a role when it fits one of its clauses (prefix, minimum length,",
    ]
    lines += [
        "#: character tests (index, character, equal)): it starts with the prefix, is at least"
    ]
    lines += ["#: that long and has (equal) or has not the character at each index"]
    lines += ["#: (devices/settings.py ``mode_action_flags``)."]
    lines += [
        "APP_MODE_EDITOR_SERIALS: Final[",
        "    Mapping[str, tuple[tuple[str, int, tuple[tuple[int, str, bool], ...]], ...]]",
        "] = MappingProxyType({",
    ]
    for role, clauses in sorted(mode_editor_serials.items()):
        lines += [f'    "{role}": (']
        lines += [f"        {_clause_literal(clause)}," for clause in clauses]
        lines += ["    ),"]
    lines += ["})", "#: A device of one of a role's cloud types takes that role's row."]
    lines += ["APP_MODE_EDITOR_TYPES: Final[Mapping[str, frozenset[int]]] = MappingProxyType({"]
    for role, types in sorted(mode_editor_types.items()):
        lines += [f'    "{role}": frozenset({{{", ".join(map(str, sorted(types)))}}}),']
    firmware, no_off_mode = off_mode
    lines += [
        "})",
        "#: The app adds the Off guard mode to a station with a keypad from this firmware",
        "#: (devices/station_config_support.py ``adds_off_mode``) ...",
        f'APP_OFF_MODE_FIRMWARE: Final = "{firmware}"',
        "#: ... unless the station's serial has one of these prefixes.",
        "APP_NO_OFF_MODE: Final[frozenset[str]] = frozenset({",
    ]
    lines += [f'    "{prefix}",' for prefix in sorted(no_off_mode)]
    lines += ["})", "# fmt: on", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument(
        "--device-config", type=Path, required=True, help="the app's device configuration JSON"
    )
    parser.add_argument(
        "--constants", type=Path, required=True, help="the app's model constants file"
    )
    parser.add_argument(
        "--type-map", type=Path, required=True, help="the app's device-type map file"
    )
    parser.add_argument(
        "--device-types", type=Path, required=True, help="the app's device-type ints file"
    )
    parser.add_argument(
        "--station-check", type=Path, required=True, help="the app's station check source"
    )
    parser.add_argument(
        "--view-mode-check", type=Path, required=True, help="the app's view-mode check source"
    )
    parser.add_argument(
        "--serial-helpers", type=Path, required=True, help="the app's serial helpers source"
    )
    parser.add_argument(
        "--mode-editor", type=Path, required=True, help="the app's mode editor source"
    )
    parser.add_argument(
        "--mode-editor-roles",
        type=Path,
        required=True,
        help="JSON: the mode editor's conditions by role and its skeleton",
    )
    parser.add_argument(
        "--mode-list", type=Path, required=True, help="the app's guard-mode list source"
    )
    parser.add_argument(
        "--remote-config-defaults",
        type=Path,
        required=True,
        help="the app's bundled Remote Config defaults (XML)",
    )
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument(
        "--app-version", default=DEFAULT_APP_VERSION, help="the app build the inputs are from"
    )
    parser.add_argument("--check", action="store_true", help="compare with --out, write nothing")
    parser.add_argument(
        "--allow-shrink", action="store_true", help="write even when rows drop beyond the margin"
    )
    parser.add_argument(
        "--print-skeleton",
        action="store_true",
        help="print the mode editor's skeleton (JSON string) for the roles file, write nothing",
    )
    args = parser.parse_args(argv)
    sources = (
        args.device_config,
        args.constants,
        args.type_map,
        args.device_types,
        args.station_check,
        args.view_mode_check,
        args.serial_helpers,
        args.mode_editor,
        args.mode_editor_roles,
        args.mode_list,
        args.remote_config_defaults,
    )
    missing = [str(p) for p in sources if not p.is_file()]
    if missing:
        print(f"missing input: {', '.join(missing)}", file=sys.stderr)
        return 2
    type_ints = args.device_types.read_text(encoding="utf-8")
    constants_text = args.constants.read_text(encoding="utf-8")
    try:
        stations = check_prefixes(args.station_check.read_text(encoding="utf-8"), constants_text)
        no_view_mode = check_prefixes(
            args.view_mode_check.read_text(encoding="utf-8"), constants_text
        )
        helpers = args.serial_helpers.read_text(encoding="utf-8")
        if args.print_skeleton:
            spec = read_editor_roles(args.mode_editor_roles.read_text(encoding="utf-8"))
            editor = args.mode_editor.read_text(encoding="utf-8")
            print(json.dumps(mode_editor_skeleton(editor, helper_class(helpers), spec)))
            return 0
        roles = mode_editor_roles(
            args.mode_editor_roles.read_text(encoding="utf-8"),
            args.mode_editor.read_text(encoding="utf-8"),
            helper_class(helpers),
        )
        serials = role_serials(roles, helpers, constants_text)
        types = role_types(roles)
        off_mode = off_mode_rule(
            args.mode_list.read_text(encoding="utf-8"),
            helpers,
            constants_text,
            args.remote_config_defaults.read_text(encoding="utf-8"),
        )
    except ValueError as exc:
        print(f"{exc}; nothing written", file=sys.stderr)
        return 1
    config = args.device_config.read_text(encoding="utf-8")
    rows, conflicts = build(
        constants(constants_text),
        device_types(args.type_map.read_text(encoding="utf-8"), type_ints),
        categories(config),
        type_names(type_ints),
    )
    period_ping = feature_products(config, PERIOD_PING)
    for line in conflicts:
        print(f"left out, kinds differ: {line}", file=sys.stderr)
    if not rows:
        print("no models in the inputs; nothing written", file=sys.stderr)
        return 1
    if not stations:
        print("no station prefix in --station-check; nothing written", file=sys.stderr)
        return 1
    if not no_view_mode:
        print("no prefix in --view-mode-check; nothing written", file=sys.stderr)
        return 1
    if not period_ping:
        print(f"no {PERIOD_PING} product in --device-config; nothing written", file=sys.stderr)
        return 1
    before = len(_ROW.findall(args.out.read_text(encoding="utf-8"))) if args.out.is_file() else 0
    if len(rows) < before * SHRINK_MARGIN and not args.allow_shrink:
        print(
            f"{len(rows)} models against {before} in {args.out}; nothing written "
            "(--allow-shrink to write)",
            file=sys.stderr,
        )
        return 1
    text = render(
        rows,
        args.app_version,
        stations,
        no_view_mode,
        period_ping,
        mode_editor_serials=serials,
        mode_editor_types=types,
        off_mode=off_mode,
    )
    if args.check:
        same = args.out.is_file() and args.out.read_text(encoding="utf-8") == text
        print("check: up to date" if same else f"check: {args.out} differs")
        return 0 if same else 1
    args.out.write_text(text, encoding="utf-8")
    print(f"{len(rows)} models written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
