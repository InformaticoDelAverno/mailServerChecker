"""Loading and querying the editable policy in ``data/algorithms.json``.

Data, not code: which TLS version, cipher suite, group or signature is
recommended, weak or insecure lives in a JSON file, and so do the weights and
the grade scale. Changing the criterion is editing that file, on a server at
three in the morning if need be, not shipping a new release.

Which file is used, when ``--config`` does not name one, is the first that exists of:

1. the path in ``$MAIL_SERVER_CHECKER_CONFIG``;
2. ``./mail-server-checker.json`` in the current directory;
3. ``~/.config/mail-server-checker/algorithms.json``;
4. ``/etc/mail-server-checker/algorithms.json``;
5. the copy bundled with the package (``data/algorithms.json``).

``--show-policy`` prints that list with the one in use marked, so an override that is
not being picked up is visible instead of silently ignored.
"""

from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .errors import TranslatableError, expected, file_reason, load_json
from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import CATEGORY_ORDER, Category, Severity
from .tls.constants import cipher_suite_tags

#: The environment variable that names a policy file, ahead of every other location.
ENV_VAR = "MAIL_SERVER_CHECKER_CONFIG"

#: English, for a description asked for without a translator.
_EN = Translator(DEFAULT_LANGUAGE, MESSAGES)

_VALID_CATEGORIES = {category.value for category in Category}
_CONDITION_KEYS = {"protocol", "cipher_tag", "version", "needs_config", "all", "any", "not"}

#: Who a vulnerability may be about (mirrors ``vulnerabilities.AFFECTS``, which imports this
#: module's error type and so cannot be imported here).
_AFFECTS = ("server", "client", "local")


def _validate_version(rule: Any, vulnerability_id: str) -> None:
    """A ``version`` node: a product, at least one affected window, and an optional table of
    each distribution release's first fixed package version (``null`` = not fixed). Refused
    when the file is read: a malformed window would otherwise silently never match."""
    windows = rule.get("affected") if isinstance(rule, dict) else None
    table = rule.get("distributions", {}) if isinstance(rule, dict) else None
    if (not isinstance(rule, dict) or not str(rule.get("product", "")).strip()
            or not isinstance(windows, list) or not windows
            or not all(isinstance(window, dict) and (window.get("introduced") or window.get(
                "fixed")) for window in windows)
            or not isinstance(table, dict)
            or not all(value is None or isinstance(value, str) for value in table.values())):
        raise PolicyError("err.policy.version_rule", id=vulnerability_id)


def _validate_detection(condition: Dict[str, Any], vulnerability_id: str) -> None:
    keys = _CONDITION_KEYS & set(condition)
    if len(keys) != 1:
        raise PolicyError(
            "err.policy.detection_node",
            id=vulnerability_id,
            keys=", ".join(sorted(_CONDITION_KEYS)),
        )
    key = next(iter(keys))
    if key == "version":
        _validate_version(condition["version"], vulnerability_id)
    elif key in ("all", "any"):
        for sub in condition[key]:
            _validate_detection(sub, vulnerability_id)
    elif key == "not":
        _validate_detection(condition["not"], vulnerability_id)


# --------------------------------------------------------------------------- #
# The shape of a policy file
# --------------------------------------------------------------------------- #
#
# A policy is an input file like any other: a number where a list goes, a list where a name
# goes, used to end in a traceback wherever the engine first touched it -- at load, or in the
# middle of a scan. Every field the engine reads is described here once and checked when the
# file is read, so such a file is refused by the field that is wrong and what it holds.


#: The largest number a policy holds, in magnitude: far beyond any weight, score or size in
#: bits, and well inside what the engine can turn into a float (a number of hundreds of
#: digits used to end in an ``OverflowError``, R21-01).
_LARGEST = 10 ** 15


def _finite(value: Any) -> bool:
    """A JSON number the engine can compute with (``true`` is not one, nor ``NaN``)."""
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value))


#: A leaf: whether a value fits.
_Leaf = Callable[[Any], bool]


def _text(value: Any) -> bool:
    return isinstance(value, str)


def _text_or_null(value: Any) -> bool:
    return value is None or isinstance(value, str)


_number: _Leaf = _finite


def _score_or_null(value: Any) -> bool:
    """A category's score: a whole number from 0 to 100, or ``null`` for a category that is
    not scored (R23-mail-08: -5 and 101 were taken)."""
    return value is None or (isinstance(value, int) and not isinstance(value, bool)
                             and 0 <= value <= 100)


def _positive(value: Any) -> bool:
    return _finite(value) and value > 0


def _any(value: Any) -> bool:
    return True


def _name_bits(value: Any) -> bool:
    return (isinstance(value, list) and len(value) == 2 and isinstance(value[0], str)
            and _finite(value[1]))


def _size_bits(value: Any) -> bool:
    return (isinstance(value, list) and len(value) == 2 and _finite(value[0])
            and _finite(value[1]))


def _too_large(value: Any) -> bool:
    """A number, or a pair holding one, beyond :data:`_LARGEST`. A float the JSON reader
    turned into infinity (``1e400``) is not long, only no number the field takes: it is
    refused as a value of the wrong kind (R23-mail-08)."""
    if isinstance(value, list):
        return any(_too_large(item) for item in value)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    # an int is compared as an int, never made a float
    return isinstance(value, int) and abs(value) > _LARGEST


@dataclass(frozen=True)
class _List:
    """A list, each element of the shape ``item``."""

    item: Any


@dataclass(frozen=True)
class _Map:
    """An object with any keys, each value of the shape ``value``."""

    value: Any


@dataclass(frozen=True)
class _Fields:
    """An object whose named fields, where present, have their shapes; ``required`` ones must
    be present. Other keys (a ``_comment``) are the owner's and are not read."""

    fields: Dict[str, Any]
    required: Tuple[str, ...] = ()


_DETECTION = _Fields({
    "protocol": _text, "cipher_tag": _text, "needs_config": _any,
    "all": _List(_Fields({})), "any": _List(_Fields({})), "not": _Fields({}),
    "version": _Fields({"product": _text,
                        "affected": _List(_Fields({"introduced": _text, "fixed": _text})),
                        "distributions": _Map(_text_or_null)}),
})

_CLASSIFIED = {"category": _text, "note": _text}

_POLICY = _Fields({
    # what --show-policy and every report print as the policy's identity: text (R22-mail-04)
    "metadata": _Fields({"name": _text, "version": _text, "description": _text}),
    "categories": _Map(_Fields({"label": _text, "score": _score_or_null})),
    "scoring": _Fields({
        "class_weights": _Map(_number),
        "grades": _List(_Fields({"min": _number, "grade": _text}, ("min", "grade"))),
        "grade_caps": _Map(_text),
    }),
    "protocols": _List(_Fields({"id": _text, **_CLASSIFIED}, ("id", "category"))),
    "groups": _List(_Fields({"name": _text, **_CLASSIFIED}, ("name", "category"))),
    "signatures": _List(_Fields({"name": _text, **_CLASSIFIED}, ("name", "category"))),
    "cipher_tag_categories": _Map(_text),
    "security_strength": _Fields({
        "reference": _text, "unknown_label": _text,
        "symmetric": _List(_name_bits), "hash": _List(_name_bits),
        "asymmetric": _Fields({"rsa_thresholds": _List(_size_bits), "ec_divisor": _positive,
                               "named": _Map(_number)}),
        "levels": _List(_Fields({"min_bits": _number, "id": _text, "label": _text,
                                 "description": _text}, ("min_bits",))),
    }),
    "vulnerabilities": _List(_Fields({
        "id": _text, "name": _text, "severity": _text, "description": _text,
        "remediation": _text, "references": _List(_text), "affects": _text,
        "detection": _Fields({}),
    }, ("id", "name", "severity", "detection"))),
})


def _is_list(value: Any) -> bool:
    return isinstance(value, list)


def _is_object(value: Any) -> bool:
    return isinstance(value, dict)


def _conform(value: Any, shape: Any, where: str) -> None:
    """Refuse ``value`` unless it has ``shape``, naming the first field that does not."""
    if isinstance(shape, _List):
        _conform(value, _is_list, where)
        for index, item in enumerate(value):
            _conform(item, shape.item, f"{where}[{index}]")
    elif isinstance(shape, _Map):
        _conform(value, _is_object, where)
        for key, item in value.items():
            _conform(item, shape.value, f"{where}.{key}")
    elif isinstance(shape, _Fields):
        _conform(value, _is_object, where)
        for key, field_shape in shape.fields.items():
            if key in value:
                _conform(value[key], field_shape, f"{where}.{key}" if where else key)
        missing = [key for key in shape.required if key not in value]
        if missing:
            raise TranslatableError("err.file.required", where=f"{where}.{missing[0]}")
    elif shape is not _any and _too_large(value):
        raise TranslatableError("err.file.number_too_long")
    elif not shape(value):
        raise expected(where)


#: How deep a detection tree may nest (``not`` in ``any`` in ``all``...): far beyond any real
#: rule, and far below what the engine's recursion -- here, and again during a scan -- can take.
_MAX_DETECTION_DEPTH = 32


def _conform_detection(condition: Any, where: str, depth: int = 0) -> None:
    """A vulnerability's detection tree, node by node (``all``/``any`` lists, ``not``)."""
    if depth > _MAX_DETECTION_DEPTH:
        raise TranslatableError("err.file.too_deep")
    _conform(condition, _DETECTION, where)
    for key in ("all", "any"):
        for index, sub in enumerate(condition.get(key, [])):
            _conform_detection(sub, f"{where}.{key}[{index}]", depth + 1)
    if "not" in condition:
        _conform_detection(condition["not"], f"{where}.not", depth + 1)


#: The policy file versions this build reads: "1" and its revisions ("1.0" is what it writes).
_SCHEMA = re.compile(r"1(?:\.\d+)?")


def _check_version(data: Dict[str, Any]) -> None:
    """A ``schema_version``, when the policy has one, must be one this build reads: anything
    else -- another version, a number, ``null`` -- is refused by its value, as a JSON reader
    writes it (R23-mail-07)."""
    if "schema_version" not in data:
        return
    declared = data["schema_version"]
    if isinstance(declared, str) and _SCHEMA.fullmatch(declared):
        return
    shown = declared if isinstance(declared, str) else json.dumps(declared, ensure_ascii=False)
    raise TranslatableError("err.policy.schema",
                            declared=shown if len(shown) <= 40 else shown[:39] + "…")


def _check_shape(data: Dict[str, Any]) -> None:
    """Every field the engine reads holds what the engine computes with (R20), in a version
    of the file this build reads."""
    _check_version(data)
    _conform(data, _POLICY, "")
    for index, entry in enumerate(data.get("vulnerabilities", [])):
        _conform_detection(entry["detection"], f"vulnerabilities[{index}].detection")


class PolicyError(TranslatableError):
    """The policy file could not be read, parsed or validated.

    Like every refusal this tool raises, it carries a catalogue key and its
    arguments rather than a finished English sentence, so the command line says it
    in the language the run asked for and a caller can branch on ``exc.key``
    instead of on prose (see :mod:`~.errors`).
    """


@dataclass
class Classification:
    """The policy's opinion of one algorithm, version or property."""

    category: Category
    tags: List[str] = field(default_factory=list)
    note: str = ""


def worst_category(categories: List[Category]) -> Optional[Category]:
    """The worst scored category present, or ``None`` if none are scored.

    Informational and unknown do not count: a server is graded on the things
    the policy actually has an opinion about, and 'the worst thing on offer' is
    what an attacker gets to negotiate.
    """
    scored = [category for category in categories if category in CATEGORY_ORDER]
    if not scored:
        return None
    return max(scored, key=CATEGORY_ORDER.index)


def default_policy_path() -> Path:
    return Path(__file__).resolve().parent / "data" / "algorithms.json"


def candidate_policy_paths() -> List[Path]:
    """Every location searched for a policy file, in priority order (see the module
    docstring). The bundled copy is always last, so the search always ends somewhere."""
    candidates: List[Path] = []
    env_value = os.environ.get(ENV_VAR)
    if env_value:
        candidates.append(Path(env_value).expanduser())
    candidates.append(Path.cwd() / "mail-server-checker.json")
    candidates.append(Path.home() / ".config" / "mail-server-checker" / "algorithms.json")
    candidates.append(Path("/etc/mail-server-checker/algorithms.json"))
    candidates.append(default_policy_path())
    return candidates


def find_policy_path() -> Path:
    """The policy file a run without ``--config`` uses: the first candidate that exists."""
    return next(path for path in candidate_policy_paths() if path.is_file())


def _category(value: str, section: str, name: str) -> Category:
    """The category named by ``value``, or a refusal naming where it was declared.

    ``section`` is the key of ``algorithms.json`` the entry lives under and ``name``
    is the entry's own id: both are data and travel untranslated, which is what lets
    the refusal itself be said in either language.
    """
    if value not in _VALID_CATEGORIES:
        raise PolicyError(
            "err.policy.bad_category", section=section, name=name, value=value
        )
    return Category(value)


class Policy:
    """The algorithm database and scoring rules, loaded from JSON."""

    def __init__(self, data: Dict[str, Any], source: Optional[Path] = None) -> None:
        self.source: Path = source or default_policy_path()
        """The file this policy was read from (the bundled one for a policy built in memory)."""
        self._metadata: Dict[str, Any] = data.get("metadata", {})

        self._category_scores: Dict[str, Optional[int]] = {}
        for name, spec in data.get("categories", {}).items():
            self._category_scores[name] = spec.get("score")

        self._protocols = self._index(data.get("protocols", []), "id", "protocols")
        self._groups = self._index(data.get("groups", []), "name", "groups")
        self._signatures = self._index(data.get("signatures", []), "name", "signatures")

        self._cipher_tag_categories: Dict[str, Category] = {}
        for tag, value in data.get("cipher_tag_categories", {}).items():
            self._cipher_tag_categories[tag] = _category(
                value, "cipher_tag_categories", tag
            )

        scoring = data.get("scoring", {})
        self._class_weights: Dict[str, int] = {
            key: int(weight) for key, weight in scoring.get("class_weights", {}).items()
        }
        self._grades: List[Dict[str, Any]] = list(scoring.get("grades", []))
        if not self._grades:
            raise PolicyError("err.policy.no_grades")
        self._grade_caps: Dict[str, str] = dict(scoring.get("grade_caps", {}))
        self._grade_rank = {grade["grade"]: index for index, grade in enumerate(self._grades)}

        self._security_strength: Dict[str, Any] = dict(data.get("security_strength", {}))
        # A service whose strength nothing measured is "unknown", in the policy's language.
        unknown = (data.get("categories", {}).get("unknown") or {}).get("label") or "unknown"
        self._security_strength.setdefault("unknown_label", str(unknown))
        self._vulnerabilities: List[Dict[str, Any]] = list(data.get("vulnerabilities", []))
        for entry in self._vulnerabilities:
            try:
                Severity(entry["severity"])
            except ValueError as exc:
                raise PolicyError(
                    "err.policy.bad_severity", id=entry["id"], value=entry["severity"]
                ) from exc
            if entry.get("affects", "server") not in _AFFECTS:
                raise PolicyError("err.policy.bad_affects", id=entry["id"],
                                  value=entry.get("affects"), allowed=", ".join(_AFFECTS))
            _validate_detection(entry["detection"], entry["id"])

    @staticmethod
    def _index(entries: List[Dict[str, Any]], key: str, section: str) -> Dict[str, Classification]:
        table: Dict[str, Classification] = {}
        for entry in entries:
            table[entry[key]] = Classification(
                category=_category(entry["category"], section, entry[key]),
                note=entry.get("note", ""),
            )
        return table

    @classmethod
    def load(cls, path: Optional[Path] = None, language: str = DEFAULT_LANGUAGE) -> Policy:
        """Load the policy, optionally overlaying a language's translatable prose.

        ``language`` other than English loads ``data/i18n/algorithms.<language>.json``
        and merges its prose (category labels, security-strength level labels and
        descriptions, and each vulnerability's name/description/remediation, plus the
        metadata prose) onto the loaded data, keyed by the same ids. A missing, broken
        or partial overlay silently falls back to English; ids, enum codes and
        algorithm names are never translated.
        """
        location = path or find_policy_path()
        try:
            text = location.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise PolicyError("err.policy.cannot_read", location=location,
                              exc=file_reason(exc)) from exc
        try:
            data = load_json(text)
        except (ValueError, RecursionError) as exc:
            # ValueError: not JSON, or a number too long to read (R21-01)
            raise PolicyError("err.policy.not_json", location=location,
                              exc=file_reason(exc)) from exc
        if not isinstance(data, dict):
            # a list or a number is not a policy: said as such, not as the AttributeError
            # the first lookup in it would raise (R19-02)
            raise PolicyError("err.policy.not_json", location=location,
                              exc=TranslatableError("err.file.not_object"))
        try:
            _check_shape(data)
            overlay = _language_overlay(language)
            if overlay is not None:
                _apply_overlay_to_raw(data, overlay,
                                      bundled=location.resolve() == default_policy_path())
            return cls(data, source=location)
        except TranslatableError as exc:
            # a field of the wrong kind, or a value the policy cannot hold (a category that
            # does not exist, no grade scale): said in the words of an unreadable policy (R20)
            raise PolicyError("err.policy.cannot_read", location=location, exc=exc) from exc

    # -- classification -------------------------------------------------- #

    def classify_protocol(self, protocol_id: str) -> Classification:
        return self._protocols.get(protocol_id) or Classification(Category.UNKNOWN)

    def classify_group(self, name: str) -> Classification:
        return self._groups.get(name) or Classification(Category.UNKNOWN)

    def classify_signature(self, name: str) -> Classification:
        return self._signatures.get(name) or Classification(Category.UNKNOWN)

    def classify_cipher(self, name: str) -> Classification:
        tags = cipher_suite_tags(name)
        categories = [
            self._cipher_tag_categories[tag] for tag in tags if tag in self._cipher_tag_categories
        ]
        return Classification(worst_category(categories) or Category.UNKNOWN, tags)

    def classify_cipher_tag(self, tag: str) -> Classification:
        """The policy's opinion of one cipher-suite shape tag on its own.

        A tag is what :func:`~.tls.constants.cipher_suite_tags` reads off a suite name, and
        the policy scores a suite by the worst of its tags -- so a reader asking about
        ``rc4`` or ``cbc`` is asking about exactly this entry.
        """
        category = self._cipher_tag_categories.get(tag)
        return Classification(category or Category.UNKNOWN, [tag] if category else [])

    # -- what the policy names ------------------------------------------- #
    #
    # The classify_* calls answer "what do you think of this?" and say `unknown` for a name
    # they have never heard of, which cannot tell a bad classification from a typo. These
    # say which names the policy actually carries, for the callers that have to resolve an
    # identifier before judging it (``--explain``) rather than after.

    def protocol_ids(self) -> Tuple[str, ...]:
        """Every TLS/SSL version the policy classifies, best-known order (as written)."""
        return tuple(self._protocols)

    def group_names(self) -> Tuple[str, ...]:
        """Every key-exchange group the policy classifies."""
        return tuple(self._groups)

    def signature_names(self) -> Tuple[str, ...]:
        """Every signature algorithm the policy classifies."""
        return tuple(self._signatures)

    def cipher_tags(self) -> Tuple[str, ...]:
        """Every cipher-suite shape tag the policy gives a category to."""
        return tuple(self._cipher_tag_categories)

    # -- scoring --------------------------------------------------------- #

    def category_score(self, category: Category) -> Optional[int]:
        return self._category_scores.get(category.value)

    def class_weight(self, key: str) -> int:
        return self._class_weights.get(key, 0)

    def grade_for(self, score: int) -> str:
        return str(
            next(
                (grade["grade"] for grade in self._grades if score >= grade["min"]),
                self._grades[-1]["grade"],
            )
        )

    def grade_minimum(self, grade: str) -> int:
        """The lowest score the scale gives ``grade`` (0 for a grade it does not list)."""
        return next((int(entry["min"]) for entry in self._grades if entry["grade"] == grade), 0)

    def grade_caps(self) -> Dict[str, str]:
        return dict(self._grade_caps)

    @property
    def grade_ladder(self) -> List[str]:
        """The grades of the scale, best first, as the policy file lists them."""
        return [str(grade["grade"]) for grade in self._grades]

    def vulnerabilities(self) -> List[Dict[str, Any]]:
        return [dict(entry) for entry in self._vulnerabilities]

    def security_strength(self) -> Dict[str, Any]:
        return self._security_strength

    def worse_grade(self, first: str, second: str) -> str:
        """The lower of two grades, by their position in the scale."""
        if self._grade_rank.get(second, 0) > self._grade_rank.get(first, 0):
            return second
        return first

    @property
    def metadata(self) -> Dict[str, Any]:
        return dict(self._metadata)

    def identity(self) -> Dict[str, str]:
        """Which policy this is -- its name, its version and the file it was read from --
        for a report to say what it was judged by."""
        return {
            "name": str(self._metadata.get("name", "")),
            "version": str(self._metadata.get("version", "")),
            "source": str(self.source),
        }

    def describe(self, t: Optional[Translator] = None) -> List[str]:
        """A human-readable summary of what the loaded policy recognises (for ``--show-policy``).

        Counts and lists each class so an operator can confirm a ``--config`` override, or
        just see the criteria the grade rests on, without reading the JSON; then the search
        order, with the file in use marked. The labels are ``t``'s language (English when not
        given), and so are the categories (``tls1_3=recomendado`` in Spanish) and the classes;
        the identifiers are data and stay as the policy spells them.
        """
        tr = t or _EN

        def category(value: str) -> str:
            return tr(f"rep.cat.{value}")

        def klass(key: str) -> str:
            label = tr(f"rep.cls.{key}")
            return key if label == f"rep.cls.{key}" else label

        def table(key: str, entries: Dict[str, Classification]) -> str:
            body = ", ".join(f"{name}={category(c.category.value)}" for name, c in entries.items())
            return tr(key, n=len(entries), items=body or "-")

        name = f"{shown_name(str(self._metadata.get('name', 'algorithms')), self.source, tr)} " \
            f"{self._metadata.get('version', '')}"
        scores = ", ".join(
            f"{category(cat)}={'-' if score is None else score}"
            for cat, score in self._category_scores.items()
        )
        tags = {tag: Classification(category) for tag, category in
                self._cipher_tag_categories.items()}
        caps = ", ".join(f"{name_}->{grade}" for name_, grade in self._grade_caps.items())
        lines = [
            tr("pol.desc.name", name=name.strip()),
            tr("pol.desc.source", source=self.source),
            tr("pol.desc.categories", items=scores),
            tr("pol.desc.weights",
               items=", ".join(f"{klass(k)}={v}" for k, v in self._class_weights.items())),
            tr("pol.desc.grades", ladder=" > ".join(grade["grade"] for grade in self._grades)),
            table("pol.desc.protocols", self._protocols),
            table("pol.desc.groups", self._groups),
            table("pol.desc.signatures", self._signatures),
            table("pol.desc.cipher_tags", tags),
            tr("pol.desc.caps", n=len(self._grade_caps), items=caps or "-"),
            tr("pol.desc.vulnerabilities", n=len(self._vulnerabilities),
               items=", ".join(entry["id"] for entry in self._vulnerabilities) or "-"),
            "",
            tr("pol.desc.search_order"),
        ]
        for candidate in candidate_policy_paths():
            marker = "*" if candidate == self.source else " "
            missing = "" if candidate.is_file() else tr("pol.desc.missing")
            lines.append(f"  {marker} {candidate}{missing}")
        return lines


def shown_name(name: str, source: Any, t: Translator) -> str:
    """A policy's name as a person reads it: the bundled policy's followed by "(default)" in
    ``t``'s language. The mark is never in a file: an exported policy is named as it is, and
    a policy of one's own is never called the default (R23-mail-12)."""
    if str(source) == str(default_policy_path()):
        return f"{name} {t('pol.default_label')}"
    return name


# --------------------------------------------------------------------------- #
# Language overlay (data-level i18n)
# --------------------------------------------------------------------------- #


def _language_overlay(language: str) -> Optional[Dict[str, Any]]:
    """The prose overlay for ``language`` (Spanish etc.), or None for English.

    Lives beside the bundled policy at ``data/i18n/algorithms.<language>.json`` and
    is keyed by stable identifiers (category key, level id, vulnerability id). It is
    defensive: a missing file, an unreadable one, invalid JSON or a non-object all
    return None so English stays the fallback, and a partial overlay is valid.
    """
    if language == DEFAULT_LANGUAGE:
        return None
    path = default_policy_path().parent / "i18n" / f"algorithms.{language}.json"
    if not path.is_file():
        return None
    try:
        with path.open(encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _overlay_fields(entry: Dict[str, Any], translation: Any, fields: Sequence[str]) -> None:
    """Copy each present, non-empty translated field onto ``entry`` in place."""
    if isinstance(translation, dict):
        for name in fields:
            if translation.get(name):
                entry[name] = translation[name]


def _overlay_by_id(entries: Any, translations: Any, fields: Sequence[str]) -> None:
    """Overlay a list of id-keyed dicts (e.g. vulnerabilities) by matching ``id``."""
    if not isinstance(entries, list) or not isinstance(translations, dict):
        return
    for entry in entries:
        if isinstance(entry, dict):
            _overlay_fields(entry, translations.get(entry.get("id")), fields)


def _apply_overlay_to_raw(raw: Dict[str, Any], overlay: Dict[str, Any],
                          bundled: bool = True) -> None:
    """Swap the translatable prose in the raw policy for the overlay's, in place.

    Only human prose is touched; keys, ids, enum codes and algorithm names stay as
    written. Anything the overlay omits keeps its English text.
    """
    categories = overlay.get("categories") or {}
    for key, value in (raw.get("categories") or {}).items():
        if isinstance(value, dict):
            _overlay_fields(value, categories.get(key), ("label",))

    levels = overlay.get("security_strength_levels") or {}
    for level in (raw.get("security_strength") or {}).get("levels") or []:
        if isinstance(level, dict):
            _overlay_fields(level, levels.get(level.get("id")), ("label", "description"))

    # The per-algorithm note is prose too, and it reaches the reader: --notes prints it
    # beside the version or the signature it judges, so an untranslated one put an English
    # sentence in the middle of a Spanish report. Protocols are keyed by id, signatures and
    # groups by their algorithm name, which is itself never translated.
    notes = overlay.get("notes") or {}
    for section, identifier in (("protocols", "id"), ("groups", "name"), ("signatures", "name")):
        for entry in raw.get(section) or []:
            if isinstance(entry, dict):
                _overlay_fields(entry, (notes.get(section) or {}).get(entry.get(identifier)),
                                ("note",))

    _overlay_by_id(
        raw.get("vulnerabilities"),
        overlay.get("vulnerabilities"),
        ("name", "description", "remediation"),
    )

    # The overlay's name and description are the bundled policy's: an own policy keeps the
    # name its author gave it, in every language (R22-mail-05).
    metadata = overlay.get("metadata")
    if bundled and isinstance(metadata, dict) and isinstance(raw.get("metadata"), dict):
        _overlay_fields(raw["metadata"], metadata, ("name", "description"))
