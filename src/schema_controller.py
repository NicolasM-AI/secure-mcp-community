"""
Input Schema Controller (`schema_controller.py`).

Enforces strict, configurable type and value controls on inputs passed to `call_api`
and `call_from_config` (`call_api_from_config`) based on schemas declared in the tool
definitions JSON file (`data.input` and/or `schema_control`), refusing calls with
improper inputs before any upstream API request is executed.

Supported controls:
1. Types (`type`):
   - `text` (`string`, `str`)
   - `list` (`array`)
   - `object` (`dict`, `map`, `record`)
   - `int` (`integer`, `long` — strictly excludes booleans)
   - `real` (`real_numbers`, `real_number`, `float`, `double`, `decimal`, `number` —
     finite numbers, strictly excluding booleans, NaN, and Infinity)
   - `boolean` (`bool`)
2. Number value controls (`int` & `real`):
   - `in_range`, `outside_range`, `above`, `below`, `equal`, `in_list`, `not_in_list`
3. Text & datetime value controls (`text` / `datetime`):
   - `strictly_equal`, `length_min`, `length_max`, `regex`,
     `text_distance` (`distance` and `distance_value`),
     `is_email`, `is_iban` (ISO 13616 + MOD-97), `is_phone_number`,
     `datetime` / `datetime_format` / `format` (`"Y-m-d"` or `"Y-m-d\\TH:i:sP"`),
     `in_list`, `not_in_list`
4. List controls (`list`):
   - `list_length`, `list_element_types` (single type, union of types, or nested schema),
     `in_list`, `not_in_list`
5. Object controls (`object`):
   - `expected_keys` (list of key names or dict of per-key schemas),
   - `elem_type` (value type or nested schema for object elements),
   - `behaviour` / `behavior` (`strict`, `allow_extra`, `forbid_extra` / `subset`, `partial`)
6. Optionality:
   - Configurable globally (`SchemaController(enabled=...)`), per tool in JSON
     (`"schema_control": {"enabled": false}`), or per call (`schema_control=False`).
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import date
from enum import Enum
import logging
import math
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union
from urllib.parse import unquote, urlparse

logger = logging.getLogger("secure-mcp.schema_controller")

URL_PLACEHOLDER_RE = re.compile(r"\{+([a-zA-Z0-9_.\-]+)\}+")


# ---------------------------------------------------------------------------
# Canonical Enums & Type Aliases
# ---------------------------------------------------------------------------


class SchemaType(str, Enum):
    """Supported data types in tool input schema definitions."""

    TEXT = "text"
    DATETIME = "datetime"
    LIST = "list"
    OBJECT = "object"
    INT = "int"
    REAL = "real"
    BOOLEAN = "boolean"
    ANY = "any"


TYPE_ALIASES: Dict[str, SchemaType] = {
    "text": SchemaType.TEXT,
    "string": SchemaType.TEXT,
    "str": SchemaType.TEXT,
    "datetime": SchemaType.DATETIME,
    "date_time": SchemaType.DATETIME,
    "date": SchemaType.DATETIME,
    "list": SchemaType.LIST,
    "array": SchemaType.LIST,
    "sequence": SchemaType.LIST,
    "object": SchemaType.OBJECT,
    "dict": SchemaType.OBJECT,
    "dictionary": SchemaType.OBJECT,
    "map": SchemaType.OBJECT,
    "record": SchemaType.OBJECT,
    "int": SchemaType.INT,
    "integer": SchemaType.INT,
    "long": SchemaType.INT,
    "real": SchemaType.REAL,
    "real_number": SchemaType.REAL,
    "real_numbers": SchemaType.REAL,
    "real number": SchemaType.REAL,
    "real numbers": SchemaType.REAL,
    "float": SchemaType.REAL,
    "double": SchemaType.REAL,
    "decimal": SchemaType.REAL,
    "number": SchemaType.REAL,
    "boolean": SchemaType.BOOLEAN,
    "bool": SchemaType.BOOLEAN,
    "any": SchemaType.ANY,
    "*": SchemaType.ANY,
}


class ObjectBehaviour(str, Enum):
    """Controls how expected keys and extra keys are enforced on `object` inputs."""

    STRICT = "strict"            # All expected_keys required + no extra keys allowed
    ALLOW_EXTRA = "allow_extra"  # All expected_keys required + extra keys allowed
    FORBID_EXTRA = "forbid_extra"  # Expected keys optional (unless required) + no extra keys allowed
    PARTIAL = "partial"          # Expected keys optional + extra keys allowed


OBJECT_BEHAVIOUR_ALIASES: Dict[str, ObjectBehaviour] = {
    "strict": ObjectBehaviour.STRICT,
    "exact": ObjectBehaviour.STRICT,
    "allow_extra": ObjectBehaviour.ALLOW_EXTRA,
    "open": ObjectBehaviour.ALLOW_EXTRA,
    "flexible": ObjectBehaviour.ALLOW_EXTRA,
    "require_expected": ObjectBehaviour.ALLOW_EXTRA,
    "forbid_extra": ObjectBehaviour.FORBID_EXTRA,
    "no_extra": ObjectBehaviour.FORBID_EXTRA,
    "no_extra_keys": ObjectBehaviour.FORBID_EXTRA,
    "closed": ObjectBehaviour.FORBID_EXTRA,
    "subset": ObjectBehaviour.FORBID_EXTRA,
    "optional_expected": ObjectBehaviour.FORBID_EXTRA,
    "partial": ObjectBehaviour.PARTIAL,
    "optional": ObjectBehaviour.PARTIAL,
}


class TextDistanceMetric(str, Enum):
    """Supported string distance metrics for `text_distance` validation."""

    LEVENSHTEIN = "levenshtein"
    DAMERAU_LEVENSHTEIN = "damerau_levenshtein"
    HAMMING = "hamming"
    NORMALIZED_LEVENSHTEIN = "normalized_levenshtein"
    JARO_WINKLER = "jaro_winkler"


DISTANCE_METRIC_ALIASES: Dict[str, TextDistanceMetric] = {
    "levenshtein": TextDistanceMetric.LEVENSHTEIN,
    "edit": TextDistanceMetric.LEVENSHTEIN,
    "edit_distance": TextDistanceMetric.LEVENSHTEIN,
    "damerau": TextDistanceMetric.DAMERAU_LEVENSHTEIN,
    "damerau_levenshtein": TextDistanceMetric.DAMERAU_LEVENSHTEIN,
    "damerau-levenshtein": TextDistanceMetric.DAMERAU_LEVENSHTEIN,
    "hamming": TextDistanceMetric.HAMMING,
    "normalized_levenshtein": TextDistanceMetric.NORMALIZED_LEVENSHTEIN,
    "normalized": TextDistanceMetric.NORMALIZED_LEVENSHTEIN,
    "jaro_winkler": TextDistanceMetric.JARO_WINKLER,
    "jaro-winkler": TextDistanceMetric.JARO_WINKLER,
    "jaro": TextDistanceMetric.JARO_WINKLER,
}


class DateTimeFormat(str, Enum):
    """Supported datetime formats (`"Y-m-d"` and `"Y-m-d\\TH:i:sP"`)."""

    DATE_YMD = "Y-m-d"
    DATETIME_ATOM = r"Y-m-d\TH:i:sP"


DATETIME_FORMAT_ALIASES: Dict[str, DateTimeFormat] = {
    "Y-m-d": DateTimeFormat.DATE_YMD,
    "y-m-d": DateTimeFormat.DATE_YMD,
    "%Y-%m-%d": DateTimeFormat.DATE_YMD,
    "YYYY-MM-DD": DateTimeFormat.DATE_YMD,
    "yyyy-mm-dd": DateTimeFormat.DATE_YMD,
    r"Y-m-d\TH:i:sP": DateTimeFormat.DATETIME_ATOM,
    "Y-m-dTH:i:sP": DateTimeFormat.DATETIME_ATOM,
    r"y-m-d\th:i:sp": DateTimeFormat.DATETIME_ATOM,
    "y-m-dth:i:sp": DateTimeFormat.DATETIME_ATOM,
    "%Y-%m-%dT%H:%M:%S%:z": DateTimeFormat.DATETIME_ATOM,
}


def normalize_datetime_formats(raw: Any) -> List[DateTimeFormat]:
    """
    Normalizes a datetime format selector into one or both canonical `DateTimeFormat` values:
    - `"Y-m-d"` -> `[DateTimeFormat.DATE_YMD]`
    - `"Y-m-d\\TH:i:sP"` -> `[DateTimeFormat.DATETIME_ATOM]`
    - `True`, `"any"`, `"either"`, `"both"`, or `["Y-m-d", "Y-m-d\\TH:i:sP"]` -> both formats.
    """
    if isinstance(raw, DateTimeFormat):
        return [raw]
    if raw is True:
        return [DateTimeFormat.DATE_YMD, DateTimeFormat.DATETIME_ATOM]
    if isinstance(raw, str):
        stripped = raw.strip()
        if stripped.lower() in ("any", "either", "both", "datetime"):
            return [DateTimeFormat.DATE_YMD, DateTimeFormat.DATETIME_ATOM]
        if stripped in DATETIME_FORMAT_ALIASES:
            return [DATETIME_FORMAT_ALIASES[stripped]]
        if stripped.lower() in DATETIME_FORMAT_ALIASES:
            return [DATETIME_FORMAT_ALIASES[stripped.lower()]]
        raise ValueError(
            f"Unsupported datetime format '{raw}'. Expected 'Y-m-d' or 'Y-m-d\\TH:i:sP'."
        )
    if isinstance(raw, (list, tuple)) and raw:
        resolved: List[DateTimeFormat] = []
        for item in raw:
            for fmt in normalize_datetime_formats(item):
                if fmt not in resolved:
                    resolved.append(fmt)
        return resolved
    raise ValueError(
        f"Unsupported datetime format specification {raw!r}. Expected 'Y-m-d', 'Y-m-d\\TH:i:sP', or a list of them."
    )


def normalize_schema_type(raw: Any) -> SchemaType:
    """Normalizes a type string or `SchemaType` into canonical `SchemaType`."""
    if isinstance(raw, SchemaType):
        return raw
    key = str(raw or "").strip().lower().replace("-", "_")
    if key in TYPE_ALIASES:
        return TYPE_ALIASES[key]
    key_spaces = str(raw or "").strip().lower()
    if key_spaces in TYPE_ALIASES:
        return TYPE_ALIASES[key_spaces]
    raise ValueError(
        f"Unsupported schema type '{raw}'. Expected one of "
        f"{[t.value for t in SchemaType]}."
    )


def normalize_object_behaviour(
    raw: Any,
    *,
    default: ObjectBehaviour = ObjectBehaviour.ALLOW_EXTRA,
) -> ObjectBehaviour:
    if raw is None:
        return default
    if isinstance(raw, ObjectBehaviour):
        return raw
    key = str(raw).strip().lower().replace("-", "_").replace(" ", "_")
    if key in OBJECT_BEHAVIOUR_ALIASES:
        return OBJECT_BEHAVIOUR_ALIASES[key]
    raise ValueError(
        f"Unsupported object behaviour '{raw}'. Expected one of "
        f"{[b.value for b in ObjectBehaviour]}."
    )


# ---------------------------------------------------------------------------
# Format & Distance Validators (Email, IBAN ISO 13616 MOD-97, Phone, Edit Distance)
# ---------------------------------------------------------------------------

_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
_PHONE_RE = re.compile(r"^\+?[0-9][0-9\s().\-]{5,24}[0-9]$")
_IBAN_BASIC_RE = re.compile(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$")
_DATETIME_YMD_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_DATETIME_ATOM_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d[+-](?:[01]\d|2[0-3]):[0-5]\d$"
)

# ISO 13616 IBAN lengths by ISO-3166 alpha-2 country code
_IBAN_COUNTRY_LENGTHS: Dict[str, int] = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16,
    "BG": 22, "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28,
    "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24,
    "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18,
    "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23,
    "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32,
    "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22,
    "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24,
    "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24,
    "SC": 31, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25, "SV": 28,
    "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}


def is_valid_email(value: str) -> bool:
    """Validates email syntax."""
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped or ".." in stripped:
        return False
    return bool(_EMAIL_RE.fullmatch(stripped))


def is_valid_iban(value: str) -> bool:
    """Validates an IBAN using ISO 13616 structure, country length, and MOD-97 checksum."""
    if not isinstance(value, str):
        return False
    compact = re.sub(r"\s+", "", value).upper()
    if not _IBAN_BASIC_RE.fullmatch(compact):
        return False
    country = compact[:2]
    expected_len = _IBAN_COUNTRY_LENGTHS.get(country)
    if expected_len is not None and len(compact) != expected_len:
        return False
    rearranged = compact[4:] + compact[:4]
    numeric_chars = "".join(
        str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged
    )
    return int(numeric_chars) % 97 == 1


def is_valid_phone_number(
    value: str,
    *,
    min_digits: int = 7,
    max_digits: int = 15,
) -> bool:
    """Validates an E.164 or formatted international/local phone number."""
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not _PHONE_RE.fullmatch(cleaned):
        return False
    digits = re.sub(r"\D", "", cleaned)
    return min_digits <= len(digits) <= max_digits


def is_valid_datetime(
    value: str,
    formats: Optional[Iterable[Union[str, DateTimeFormat]]] = None,
) -> bool:
    """
    Validates a date/datetime string against `"Y-m-d"` (`YYYY-MM-DD`) and/or
    `"Y-m-d\\TH:i:sP"` (`YYYY-MM-DDTHH:MM:SS+HH:MM` / `-HH:MM`), enforcing real
    calendar dates (including leap years).
    """
    if not isinstance(value, str) or not value:
        return False

    target_formats = (
        normalize_datetime_formats(list(formats))
        if formats is not None
        else [DateTimeFormat.DATE_YMD, DateTimeFormat.DATETIME_ATOM]
    )

    for fmt in target_formats:
        if fmt == DateTimeFormat.DATE_YMD:
            m = _DATETIME_YMD_RE.fullmatch(value)
            if m:
                year_i, month_i, day_i = int(m.group(1)), int(m.group(2)), int(m.group(3))
                if year_i >= 1:
                    try:
                        date(year_i, month_i, day_i)
                        return True
                    except ValueError:
                        pass
        elif fmt == DateTimeFormat.DATETIME_ATOM:
            m = _DATETIME_ATOM_RE.fullmatch(value)
            if m:
                year_i, month_i, day_i = int(m.group(1)), int(m.group(2)), int(m.group(3))
                if year_i >= 1:
                    try:
                        date(year_i, month_i, day_i)
                        return True
                    except ValueError:
                        pass
    return False


def _levenshtein_distance(s1: str, s2: str) -> int:
    if s1 == s2:
        return 0
    if not s1:
        return len(s2)
    if not s2:
        return len(s1)
    if len(s1) < len(s2):
        s1, s2 = s2, s1
    prev = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1, start=1):
        curr = [i]
        for j, c2 in enumerate(s2, start=1):
            ins = curr[j - 1] + 1
            delete = prev[j] + 1
            sub = prev[j - 1] + (0 if c1 == c2 else 1)
            curr.append(min(ins, delete, sub))
        prev = curr
    return prev[-1]


def _damerau_levenshtein_distance(s1: str, s2: str) -> int:
    len1, len2 = len(s1), len(s2)
    d = [[0] * (len2 + 1) for _ in range(len1 + 1)]
    for i in range(len1 + 1):
        d[i][0] = i
    for j in range(len2 + 1):
        d[0][j] = j
    for i in range(1, len1 + 1):
        for j in range(1, len2 + 1):
            cost = 0 if s1[i - 1] == s2[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,
                d[i][j - 1] + 1,
                d[i - 1][j - 1] + cost,
            )
            if (
                i > 1
                and j > 1
                and s1[i - 1] == s2[j - 2]
                and s1[i - 2] == s2[j - 1]
            ):
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len1][len2]


def _jaro_winkler_distance(s1: str, s2: str) -> float:
    if s1 == s2:
        return 0.0
    len1, len2 = len(s1), len(s2)
    if len1 == 0 or len2 == 0:
        return 1.0
    match_dist = max(len1, len2) // 2 - 1
    if match_dist < 0:
        match_dist = 0
    s1_matches = [False] * len1
    s2_matches = [False] * len2
    matches = 0
    transpositions = 0

    for i in range(len1):
        start = max(0, i - match_dist)
        end = min(i + match_dist + 1, len2)
        for j in range(start, end):
            if s2_matches[j] or s1[i] != s2[j]:
                continue
            s1_matches[i] = True
            s2_matches[j] = True
            matches += 1
            break

    if matches == 0:
        return 1.0

    k = 0
    for i in range(len1):
        if not s1_matches[i]:
            continue
        while not s2_matches[k]:
            k += 1
        if s1[i] != s2[k]:
            transpositions += 1
        k += 1

    jaro = (
        (matches / len1)
        + (matches / len2)
        + ((matches - transpositions / 2) / matches)
    ) / 3.0

    prefix = 0
    for ch1, ch2 in zip(s1[:4], s2[:4]):
        if ch1 == ch2:
            prefix += 1
        else:
            break
    jw_sim = jaro + prefix * 0.1 * (1.0 - jaro)
    return max(0.0, 1.0 - jw_sim)


def compute_text_distance(
    text: str,
    target: str,
    metric: Union[str, TextDistanceMetric] = TextDistanceMetric.LEVENSHTEIN,
) -> float:
    """Computes the string distance between `text` and `target` under `metric`."""
    if isinstance(metric, TextDistanceMetric):
        m = metric
    else:
        key = str(metric).strip().lower()
        if key not in DISTANCE_METRIC_ALIASES:
            raise ValueError(
                f"Unsupported text_distance metric '{metric}'. "
                f"Expected one of {[e.value for e in TextDistanceMetric]}."
            )
        m = DISTANCE_METRIC_ALIASES[key]

    if m == TextDistanceMetric.LEVENSHTEIN:
        return float(_levenshtein_distance(text, target))
    if m == TextDistanceMetric.DAMERAU_LEVENSHTEIN:
        return float(_damerau_levenshtein_distance(text, target))
    if m == TextDistanceMetric.HAMMING:
        shared = sum(1 for c1, c2 in zip(text, target) if c1 != c2)
        return float(shared + abs(len(text) - len(target)))
    if m == TextDistanceMetric.NORMALIZED_LEVENSHTEIN:
        denom = max(len(text), len(target))
        return 0.0 if denom == 0 else _levenshtein_distance(text, target) / denom
    if m == TextDistanceMetric.JARO_WINKLER:
        return _jaro_winkler_distance(text, target)
    raise ValueError(f"Unhandled metric: {m}")


def _strict_equals(a: Any, b: Any) -> bool:
    """Type-safe equality ensuring `bool` never matches `int`/`float` (`True != 1`)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    return type(a) is type(b) and a == b


def _value_in_list(val: Any, items: Iterable[Any]) -> bool:
    return any(_strict_equals(val, candidate) for candidate in items)


def _check_single_type(val: Any, schema_type: SchemaType) -> bool:
    """Checks whether `val` conforms to `schema_type` (rejecting bool for int/real)."""
    if schema_type == SchemaType.ANY:
        return True
    if schema_type == SchemaType.TEXT:
        return isinstance(val, str)
    if schema_type == SchemaType.DATETIME:
        return isinstance(val, str) and is_valid_datetime(val)
    if schema_type == SchemaType.LIST:
        return isinstance(val, list)
    if schema_type == SchemaType.OBJECT:
        return isinstance(val, dict)
    if schema_type == SchemaType.INT:
        return isinstance(val, int) and not isinstance(val, bool)
    if schema_type == SchemaType.REAL:
        return (
            isinstance(val, (int, float))
            and not isinstance(val, bool)
            and math.isfinite(float(val))
        )
    if schema_type == SchemaType.BOOLEAN:
        return isinstance(val, bool)
    return False


# ---------------------------------------------------------------------------
# Validation Violation & Result Models
# ---------------------------------------------------------------------------


@dataclass
class SchemaValidationViolation:
    """Represents a single type or value constraint violation on an input field."""

    field: str
    rule: str
    message: str
    received_type: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "field": self.field,
            "rule": self.rule,
            "message": self.message,
            "received_type": self.received_type,
        }


@dataclass
class SchemaValidationResult:
    """Outcome of validating tool call inputs via `SchemaController`."""

    valid: bool
    tool_name: Optional[str] = None
    violations: List[SchemaValidationViolation] = field(default_factory=list)
    skipped: bool = False

    def to_error_response(self) -> Dict[str, Any]:
        summary = "; ".join(f"[{v.field}] {v.message}" for v in self.violations)
        prefix = (
            f"Input schema validation failed for tool '{self.tool_name}': "
            if self.tool_name
            else "Input schema validation failed: "
        )
        return {
            "status_code": 400,
            "http_code": 400,
            "error": prefix + summary,
            "error_code": "schema_validation_failed",
            "tool_name": self.tool_name,
            "violations": [v.to_dict() for v in self.violations],
            "data": None,
            "result": None,
            "headers": {},
            "success": False,
        }


# ---------------------------------------------------------------------------
# FieldSchemaRule & ToolSchemaPolicy
# ---------------------------------------------------------------------------


def _parse_range_bounds(
    raw: Any,
    rule_name: str,
) -> Tuple[float, float, bool, bool]:
    """
    Parses `[min_val, max_val]` or `{"min": ..., "max": ..., "inclusive": ...}`
    into `(low, high, inclusive_min, inclusive_max)`.
    """
    if isinstance(raw, (list, tuple)) and len(raw) == 2:
        low, high = float(raw[0]), float(raw[1])
        inc_min, inc_max = True, True
    elif isinstance(raw, dict) and "min" in raw and "max" in raw:
        low, high = float(raw["min"]), float(raw["max"])
        inc_default = bool(raw.get("inclusive", True))
        inc_min = bool(raw.get("inclusive_min", inc_default))
        inc_max = bool(raw.get("inclusive_max", inc_default))
    else:
        raise ValueError(
            f"'{rule_name}' must be a [min, max] list or {{'min': ..., 'max': ...}} dict, got {raw!r}."
        )
    if low > high:
        raise ValueError(f"'{rule_name}' min ({low}) cannot exceed max ({high}).")
    return low, high, inc_min, inc_max


@dataclass
class TextDistanceRule:
    """Normalized configuration for `text_distance (distance and distance_value)`."""

    metric: TextDistanceMetric
    threshold: float
    targets: List[str]
    mode: str = "max"  # "max" (dist <= threshold) | "min" (dist >= threshold) | "equal"

    @classmethod
    def from_raw(cls, raw: Any) -> "TextDistanceRule":
        if isinstance(raw, cls):
            return copy.deepcopy(raw)
        if not isinstance(raw, dict):
            raise ValueError(
                f"'text_distance' must be an object specifying 'distance' and 'distance_value', got {raw!r}."
            )
        norm = {str(k).strip().lower().replace("-", "_"): v for k, v in raw.items()}

        dist_field = norm.get("distance")
        dist_val_field = norm.get("distance_value")
        explicit_metric = norm.get("metric") or norm.get("algorithm")
        explicit_target = (
            norm.get("target")
            or norm.get("targets")
            or norm.get("reference")
            or norm.get("expected")
            or norm.get("value")
        )
        explicit_max = norm.get("max_distance") if "max_distance" in norm else norm.get("threshold")

        # Support both conventions seamlessly:
        # Convention 1: {"distance": "levenshtein", "distance_value": 2, "target": "transfer"}
        # Convention 2: {"distance": 2, "distance_value": "transfer", "metric": "levenshtein"}
        if isinstance(dist_field, str) and dist_field.strip().lower() in DISTANCE_METRIC_ALIASES:
            metric = DISTANCE_METRIC_ALIASES[dist_field.strip().lower()]
            raw_thresh = dist_val_field if dist_val_field is not None else explicit_max
            raw_targets = explicit_target
        elif isinstance(dist_field, (int, float)) and not isinstance(dist_field, bool):
            metric = (
                DISTANCE_METRIC_ALIASES[str(explicit_metric).strip().lower()]
                if explicit_metric
                else TextDistanceMetric.LEVENSHTEIN
            )
            raw_thresh = dist_field
            raw_targets = dist_val_field if dist_val_field is not None else explicit_target
        else:
            metric = (
                DISTANCE_METRIC_ALIASES[str(explicit_metric).strip().lower()]
                if explicit_metric
                else TextDistanceMetric.LEVENSHTEIN
            )
            raw_thresh = dist_val_field if dist_val_field is not None else explicit_max
            raw_targets = explicit_target

        if raw_thresh is None or isinstance(raw_thresh, bool) or not isinstance(raw_thresh, (int, float)):
            raise ValueError(
                f"'text_distance' requires a numeric threshold ('distance' or 'distance_value'): {raw!r}"
            )
        if raw_targets is None:
            raise ValueError(
                f"'text_distance' requires a reference string ('distance_value' or 'target'): {raw!r}"
            )
        if isinstance(raw_targets, str):
            targets = [raw_targets]
        elif isinstance(raw_targets, (list, tuple)) and raw_targets and all(
            isinstance(t, str) for t in raw_targets
        ):
            targets = list(raw_targets)
        else:
            raise ValueError(
                f"'text_distance' reference target must be a string or list of strings: {raw!r}"
            )

        mode = str(norm.get("mode", "max")).strip().lower()
        if mode not in ("max", "min", "equal"):
            raise ValueError(f"Invalid text_distance mode '{mode}'. Expected 'max', 'min', or 'equal'.")

        return cls(
            metric=metric,
            threshold=float(raw_thresh),
            targets=targets,
            mode=mode,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "distance": self.metric.value,
            "distance_value": self.threshold,
            "target": self.targets[0] if len(self.targets) == 1 else list(self.targets),
            "mode": self.mode,
        }


@dataclass
class FieldSchemaRule:
    """Declarative type & value validation rules for a single field (or nested element)."""

    allowed_types: List[SchemaType] = field(default_factory=lambda: [SchemaType.ANY])
    required: bool = False
    nullable: bool = False

    # Generic / shared membership & equality controls
    equal_Set: bool = False
    equal_value: Any = None
    strictly_equal_set: bool = False
    strictly_equal_value: Optional[str] = None
    in_list: Optional[List[Any]] = None
    not_in_list: Optional[List[Any]] = None

    # Number controls (`int`, `real`)
    in_range: Optional[Tuple[float, float, bool, bool]] = None
    outside_range: Optional[Tuple[float, float, bool, bool]] = None
    above: Optional[float] = None
    above_or_equal: Optional[float] = None
    below: Optional[float] = None
    below_or_equal: Optional[float] = None

    # Text controls (`text`)
    length_min: Optional[int] = None
    length_max: Optional[int] = None
    regex: Optional[str] = None
    regex_fullmatch: bool = True
    text_distance: Optional[TextDistanceRule] = None
    is_email: bool = False
    is_iban: bool = False
    is_phone_number: bool = False
    datetime_formats: Optional[List[DateTimeFormat]] = None

    # List controls (`list`)
    list_length_exact: Optional[int] = None
    list_length_min: Optional[int] = None
    list_length_max: Optional[int] = None
    list_element_rule: Optional["FieldSchemaRule"] = None

    # Object controls (`object`)
    expected_keys: Optional[List[str]] = None
    key_schemas: Dict[str, "FieldSchemaRule"] = field(default_factory=dict)
    required_keys: List[str] = field(default_factory=list)
    object_elem_rule: Optional["FieldSchemaRule"] = None
    object_behaviour: ObjectBehaviour = ObjectBehaviour.ALLOW_EXTRA

    @classmethod
    def from_raw(cls, raw: Any, *, default_required: bool = False) -> "FieldSchemaRule":
        if isinstance(raw, cls):
            return copy.deepcopy(raw)
        if isinstance(raw, str):
            stripped_raw = raw.strip()
            if stripped_raw in DATETIME_FORMAT_ALIASES or stripped_raw.lower() in DATETIME_FORMAT_ALIASES:
                return cls(
                    allowed_types=[SchemaType.DATETIME],
                    required=default_required,
                    datetime_formats=normalize_datetime_formats(stripped_raw),
                )
            norm_st = normalize_schema_type(raw)
            return cls(
                allowed_types=[norm_st],
                required=default_required,
                datetime_formats=(
                    [DateTimeFormat.DATE_YMD, DateTimeFormat.DATETIME_ATOM]
                    if norm_st == SchemaType.DATETIME
                    else None
                ),
            )
        if isinstance(raw, list):
            # Union of type names, e.g. `["int", "text"]` or `["int", "datetime"]`
            parsed_types = [normalize_schema_type(item) for item in raw]
            return cls(
                allowed_types=parsed_types,
                required=default_required,
                datetime_formats=(
                    [DateTimeFormat.DATE_YMD, DateTimeFormat.DATETIME_ATOM]
                    if (SchemaType.DATETIME in parsed_types and SchemaType.TEXT not in parsed_types)
                    else None
                ),
            )
        if not isinstance(raw, dict):
            raise ValueError(f"Unsupported field schema definition: {raw!r}")

        norm = {
            str(k).strip().lower().replace("-", "_").replace(" ", "_"): v
            for k, v in raw.items()
        }

        # 1. Type(s)
        raw_type = norm.get("type") or norm.get("types")
        explicit_dt_from_type: Optional[List[DateTimeFormat]] = None
        if raw_type is None:
            allowed_types = [SchemaType.ANY]
        elif isinstance(raw_type, list):
            allowed_types = []
            for t in raw_type:
                if isinstance(t, str) and (t.strip() in DATETIME_FORMAT_ALIASES or t.strip().lower() in DATETIME_FORMAT_ALIASES):
                    if SchemaType.DATETIME not in allowed_types:
                        allowed_types.append(SchemaType.DATETIME)
                    explicit_dt_from_type = (explicit_dt_from_type or []) + [
                        f for f in normalize_datetime_formats(t) if f not in (explicit_dt_from_type or [])
                    ]
                else:
                    allowed_types.append(normalize_schema_type(t))
        elif isinstance(raw_type, str) and (
            raw_type.strip() in DATETIME_FORMAT_ALIASES
            or raw_type.strip().lower() in DATETIME_FORMAT_ALIASES
        ):
            allowed_types = [SchemaType.DATETIME]
            explicit_dt_from_type = normalize_datetime_formats(raw_type)
        else:
            allowed_types = [normalize_schema_type(raw_type)]

        rule = cls(
            allowed_types=allowed_types,
            required=bool(norm.get("required", default_required)),
            nullable=bool(norm.get("nullable", False)),
        )

        # 2. Equality & list membership
        if "strictly_equal" in norm:
            if not isinstance(norm["strictly_equal"], str):
                raise ValueError("'strictly_equal' must be a text string.")
            rule.strictly_equal_set = True
            rule.strictly_equal_value = norm["strictly_equal"]
        for eq_alias in ("equal", "equals", "eq", "const", "exact"):
            if eq_alias in norm:
                val_eq = norm[eq_alias]
                if SchemaType.TEXT in allowed_types and isinstance(val_eq, str) and not rule.strictly_equal_set:
                    rule.strictly_equal_set = True
                    rule.strictly_equal_value = val_eq
                else:
                    rule.equal_Set = True
                    rule.equal_value = val_eq
                break

        for in_alias in ("in_list", "enum", "allowed_values"):
            if in_alias in norm and norm[in_alias] is not None:
                if not isinstance(norm[in_alias], (list, tuple)):
                    raise ValueError(f"'{in_alias}' must be a list.")
                rule.in_list = list(norm[in_alias])
                break

        for nin_alias in ("not_in_list", "not_in", "excluded_values"):
            if nin_alias in norm and norm[nin_alias] is not None:
                if not isinstance(norm[nin_alias], (list, tuple)):
                    raise ValueError(f"'{nin_alias}' must be a list.")
                rule.not_in_list = list(norm[nin_alias])
                break

        # 3. Numeric range & threshold controls
        if norm.get("in_range") is not None:
            rule.in_range = _parse_range_bounds(norm["in_range"], "in_range")
        if norm.get("outside_range") is not None:
            rule.outside_range = _parse_range_bounds(norm["outside_range"], "outside_range")

        for ab_key in ("above", "gt", "greater_than"):
            if norm.get(ab_key) is not None:
                rule.above = float(norm[ab_key])
                break
        for gte_key in ("above_or_equal", "gte", "minimum"):
            if norm.get(gte_key) is not None:
                rule.above_or_equal = float(norm[gte_key])
                break
        for bl_key in ("below", "lt", "less_than"):
            if norm.get(bl_key) is not None:
                rule.below = float(norm[bl_key])
                break
        for lte_key in ("below_or_equal", "lte", "maximum"):
            if norm.get(lte_key) is not None:
                rule.below_or_equal = float(norm[lte_key])
                break

        # 4. Text length, regex, text_distance, and semantic format controls
        is_list_only = allowed_types == [SchemaType.LIST]
        for lmin_key in ("length_min", "min_length"):
            if norm.get(lmin_key) is not None:
                if is_list_only:
                    rule.list_length_min = int(norm[lmin_key])
                else:
                    rule.length_min = int(norm[lmin_key])
                break
        for lmax_key in ("length_max", "max_length"):
            if norm.get(lmax_key) is not None:
                if is_list_only:
                    rule.list_length_max = int(norm[lmax_key])
                else:
                    rule.length_max = int(norm[lmax_key])
                break

        raw_regex = norm.get("regex") if "regex" in norm else norm.get("pattern")
        if raw_regex is not None:
            pat_str = str(raw_regex)
            try:
                re.compile(pat_str)
            except re.error as exc:
                raise ValueError(f"Invalid regex '{pat_str}': {exc}") from exc
            rule.regex = pat_str
            rule.regex_fullmatch = bool(norm.get("regex_fullmatch", True))

        if norm.get("text_distance") is not None:
            rule.text_distance = TextDistanceRule.from_raw(norm["text_distance"])
        elif "distance" in norm and "distance_value" in norm:
            rule.text_distance = TextDistanceRule.from_raw(
                {
                    "distance": norm["distance"],
                    "distance_value": norm["distance_value"],
                    "target": norm.get("target") or norm.get("reference"),
                    "metric": norm.get("metric"),
                    "mode": norm.get("distance_mode", "max"),
                }
            )

        rule.is_email = bool(norm.get("is_email", False))
        rule.is_iban = bool(norm.get("is_iban", False))
        rule.is_phone_number = bool(norm.get("is_phone_number") or norm.get("is_phone", False))

        raw_dt_spec: Any = None
        for dt_key in ("datetime", "datetime_format", "datetime_formats", "date_format", "is_datetime", "format"):
            if dt_key in norm and norm[dt_key] is not None and norm[dt_key] is not False:
                raw_dt_spec = norm[dt_key]
                break
        if raw_dt_spec is not None:
            rule.datetime_formats = normalize_datetime_formats(raw_dt_spec)
        elif explicit_dt_from_type is not None:
            rule.datetime_formats = explicit_dt_from_type
        elif norm.get("is_date") is True:
            rule.datetime_formats = [DateTimeFormat.DATE_YMD]
        elif SchemaType.DATETIME in allowed_types and SchemaType.TEXT not in allowed_types:
            rule.datetime_formats = [DateTimeFormat.DATE_YMD, DateTimeFormat.DATETIME_ATOM]

        # 5. List controls (`list_length`, `list_element_types`)
        if norm.get("list_length") is not None:
            ll = norm["list_length"]
            if isinstance(ll, int) and not isinstance(ll, bool):
                if ll < 0:
                    raise ValueError("'list_length' cannot be negative.")
                rule.list_length_exact = ll
            elif isinstance(ll, (list, tuple)) and len(ll) == 2:
                rule.list_length_min = int(ll[0])
                rule.list_length_max = int(ll[1])
            elif isinstance(ll, dict):
                if ll.get("equal") is not None:
                    rule.list_length_exact = int(ll["equal"])
                if ll.get("min") is not None:
                    rule.list_length_min = int(ll["min"])
                if ll.get("max") is not None:
                    rule.list_length_max = int(ll["max"])
            else:
                raise ValueError(
                    f"'list_length' must be an int, [min, max], or {{'min': ..., 'max': ...}}, got {ll!r}."
                )
        if norm.get("list_length_min") is not None:
            rule.list_length_min = int(norm["list_length_min"])
        if norm.get("list_length_max") is not None:
            rule.list_length_max = int(norm["list_length_max"])

        for le_key in (
            "list_element_types",
            "list_element_type",
            "items",
        ):
            if norm.get(le_key) is not None:
                rule.list_element_rule = cls.from_raw(norm[le_key])
                break
        if (
            rule.list_element_rule is None
            and SchemaType.LIST in allowed_types
            and SchemaType.OBJECT not in allowed_types
        ):
            for shared_el_key in ("elem_type", "element_type"):
                if norm.get(shared_el_key) is not None:
                    rule.list_element_rule = cls.from_raw(norm[shared_el_key])
                    break

        # 6. Object controls (`expected_keys`, `elem_type`, `behaviour`)
        raw_exp_keys: Any = None
        for ek_alias in ("expected_keys", "properties", "fields"):
            if ek_alias in raw and raw[ek_alias] is not None:
                raw_exp_keys = raw[ek_alias]
                break
            if ek_alias in norm and norm[ek_alias] is not None:
                raw_exp_keys = norm[ek_alias]
                break

        if raw_exp_keys is not None:
            if isinstance(raw_exp_keys, (list, tuple)):
                rule.expected_keys = [str(k) for k in raw_exp_keys]
            elif isinstance(raw_exp_keys, dict):
                rule.expected_keys = [str(k) for k in raw_exp_keys.keys()]
                for k_name, k_spec in raw_exp_keys.items():
                    # Default expected keys in object dict to required=True unless overridden
                    sub_req = (
                        bool(k_spec.get("required", True))
                        if isinstance(k_spec, dict)
                        else True
                    )
                    rule.key_schemas[str(k_name)] = cls.from_raw(
                        k_spec, default_required=sub_req
                    )
            else:
                raise ValueError(
                    f"'expected_keys' must be a list of key names or dict of key schemas, got {raw_exp_keys!r}."
                )

        if isinstance(norm.get("required_keys"), (list, tuple)):
            rule.required_keys = [str(k) for k in norm["required_keys"]]

        for oe_key in (
            "elem_type",
            "element_type",
            "value_type",
            "elem_types",
            "additional_properties",
        ):
            if norm.get(oe_key) is not None and (
                SchemaType.OBJECT in allowed_types
                or SchemaType.ANY in allowed_types
                and rule.list_element_rule is None
            ):
                if isinstance(norm[oe_key], bool):
                    if not norm[oe_key] and "behaviour" not in norm and "behavior" not in norm:
                        rule.object_behaviour = ObjectBehaviour.STRICT
                else:
                    rule.object_elem_rule = cls.from_raw(norm[oe_key])
                break

        raw_beh = (
            norm.get("behaviour")
            or norm.get("behavior")
            or norm.get("key_behaviour")
            or norm.get("key_behavior")
            or norm.get("mode")
        )
        if raw_beh is not None:
            rule.object_behaviour = normalize_object_behaviour(raw_beh)

        return rule

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "type": (
                self.allowed_types[0].value
                if len(self.allowed_types) == 1
                else [t.value for t in self.allowed_types]
            ),
            "required": self.required,
        }
        if self.nullable:
            out["nullable"] = True
        if self.strictly_equal_set:
            out["strictly_equal"] = self.strictly_equal_value
        if self.equal_Set:
            out["equal"] = self.equal_value
        if self.in_list is not None:
            out["in_list"] = list(self.in_list)
        if self.not_in_list is not None:
            out["not_in_list"] = list(self.not_in_list)
        if self.in_range is not None:
            out["in_range"] = [self.in_range[0], self.in_range[1]]
        if self.outside_range is not None:
            out["outside_range"] = [self.outside_range[0], self.outside_range[1]]
        if self.above is not None:
            out["above"] = self.above
        if self.above_or_equal is not None:
            out["above_or_equal"] = self.above_or_equal
        if self.below is not None:
            out["below"] = self.below
        if self.below_or_equal is not None:
            out["below_or_equal"] = self.below_or_equal
        if self.length_min is not None:
            out["length_min"] = self.length_min
        if self.length_max is not None:
            out["length_max"] = self.length_max
        if self.regex is not None:
            out["regex"] = self.regex
        if self.text_distance is not None:
            out["text_distance"] = self.text_distance.to_dict()
        if self.is_email:
            out["is_email"] = True
        if self.is_iban:
            out["is_iban"] = True
        if self.is_phone_number:
            out["is_phone_number"] = True
        if self.datetime_formats is not None:
            out["datetime"] = (
                self.datetime_formats[0].value
                if len(self.datetime_formats) == 1
                else [f.value for f in self.datetime_formats]
            )
        if self.list_length_exact is not None:
            out["list_length"] = self.list_length_exact
        elif self.list_length_min is not None or self.list_length_max is not None:
            out["list_length"] = {
                k: v
                for k, v in (("min", self.list_length_min), ("max", self.list_length_max))
                if v is not None
            }
        if self.list_element_rule is not None:
            out["list_element_types"] = self.list_element_rule.to_dict()
        if self.expected_keys is not None:
            if self.key_schemas:
                out["expected_keys"] = {k: s.to_dict() for k, s in self.key_schemas.items()}
            else:
                out["expected_keys"] = list(self.expected_keys)
            out["behaviour"] = self.object_behaviour.value
        if self.object_elem_rule is not None:
            out["elem_type"] = self.object_elem_rule.to_dict()
        return out


@dataclass
class ToolSchemaPolicy:
    """Normalized schema policy extracted from a tool definition JSON entry."""

    tool_name: Optional[str] = None
    enabled: bool = True
    allow_unknown_fields: bool = True
    fields: Dict[str, FieldSchemaRule] = field(default_factory=dict)
    mapping: Dict[str, str] = field(default_factory=dict)
    method: str = "GET"
    url_template: str = ""

    @classmethod
    def from_tool_def(
        cls,
        tool_def: Dict[str, Any],
        *,
        override_schema: Optional[Dict[str, Any]] = None,
    ) -> "ToolSchemaPolicy":
        ident = tool_def.get("identity", {}) if isinstance(tool_def.get("identity"), dict) else {}
        conn = tool_def.get("connection", {}) if isinstance(tool_def.get("connection"), dict) else {}
        data = tool_def.get("data", {}) if isinstance(tool_def.get("data"), dict) else {}
        ann = tool_def.get("annotations", {}) if isinstance(tool_def.get("annotations"), dict) else {}

        tool_name = ident.get("name") or tool_def.get("name")
        method = str(conn.get("method") or tool_def.get("method") or "GET").upper()
        url_template = str(conn.get("url") or tool_def.get("url") or "")
        mapping = (
            {str(k): str(v) for k, v in data["mapping"].items()}
            if isinstance(data.get("mapping"), dict)
            else {}
        )

        # Path placeholders in `{param}` / `{{param}}` are inherently required and non-nullable
        path_params = set(URL_PLACEHOLDER_RE.findall(url_template))

        raw_sc = (
            override_schema
            if isinstance(override_schema, dict)
            else (
                tool_def.get("schema_control")
                or tool_def.get("input_schema_control")
                or data.get("schema_control")
                or ann.get("schema_control")
            )
        )

        # Allow direct field-map dictionary if `override_schema` has no wrapper keys
        enabled = True
        allow_unknown = True
        explicit_required: set[str] = set()
        sc_fields_raw: Dict[str, Any] = {}

        if isinstance(raw_sc, bool):
            enabled = raw_sc
        elif isinstance(raw_sc, dict):
            enabled = bool(raw_sc.get("enabled", True))
            if "allow_unknown_fields" in raw_sc:
                allow_unknown = bool(raw_sc["allow_unknown_fields"])
            elif raw_sc.get("behaviour") in ("strict", "forbid_extra", "closed") or raw_sc.get(
                "behavior"
            ) in ("strict", "forbid_extra", "closed"):
                allow_unknown = False

            if isinstance(raw_sc.get("required"), (list, tuple)):
                explicit_required.update(str(r) for r in raw_sc["required"])

            if isinstance(raw_sc.get("fields"), dict):
                sc_fields_raw = dict(raw_sc["fields"])
            elif isinstance(raw_sc.get("properties"), dict):
                sc_fields_raw = dict(raw_sc["properties"])
            elif isinstance(raw_sc.get("parameters"), dict):
                sc_fields_raw = dict(raw_sc["parameters"])
            elif isinstance(raw_sc.get("input"), dict):
                sc_fields_raw = dict(raw_sc["input"])
            else:
                reserved_meta = {
                    "enabled",
                    "allow_unknown_fields",
                    "required",
                    "behaviour",
                    "behavior",
                }
                if any(k not in reserved_meta for k in raw_sc.keys()):
                    sc_fields_raw = {
                        k: v for k, v in raw_sc.items() if k not in reserved_meta
                    }

        fields_map: Dict[str, FieldSchemaRule] = {}

        # 1. Parse baseline `data.input` declarations from the tool JSON definition
        raw_input_block = data.get("input")
        if isinstance(raw_input_block, dict):
            for f_name, f_spec in raw_input_block.items():
                is_req = (f_name in path_params) or (f_name in explicit_required)
                fields_map[str(f_name)] = FieldSchemaRule.from_raw(
                    f_spec, default_required=is_req
                )

        # 2. Merge / override with explicit `schema_control.fields`
        for f_name, f_spec in sc_fields_raw.items():
            is_req = (
                (f_name in path_params)
                or (f_name in explicit_required)
                or (
                    fields_map[f_name].required
                    if f_name in fields_map
                    else False
                )
            )
            fields_map[str(f_name)] = FieldSchemaRule.from_raw(
                f_spec, default_required=is_req
            )

        # 3. Ensure every URL path parameter has at least a required, non-nullable rule
        #    (respecting `data.mapping` aliases in either direction)
        for pp in path_params:
            aliases = [src for src, dst in mapping.items() if dst == pp]
            if pp in mapping and mapping[pp] not in aliases:
                aliases.append(mapping[pp])

            if pp in fields_map:
                fields_map[pp].required = True
                fields_map[pp].nullable = False
                for al in aliases:
                    if al in fields_map:
                        fields_map[al].nullable = False
            else:
                matched_aliases = [al for al in aliases if al in fields_map]
                if matched_aliases:
                    for al in matched_aliases:
                        fields_map[al].required = True
                        fields_map[al].nullable = False
                else:
                    fields_map[pp] = FieldSchemaRule(
                        allowed_types=[SchemaType.ANY],
                        required=True,
                        nullable=False,
                    )

        for req_name in explicit_required:
            if req_name in fields_map:
                fields_map[req_name].required = True
            else:
                fields_map[req_name] = FieldSchemaRule(
                    allowed_types=[SchemaType.ANY], required=True
                )

        return cls(
            tool_name=str(tool_name) if tool_name else None,
            enabled=enabled,
            allow_unknown_fields=allow_unknown,
            fields=fields_map,
            mapping=mapping,
            method=method,
            url_template=url_template,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "allow_unknown_fields": self.allow_unknown_fields,
            "fields": {k: v.to_dict() for k, v in self.fields.items()},
        }


# ---------------------------------------------------------------------------
# URL Template Matching for `call_api`
# ---------------------------------------------------------------------------


def _extract_url_path(url_or_path: str) -> str:
    norm_braces = re.sub(r"\{+([a-zA-Z0-9_.\-]+)\}+", r"{\1}", url_or_path.strip())
    if norm_braces.startswith(("http://", "https://")):
        path = urlparse(norm_braces).path or "/"
    else:
        path = norm_braces.split("?", 1)[0]
        if not path.startswith("/"):
            path = "/" + path
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return path


def _compile_url_template_regex(url_template: str) -> Optional[re.Pattern[str]]:
    if not url_template:
        return None
    tmpl_path = _extract_url_path(url_template)
    parts: List[str] = ["^"]
    cursor = 0
    seen_groups: set[str] = set()
    for match in re.finditer(r"\{([a-zA-Z0-9_.\-]+)\}", tmpl_path):
        parts.append(re.escape(tmpl_path[cursor : match.start()]))
        raw_param = match.group(1)
        py_group = re.sub(r"[^a-zA-Z0-9_]", "_", raw_param)
        if py_group not in seen_groups:
            seen_groups.add(py_group)
            parts.append(f"(?P<{py_group}>[^/]+)")
        else:
            parts.append(r"[^/]+")
        cursor = match.end()
    parts.append(re.escape(tmpl_path[cursor:]))
    parts.append("$")
    try:
        return re.compile("".join(parts))
    except re.error:
        return None


# ---------------------------------------------------------------------------
# SchemaController
# ---------------------------------------------------------------------------


class SchemaController:
    """
    Validates tool call inputs after `call_api` and `call_from_config` (`call_api_from_config`)
    are invoked by an agent, refusing calls whose inputs violate declared type or value schemas.
    """

    def __init__(
        self,
        *,
        enabled: bool = True,
        tools: Optional[Iterable[Dict[str, Any]]] = None,
        allow_call_override: bool = False,
    ) -> None:
        self.enabled = enabled
        self.allow_call_override = allow_call_override
        self._policies_by_name: Dict[str, ToolSchemaPolicy] = {}
        self._endpoint_matchers: List[Tuple[str, re.Pattern[str], Dict[str, str], ToolSchemaPolicy]] = []
        if tools is not None:
            self.register_tools(tools)

    @staticmethod
    def normalize_tool_schema(tool: Dict[str, Any]) -> Dict[str, Any]:
        """Validates and normalizes `schema_control` on a tool definition if present."""
        if "schema_control" in tool and isinstance(tool["schema_control"], dict):
            policy = ToolSchemaPolicy.from_tool_def(tool)
            tool["schema_control"] = policy.to_dict()
        return tool

    def register_tools(self, tools: Iterable[Dict[str, Any]]) -> None:
        """Indexes tool schema policies by tool name and `(HTTP method, URL template)`."""
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            policy = ToolSchemaPolicy.from_tool_def(tool)
            if policy.tool_name:
                self._policies_by_name[policy.tool_name] = policy
            if policy.url_template:
                compiled = _compile_url_template_regex(policy.url_template)
                if compiled is not None:
                    raw_params = URL_PLACEHOLDER_RE.findall(policy.url_template)
                    group_to_param = {
                        re.sub(r"[^a-zA-Z0-9_]", "_", p): p for p in raw_params
                    }
                    self._endpoint_matchers.append(
                        (policy.method, compiled, group_to_param, policy)
                    )

    def match_endpoint_policy(
        self,
        method: str,
        url: str,
    ) -> Tuple[Optional[ToolSchemaPolicy], Dict[str, str]]:
        """Finds a registered `ToolSchemaPolicy` matching `(method, url)` and extracts path params."""
        req_method = (method or "GET").strip().upper()
        req_path = _extract_url_path(url)

        # Prefer static/longer template matches before parameterized wildcards
        for ep_method, pattern, group_map, policy in self._endpoint_matchers:
            if ep_method != req_method:
                continue
            m = pattern.fullmatch(req_path)
            if m:
                extracted = {
                    group_map.get(gk, gk): unquote(gv) for gk, gv in m.groupdict().items()
                }
                return policy, extracted
        return None, {}

    def validate_value(
        self,
        value: Any,
        rule: FieldSchemaRule,
        *,
        field_path: str = "value",
    ) -> List[SchemaValidationViolation]:
        """Recursively validates a single `value` against a `FieldSchemaRule`."""
        violations: List[SchemaValidationViolation] = []
        rec_type = "boolean" if isinstance(value, bool) else type(value).__name__

        if value is None:
            if rule.nullable:
                return []
            violations.append(
                SchemaValidationViolation(
                    field=field_path,
                    rule="type",
                    message=f"Field '{field_path}' cannot be null.",
                    received_type="null",
                )
            )
            return violations

        # 1. Type control (`text`, `datetime`, `list`, `object`, `int`, `real`, `boolean`)
        is_single_datetime_type = (
            rule.allowed_types == [SchemaType.DATETIME] and isinstance(value, str)
        )
        if not is_single_datetime_type and not any(
            _check_single_type(value, st) for st in rule.allowed_types
        ):
            expected_names = [t.value for t in rule.allowed_types]
            violations.append(
                SchemaValidationViolation(
                    field=field_path,
                    rule="type",
                    message=(
                        f"Expected type {expected_names} for '{field_path}', "
                        f"got '{rec_type}' ({value!r})."
                    ),
                    received_type=rec_type,
                )
            )
            return violations

        # 2. Generic `equal`, `in_list`, `not_in_list`
        if rule.equal_Set and not _strict_equals(value, rule.equal_value):
            violations.append(
                SchemaValidationViolation(
                    field=field_path,
                    rule="equal",
                    message=f"Value of '{field_path}' must equal {rule.equal_value!r} (got {value!r}).",
                    received_type=rec_type,
                )
            )

        if rule.in_list is not None and not _value_in_list(value, rule.in_list):
            violations.append(
                SchemaValidationViolation(
                    field=field_path,
                    rule="in_list",
                    message=(
                        f"Value of '{field_path}' ({value!r}) must be one of {rule.in_list!r}."
                    ),
                    received_type=rec_type,
                )
            )

        if rule.not_in_list is not None and _value_in_list(value, rule.not_in_list):
            violations.append(
                SchemaValidationViolation(
                    field=field_path,
                    rule="not_in_list",
                    message=(
                        f"Value of '{field_path}' ({value!r}) must not be in forbidden list {rule.not_in_list!r}."
                    ),
                    received_type=rec_type,
                )
            )

        # 3. Numeric value controls (`int` & `real`)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            num_val = float(value)
            if rule.in_range is not None:
                low, high, inc_min, inc_max = rule.in_range
                ok_low = num_val >= low if inc_min else num_val > low
                ok_high = num_val <= high if inc_max else num_val < high
                if not (ok_low and ok_high):
                    violations.append(
                        SchemaValidationViolation(
                            field=field_path,
                            rule="in_range",
                            message=(
                                f"Number '{field_path}' ({value}) must be within range "
                                f"[{low}, {high}]."
                            ),
                            received_type=rec_type,
                        )
                    )

            if rule.outside_range is not None:
                low, high, inc_min, inc_max = rule.outside_range
                inside_low = num_val >= low if inc_min else num_val > low
                inside_high = num_val <= high if inc_max else num_val < high
                if inside_low and inside_high:
                    violations.append(
                        SchemaValidationViolation(
                            field=field_path,
                            rule="outside_range",
                            message=(
                                f"Number '{field_path}' ({value}) must be outside range "
                                f"[{low}, {high}]."
                            ),
                            received_type=rec_type,
                        )
                    )

            if rule.above is not None and not (num_val > rule.above):
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="above",
                        message=f"Number '{field_path}' ({value}) must be strictly above {rule.above}.",
                        received_type=rec_type,
                    )
                )

            if rule.above_or_equal is not None and not (num_val >= rule.above_or_equal):
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="above_or_equal",
                        message=(
                            f"Number '{field_path}' ({value}) must be >= {rule.above_or_equal}."
                        ),
                        received_type=rec_type,
                    )
                )

            if rule.below is not None and not (num_val < rule.below):
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="below",
                        message=f"Number '{field_path}' ({value}) must be strictly below {rule.below}.",
                        received_type=rec_type,
                    )
                )

            if rule.below_or_equal is not None and not (num_val <= rule.below_or_equal):
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="below_or_equal",
                        message=(
                            f"Number '{field_path}' ({value}) must be <= {rule.below_or_equal}."
                        ),
                        received_type=rec_type,
                    )
                )

        # 4. Text value controls (`text`)
        if isinstance(value, str):
            if rule.strictly_equal_set and value != rule.strictly_equal_value:
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="strictly_equal",
                        message=(
                            f"Text '{field_path}' must be strictly equal to "
                            f"{rule.strictly_equal_value!r} (got {value!r})."
                        ),
                        received_type=rec_type,
                    )
                )

            if rule.length_min is not None and len(value) < rule.length_min:
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="length_min",
                        message=(
                            f"Text '{field_path}' length ({len(value)}) is below "
                            f"length_min ({rule.length_min})."
                        ),
                        received_type=rec_type,
                    )
                )

            if rule.length_max is not None and len(value) > rule.length_max:
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="length_max",
                        message=(
                            f"Text '{field_path}' length ({len(value)}) exceeds "
                            f"length_max ({rule.length_max})."
                        ),
                        received_type=rec_type,
                    )
                )

            if rule.regex is not None:
                matched = (
                    re.fullmatch(rule.regex, value)
                    if rule.regex_fullmatch
                    else re.search(rule.regex, value)
                )
                if not matched:
                    violations.append(
                        SchemaValidationViolation(
                            field=field_path,
                            rule="regex",
                            message=(
                                f"Text '{field_path}' ({value!r}) does not match regex "
                                f"'{rule.regex}'."
                            ),
                            received_type=rec_type,
                        )
                    )

            if rule.text_distance is not None:
                td = rule.text_distance
                distances = [
                    compute_text_distance(value, target_str, td.metric)
                    for target_str in td.targets
                ]
                best_dist = min(distances)
                if td.mode == "max":
                    ok_dist = best_dist <= td.threshold + 1e-9
                elif td.mode == "min":
                    ok_dist = all(d >= td.threshold - 1e-9 for d in distances)
                else:
                    ok_dist = any(abs(d - td.threshold) <= 1e-9 for d in distances)
                if not ok_dist:
                    violations.append(
                        SchemaValidationViolation(
                            field=field_path,
                            rule="text_distance",
                            message=(
                                f"Text '{field_path}' ({value!r}) failed {td.metric.value} "
                                f"distance check ({td.mode} {td.threshold} against "
                                f"{td.targets!r}; got distance={round(best_dist, 4)})."
                            ),
                            received_type=rec_type,
                        )
                    )

            if rule.is_email and not is_valid_email(value):
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="is_email",
                        message=f"Text '{field_path}' ({value!r}) is not a valid email address.",
                        received_type=rec_type,
                    )
                )

            if rule.is_iban and not is_valid_iban(value):
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="is_iban",
                        message=f"Text '{field_path}' ({value!r}) is not a valid ISO 13616 IBAN.",
                        received_type=rec_type,
                    )
                )

            if rule.is_phone_number and not is_valid_phone_number(value):
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="is_phone_number",
                        message=f"Text '{field_path}' ({value!r}) is not a valid phone number.",
                        received_type=rec_type,
                    )
                )

            if rule.datetime_formats is not None and not is_valid_datetime(
                value, rule.datetime_formats
            ):
                fmt_labels = " or ".join(f"'{f.value}'" for f in rule.datetime_formats)
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="datetime",
                        message=(
                            f"Datetime '{field_path}' ({value!r}) does not match expected "
                            f"format {fmt_labels}."
                        ),
                        received_type=rec_type,
                    )
                )

        # 5. List controls (`list_length`, `list_element_types`)
        if isinstance(value, list):
            n_items = len(value)
            if rule.list_length_exact is not None and n_items != rule.list_length_exact:
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="list_length",
                        message=(
                            f"List '{field_path}' must contain exactly {rule.list_length_exact} "
                            f"element(s) (got {n_items})."
                        ),
                        received_type=rec_type,
                    )
                )
            if rule.list_length_min is not None and n_items < rule.list_length_min:
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="list_length",
                        message=(
                            f"List '{field_path}' must contain at least {rule.list_length_min} "
                            f"element(s) (got {n_items})."
                        ),
                        received_type=rec_type,
                    )
                )
            if rule.list_length_max is not None and n_items > rule.list_length_max:
                violations.append(
                    SchemaValidationViolation(
                        field=field_path,
                        rule="list_length",
                        message=(
                            f"List '{field_path}' must contain at most {rule.list_length_max} "
                            f"element(s) (got {n_items})."
                        ),
                        received_type=rec_type,
                    )
                )
            if rule.list_element_rule is not None:
                for idx, elem in enumerate(value):
                    violations.extend(
                        self.validate_value(
                            elem,
                            rule.list_element_rule,
                            field_path=f"{field_path}[{idx}]",
                        )
                    )

        # 6. Object controls (`expected_keys`, `elem_type`, `behaviour`)
        if isinstance(value, dict):
            beh = rule.object_behaviour
            exp_set = set(rule.expected_keys or [])

            if rule.expected_keys is not None:
                # Determine which expected keys are required under `behaviour`
                for k_exp in rule.expected_keys:
                    k_rule = rule.key_schemas.get(k_exp)
                    if beh in (ObjectBehaviour.STRICT, ObjectBehaviour.ALLOW_EXTRA):
                        is_key_req = k_rule.required if k_rule is not None else True
                    else:
                        # FORBID_EXTRA (`subset`) or PARTIAL
                        is_key_req = (
                            (k_exp in rule.required_keys)
                            or (k_rule.required if (k_rule is not None and k_exp in rule.required_keys) else False)
                        )
                    if k_exp in rule.required_keys:
                        is_key_req = True

                    if is_key_req and k_exp not in value:
                        violations.append(
                            SchemaValidationViolation(
                                field=f"{field_path}.{k_exp}",
                                rule="expected_keys",
                                message=(
                                    f"Object '{field_path}' is missing expected key '{k_exp}'."
                                ),
                                received_type="missing",
                            )
                        )

                # Forbid extra keys when behaviour is `strict` or `forbid_extra`
                if beh in (ObjectBehaviour.STRICT, ObjectBehaviour.FORBID_EXTRA):
                    for actual_k in value.keys():
                        if str(actual_k) not in exp_set:
                            violations.append(
                                SchemaValidationViolation(
                                    field=f"{field_path}.{actual_k}",
                                    rule="behaviour",
                                    message=(
                                        f"Unexpected key '{actual_k}' in object '{field_path}' "
                                        f"(behaviour='{beh.value}', expected_keys={rule.expected_keys})."
                                    ),
                                    received_type=type(value[actual_k]).__name__,
                                )
                            )

            else:
                for req_k in rule.required_keys:
                    if req_k not in value:
                        violations.append(
                            SchemaValidationViolation(
                                field=f"{field_path}.{req_k}",
                                rule="required_keys",
                                message=f"Object '{field_path}' is missing required key '{req_k}'.",
                                received_type="missing",
                            )
                        )

            # Validate per-key schemas and/or `elem_type` on object entries
            for actual_k, actual_v in value.items():
                k_str = str(actual_k)
                child_path = f"{field_path}.{k_str}"
                if k_str in rule.key_schemas:
                    violations.extend(
                        self.validate_value(
                            actual_v,
                            rule.key_schemas[k_str],
                            field_path=child_path,
                        )
                    )
                elif rule.object_elem_rule is not None:
                    # Skip already-flagged forbidden extra keys
                    if (
                        rule.expected_keys is not None
                        and beh in (ObjectBehaviour.STRICT, ObjectBehaviour.FORBID_EXTRA)
                        and k_str not in exp_set
                    ):
                        continue
                    violations.extend(
                        self.validate_value(
                            actual_v,
                            rule.object_elem_rule,
                            field_path=child_path,
                        )
                    )

        return violations

    def validate_policy(
        self,
        policy: ToolSchemaPolicy,
        inputs: Dict[str, Any],
        *,
        enabled_override: Optional[bool] = None,
    ) -> SchemaValidationResult:
        """Validates an `inputs` dictionary against a `ToolSchemaPolicy`."""
        eff_enabled = self.enabled and policy.enabled
        if enabled_override is not None:
            if self.allow_call_override:
                eff_enabled = bool(enabled_override)
            elif not enabled_override:
                logger.warning(
                    "Call override attempting to disable schema validation on tool '%s' "
                    "was ignored because allow_call_override is disabled on the server.",
                    policy.tool_name,
                )

        if not eff_enabled:
            return SchemaValidationResult(
                valid=True,
                tool_name=policy.tool_name,
                skipped=True,
            )

        # Normalize caller keys through tool `data.mapping` (both forward & reverse) and `from_ -> from`
        normalized_inputs: Dict[str, Any] = {}
        for raw_k, raw_v in (inputs or {}).items():
            k = "from" if (raw_k == "from_" and "from" not in inputs) else str(raw_k)
            mapped_k = policy.mapping.get(k, k)
            normalized_inputs[mapped_k] = raw_v
            if mapped_k != k and k in policy.fields:
                normalized_inputs[k] = raw_v
            for src_alias, dst_target in policy.mapping.items():
                if dst_target == k and src_alias in policy.fields:
                    normalized_inputs[src_alias] = raw_v

        violations: List[SchemaValidationViolation] = []

        # 1. Check required fields and validate all known fields present in `normalized_inputs`
        for field_name, field_rule in policy.fields.items():
            if field_name not in normalized_inputs:
                if field_rule.required:
                    violations.append(
                        SchemaValidationViolation(
                            field=field_name,
                            rule="required",
                            message=f"Missing required input parameter '{field_name}'.",
                            received_type="missing",
                        )
                    )
                continue

            violations.extend(
                self.validate_value(
                    normalized_inputs[field_name],
                    field_rule,
                    field_path=field_name,
                )
            )

        # 2. Check unknown fields if `allow_unknown_fields` is False
        if not policy.allow_unknown_fields:
            known_keys = (
                set(policy.fields.keys())
                | set(policy.mapping.keys())
                | set(policy.mapping.values())
            )
            for k_in in (inputs or {}).keys():
                eff_k = "from" if k_in == "from_" else str(k_in)
                if eff_k not in known_keys and policy.mapping.get(eff_k, eff_k) not in policy.fields:
                    violations.append(
                        SchemaValidationViolation(
                            field=str(k_in),
                            rule="allow_unknown_fields",
                            message=f"Unknown input parameter '{k_in}' is not allowed by tool schema.",
                            received_type=type(inputs[k_in]).__name__,
                        )
                    )

        return SchemaValidationResult(
            valid=len(violations) == 0,
            tool_name=policy.tool_name,
            violations=violations,
        )

    def validate_call_from_config(
        self,
        tool_def: Dict[str, Any],
        inputs: Optional[Dict[str, Any]] = None,
        *,
        schema_control: Optional[Union[bool, Dict[str, Any]]] = None,
    ) -> SchemaValidationResult:
        """
        Validates inputs for `call_from_config` / `call_api_from_config` against the
        tool's JSON schema definition (and optional per-call `schema_control` override).
        """
        enabled_override: Optional[bool] = None
        override_dict: Optional[Dict[str, Any]] = None
        if isinstance(schema_control, bool):
            enabled_override = schema_control
        elif isinstance(schema_control, dict):
            override_dict = schema_control
            if "enabled" in schema_control:
                enabled_override = bool(schema_control["enabled"])

        policy = ToolSchemaPolicy.from_tool_def(
            tool_def, override_schema=override_dict
        )
        return self.validate_policy(
            policy,
            inputs or {},
            enabled_override=enabled_override,
        )

    def validate_call_api(
        self,
        method: str,
        url: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        body: Any = None,
        schema_control: Optional[Union[bool, Dict[str, Any]]] = None,
    ) -> SchemaValidationResult:
        """
        Validates inputs for `call_api(method, url, params, body, ...)` against:
        1. Any registered tool definition in `ToolRegistry` whose `(method, url)` matches, and/or
        2. An explicit `schema_control` dictionary supplied on the call.
        """
        if isinstance(schema_control, bool) and not schema_control:
            if self.allow_call_override:
                return SchemaValidationResult(valid=True, skipped=True)
            logger.warning(
                "Call override schema_control=False on call_api (%s %s) was ignored "
                "because allow_call_override is disabled on the server.",
                method,
                url,
            )
        if isinstance(schema_control, dict) and schema_control.get("enabled") is False:
            if self.allow_call_override:
                return SchemaValidationResult(valid=True, skipped=True)
            logger.warning(
                "Call override schema_control.enabled=False on call_api (%s %s) was ignored "
                "because allow_call_override is disabled on the server.",
                method,
                url,
            )
        if not self.enabled and not isinstance(schema_control, dict):
            return SchemaValidationResult(valid=True, skipped=True)

        matched_policy, path_inputs = self.match_endpoint_policy(method, url)
        if matched_policy is None and not isinstance(schema_control, dict):
            return SchemaValidationResult(valid=True, skipped=True)

        combined_inputs: Dict[str, Any] = dict(path_inputs)
        if isinstance(params, dict):
            combined_inputs.update(params)
        if isinstance(body, dict):
            combined_inputs.update(body)
        elif body is not None:
            combined_inputs["body"] = body

        if isinstance(schema_control, dict):
            # Support root-level `{"type": "list", ...}` when body itself is a JSON array
            if (
                isinstance(body, list)
                and "fields" not in schema_control
                and schema_control.get("type") in ("list", "array")
            ):
                root_rule = FieldSchemaRule.from_raw(schema_control, default_required=True)
                viol = self.validate_value(body, root_rule, field_path="body")
                return SchemaValidationResult(
                    valid=len(viol) == 0,
                    tool_name=matched_policy.tool_name if matched_policy else None,
                    violations=viol,
                )

            base_tool_def: Dict[str, Any] = {}
            if matched_policy is not None:
                base_tool_def = {
                    "identity": {"name": matched_policy.tool_name or ""},
                    "connection": {"method": matched_policy.method, "url": matched_policy.url_template},
                    "data": {"mapping": dict(matched_policy.mapping)},
                    "schema_control": matched_policy.to_dict(),
                }
            eff_policy = ToolSchemaPolicy.from_tool_def(
                base_tool_def, override_schema=schema_control
            )
            return self.validate_policy(
                eff_policy,
                combined_inputs,
                enabled_override=(
                    bool(schema_control["enabled"]) if "enabled" in schema_control else True
                ),
            )

        assert matched_policy is not None
        return self.validate_policy(matched_policy, combined_inputs)


# Descriptive aliases
SchemaControl = SchemaController
InputSchemaController = SchemaController
