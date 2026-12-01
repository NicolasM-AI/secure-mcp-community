"""
URL Query Parameter Handler (`query_param_handler.py`).

Provides `UrlQueryParameterHandler` (aliased as `QueryParamHandler`) to pass input
parameters in the request URL query string (after `?`) across **all HTTP methods**
(`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, etc.), cleanly separating URL query parameters
from JSON body parameters.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import json
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

_PLACEHOLDER_RE = re.compile(r"^\{+([a-zA-Z0-9_.\-]+)\}+$")
_INLINE_PLACEHOLDER_RE = re.compile(r"\{+([a-zA-Z0-9_.\-]+)\}+")


@dataclass
class QueryParamSpec:
    """Serialization & routing rules for a single URL query parameter."""

    input_name: str
    query_name: str
    required: bool = False
    omit_none: bool = True
    has_default: bool = False
    default_value: Any = None
    list_style: str = "repeat"      # "repeat" | "comma" | "pipe" | "space" | "brackets" | "json"
    object_style: str = "json"      # "json" | "deep_object" | "dot"
    bool_format: str = "lowercase"  # "lowercase" ("true"/"false") | "numeric" ("1"/"0") | "python"
    keep_in_body: bool = False

    @classmethod
    def from_raw(cls, input_name: str, raw: Any) -> "QueryParamSpec":
        if isinstance(raw, cls):
            return copy.deepcopy(raw)
        if raw is True or raw is None:
            return cls(input_name=input_name, query_name=input_name)
        if isinstance(raw, str):
            return cls(input_name=input_name, query_name=raw)
        if not isinstance(raw, dict):
            raise ValueError(f"Invalid query param spec for '{input_name}': {raw!r}")

        norm = {str(k).strip().replace("-", "_"): v for k, v in raw.items()}
        qname = str(
            norm.get("query_name")
            or norm.get("name")
            or norm.get("target")
            or norm.get("param")
            or input_name
        )
        has_def = "default" in norm or "default_value" in norm
        def_val = norm.get("default") if "default" in norm else norm.get("default_value")

        return cls(
            input_name=input_name,
            query_name=qname,
            required=bool(norm.get("required", False)),
            omit_none=bool(norm.get("omit_none", True)),
            has_default=has_def,
            default_value=def_val,
            list_style=str(norm.get("list_style") or norm.get("style") or "repeat").strip().lower(),
            object_style=str(norm.get("object_style") or "json").strip().lower(),
            bool_format=str(norm.get("bool_format") or "lowercase").strip().lower(),
            keep_in_body=bool(norm.get("keep_in_body", False)),
        )


@dataclass
class ResolvedQueryResult:
    """Result of resolving URL query parameters for an outgoing API call."""

    url: str                        # URL with encoded `?key=val&...` query string attached
    base_url_without_query: str     # URL path/scheme/host without the query component
    query_pairs: List[Tuple[str, str]] = field(default_factory=list)
    query_dict: Dict[str, Any] = field(default_factory=dict)
    remaining_inputs: Dict[str, Any] = field(default_factory=dict)
    consumed_keys: Set[str] = field(default_factory=set)
    missing_required: List[str] = field(default_factory=list)

    def to_error_response(self, tool_name: Optional[str] = None) -> Dict[str, Any]:
        missing_str = ", ".join(f"'{m}'" for m in self.missing_required)
        prefix = f" for tool '{tool_name}'" if tool_name else ""
        msg = f"Missing required URL query parameter(s) {missing_str}{prefix}."
        return {
            "status_code": 400,
            "http_code": 400,
            "error": msg,
            "error_description": msg,
            "error_code": "missing_query_parameter",
            "missing_query_parameters": list(self.missing_required),
            "data": None,
            "result": None,
            "headers": {},
            "success": False,
        }


class UrlQueryParameterHandler:
    """
    Extracts, formats, and encodes input parameters passed in the URL query string (after `?`).

    Supports 4 complementary ways of declaring URL query parameters in `tools.json` or Python:
    1. **Query placeholders in `connection.url` after `?`**:
       `"url": "https://api.example.com/v1/items/{item_id}?version={api_version}&notify={notify}"`
       (Optional query placeholders whose value is `None`/omitted are cleanly dropped from `?`
       instead of failing path interpolation.)
    2. **`query_params` block** in `data.query_params` or `connection.query_params`:
       - List form: `["dry_run", "version"]`
       - Dict form: `{"dry_run": "dryRun", "tags": {"name": "tag", "list_style": "repeat"}}`
    3. **Inline field marker** in `data.input.<param>`:
       `{"type": "boolean", "in": "query", "query_name": "dryRun"}` (or `"query_param": true`).
    4. **Static query defaults** in `connection.query_values` or `data.query_values`, and
       call-time `query_params` overrides.
    """

    def __init__(
        self,
        *,
        default_list_style: str = "repeat",
        default_object_style: str = "json",
        default_bool_format: str = "lowercase",
        route_unconsumed_to_query_for_bodyless_methods: bool = False,
    ) -> None:
        self.default_list_style = default_list_style
        self.default_object_style = default_object_style
        self.default_bool_format = default_bool_format
        self.route_unconsumed_to_query_for_bodyless_methods = (
            route_unconsumed_to_query_for_bodyless_methods
        )

    # ------------------------------------------------------------------
    # Value Serialization Helpers
    # ------------------------------------------------------------------

    def _format_scalar(self, val: Any, *, bool_format: Optional[str] = None) -> str:
        bf = (bool_format or self.default_bool_format).lower()
        if isinstance(val, bool):
            if bf == "numeric":
                return "1" if val else "0"
            if bf == "python":
                return "True" if val else "False"
            return "true" if val else "false"
        if isinstance(val, (dict, list)):
            return json.dumps(val, separators=(",", ":"), ensure_ascii=False)
        return str(val)

    def serialize_param(
        self,
        key: str,
        value: Any,
        spec: Optional[QueryParamSpec] = None,
    ) -> List[Tuple[str, str]]:
        """Serializes `(key, value)` into one or more `(query_key, query_str_val)` pairs."""
        omit_none = spec.omit_none if spec is not None else True
        if value is None:
            return [] if omit_none else [(key, "")]

        list_style = spec.list_style if spec is not None else self.default_list_style
        obj_style = spec.object_style if spec is not None else self.default_object_style
        bool_fmt = spec.bool_format if spec is not None else self.default_bool_format

        if isinstance(value, list):
            items = [el for el in value if el is not None or not omit_none]
            if not items:
                return []
            if list_style == "comma":
                return [(key, ",".join(self._format_scalar(el, bool_format=bool_fmt) for el in items))]
            if list_style == "pipe":
                return [(key, "|".join(self._format_scalar(el, bool_format=bool_fmt) for el in items))]
            if list_style == "space":
                return [(key, " ".join(self._format_scalar(el, bool_format=bool_fmt) for el in items))]
            if list_style == "brackets":
                bkey = key if key.endswith("[]") else f"{key}[]"
                return [(bkey, self._format_scalar(el, bool_format=bool_fmt)) for el in items]
            if list_style == "json":
                return [(key, json.dumps(items, separators=(",", ":"), ensure_ascii=False))]
            # Default: "repeat" (`?k=a&k=b`)
            return [(key, self._format_scalar(el, bool_format=bool_fmt)) for el in items]

        if isinstance(value, dict):
            if obj_style == "deep_object":
                pairs: List[Tuple[str, str]] = []
                for dk, dv in value.items():
                    if dv is None and omit_none:
                        continue
                    pairs.extend(self.serialize_param(f"{key}[{dk}]", dv, spec=spec))
                return pairs
            if obj_style == "dot":
                pairs = []
                for dk, dv in value.items():
                    if dv is None and omit_none:
                        continue
                    pairs.extend(self.serialize_param(f"{key}.{dk}", dv, spec=spec))
                return pairs
            return [(key, json.dumps(value, separators=(",", ":"), ensure_ascii=False))]

        return [(key, self._format_scalar(value, bool_format=bool_fmt))]

    @staticmethod
    def encode_query_pairs(pairs: Sequence[Tuple[str, str]]) -> str:
        """RFC 3986 percent-encodes `(key, value)` pairs while preserving `[]` in bracket keys if needed."""
        encoded_parts: List[str] = []
        for k, v in pairs:
            ek = quote(str(k), safe="[]_.-")
            ev = quote(str(v), safe="_.-~")
            encoded_parts.append(f"{ek}={ev}")
        return "&".join(encoded_parts)

    # ------------------------------------------------------------------
    # Tool Policy Extraction
    # ------------------------------------------------------------------

    def extract_specs_from_tool(
        self,
        tool_def: Optional[Dict[str, Any]],
    ) -> Tuple[Dict[str, QueryParamSpec], Dict[str, Any]]:
        """Extracts `(specs_by_input_name, static_query_values)` from a `tool_def`."""
        specs: Dict[str, QueryParamSpec] = {}
        static_values: Dict[str, Any] = {}
        if not isinstance(tool_def, dict):
            return specs, static_values

        conn = tool_def.get("connection") if isinstance(tool_def.get("connection"), dict) else {}
        data = tool_def.get("data") if isinstance(tool_def.get("data"), dict) else {}
        mapping = (
            {str(k): str(v) for k, v in data["mapping"].items()}
            if isinstance(data.get("mapping"), dict)
            else {}
        )

        # 1. Static query values
        for qv_src in (conn.get("query_values"), data.get("query_values"), conn.get("static_query_params")):
            if isinstance(qv_src, dict):
                static_values.update(copy.deepcopy(qv_src))

        # 2. Inline `"in": "query"` / `"location": "query"` / `"query_param": true` inside `data.input`
        raw_input = data.get("input") if isinstance(data.get("input"), dict) else {}
        for in_name, in_spec in raw_input.items():
            if not isinstance(in_spec, dict):
                continue
            norm_in = {str(k).strip().replace("-", "_"): v for k, v in in_spec.items()}
            loc = str(norm_in.get("in") or norm_in.get("location") or "").strip().lower()
            if loc == "query" or norm_in.get("query_param") is True:
                default_qname = str(norm_in.get("query_name") or mapping.get(in_name, in_name))
                spec_dict = dict(norm_in)
                spec_dict.setdefault("query_name", default_qname)
                specs[str(in_name)] = QueryParamSpec.from_raw(str(in_name), spec_dict)

        # 3. `query_params` block in `data`, `connection`, or tool root
        for qp_src in (data.get("query_params"), conn.get("query_params"), tool_def.get("query_params")):
            if isinstance(qp_src, (list, tuple, set)):
                for item in qp_src:
                    iname = str(item)
                    specs[iname] = QueryParamSpec(
                        input_name=iname,
                        query_name=mapping.get(iname, iname),
                        list_style=self.default_list_style,
                        object_style=self.default_object_style,
                        bool_format=self.default_bool_format,
                    )
            elif isinstance(qp_src, dict):
                for iname, raw_s in qp_src.items():
                    sp = QueryParamSpec.from_raw(str(iname), raw_s)
                    if sp.query_name == str(iname) and str(iname) in mapping and isinstance(raw_s, bool):
                        sp.query_name = mapping[str(iname)]
                    specs[str(iname)] = sp

        return specs, static_values

    @staticmethod
    def split_url_and_template_query(url_template: str) -> Tuple[str, str]:
        """Splits `url_template` at the first `?` (before `#fragment`) without corrupting `{param}` placeholders."""
        frag_idx = url_template.find("#")
        fragment = ""
        main = url_template
        if frag_idx != -1:
            fragment = url_template[frag_idx:]
            main = url_template[:frag_idx]
        q_idx = main.find("?")
        if q_idx == -1:
            return url_template, ""
        base_no_query = main[:q_idx] + fragment
        raw_query = main[q_idx + 1 :]
        return base_no_query, raw_query

    # ------------------------------------------------------------------
    # Main Resolution Entry Point
    # ------------------------------------------------------------------

    def resolve(
        self,
        url: str,
        inputs: Optional[Dict[str, Any]] = None,
        *,
        tool_def: Optional[Dict[str, Any]] = None,
        method: Optional[str] = None,
        explicit_query_params: Optional[Dict[str, Any]] = None,
        path_consumed_keys: Optional[Set[str]] = None,
    ) -> ResolvedQueryResult:
        """
        Resolves all URL query parameters (after `?`), returning a `ResolvedQueryResult`
        with:
        - `url`: Final URL including `?key=value&...`
        - `base_url_without_query`: Clean URL without query string (safe for path interpolation!)
        - `remaining_inputs`: Inputs dict with consumed query params removed so `POST`/`PUT`/`PATCH`
          only sends body fields in the JSON payload.
        """
        working_inputs = copy.deepcopy(inputs) if isinstance(inputs, dict) else {}
        specs, static_values = self.extract_specs_from_tool(tool_def)
        data = (tool_def.get("data") if isinstance(tool_def, dict) and isinstance(tool_def.get("data"), dict) else {})
        mapping = (
            {str(k): str(v) for k, v in data["mapping"].items()}
            if isinstance(data.get("mapping"), dict)
            else {}
        )

        eff_method = (
            str(method or (tool_def.get("connection", {}).get("method") if isinstance(tool_def, dict) else "GET"))
            .strip()
            .upper()
        )

        base_without_query, raw_url_query = self.split_url_and_template_query(url)
        consumed: Set[str] = set()
        missing_required: List[str] = []
        pairs: List[Tuple[str, str]] = []

        def _lookup_input(param_key: str) -> Tuple[bool, Any, Set[str]]:
            matched_keys: Set[str] = set()
            candidates = [param_key]
            for src_k, dst_k in mapping.items():
                if dst_k == param_key and src_k not in candidates:
                    candidates.append(src_k)
            if param_key in mapping and mapping[param_key] not in candidates:
                candidates.append(mapping[param_key])
            for ck in candidates:
                if ck in working_inputs:
                    matched_keys.add(ck)
                    return True, working_inputs[ck], matched_keys
            return False, None, matched_keys

        # 1. Process existing query string on `url` (both literal `a=1` and template `status={status}`)
        if raw_url_query:
            for raw_part in raw_url_query.split("&"):
                if not raw_part:
                    continue
                if "=" in raw_part:
                    qk_raw, qv_raw = raw_part.split("=", 1)
                else:
                    qk_raw, qv_raw = raw_part, ""

                whole_m = _PLACEHOLDER_RE.fullmatch(qv_raw)
                if whole_m:
                    ph_name = whole_m.group(1)
                    sp = specs.get(ph_name)
                    found, val, used_keys = _lookup_input(ph_name)
                    consumed.update(used_keys)
                    consumed.add(ph_name)
                    if not found and sp and sp.has_default:
                        found, val = True, sp.default_value
                    if not found or val is None:
                        if sp and sp.required:
                            missing_required.append(ph_name)
                        elif sp and not sp.omit_none and found:
                            pairs.append((qk_raw, ""))
                        continue
                    pairs.extend(self.serialize_param(qk_raw, val, spec=sp))
                elif _INLINE_PLACEHOLDER_RE.search(qv_raw):
                    missing_inline = False

                    def _sub_inline(match: re.Match[str]) -> str:
                        nonlocal missing_inline
                        ph = match.group(1)
                        found_i, val_i, used_i = _lookup_input(ph)
                        consumed.update(used_i)
                        consumed.add(ph)
                        if not found_i or val_i is None:
                            missing_inline = True
                            return ""
                        return self._format_scalar(val_i)

                    rendered_v = _INLINE_PLACEHOLDER_RE.sub(_sub_inline, qv_raw)
                    if not missing_inline:
                        pairs.append((qk_raw, rendered_v))
                else:
                    # Static `k=v` already present in URL
                    decoded_pairs = parse_qsl(raw_part, keep_blank_values=True)
                    if decoded_pairs:
                        pairs.extend(decoded_pairs)

        # 2. Static query values from config
        for sk, sv in static_values.items():
            pairs.extend(self.serialize_param(str(sk), sv))

        # 3. Declared `QueryParamSpec` entries
        already_emitted_qnames = {k for k, _ in pairs}
        for in_name, sp in specs.items():
            if in_name in consumed:
                continue
            found, val, used_keys = _lookup_input(in_name)
            if not found and sp.has_default:
                found, val = True, sp.default_value
            if not found:
                if sp.required:
                    missing_required.append(in_name)
                continue
            if val is None and sp.required and sp.omit_none:
                missing_required.append(in_name)
                continue

            if not sp.keep_in_body:
                consumed.update(used_keys)
                consumed.add(in_name)
            # Override any static default with the same query_name
            if sp.query_name in already_emitted_qnames:
                pairs = [(pk, pv) for pk, pv in pairs if pk != sp.query_name]
            new_p = self.serialize_param(sp.query_name, val, spec=sp)
            pairs.extend(new_p)
            if new_p:
                already_emitted_qnames.add(sp.query_name)

        # 4. Call-time explicit `query_params` dict
        if isinstance(explicit_query_params, dict):
            for eq_k, eq_v in explicit_query_params.items():
                pairs = [(pk, pv) for pk, pv in pairs if pk != str(eq_k)]
                pairs.extend(self.serialize_param(str(eq_k), eq_v))

        # 5. Optional automatic routing of all non-path inputs on GET/DELETE/HEAD
        if self.route_unconsumed_to_query_for_bodyless_methods and eff_method not in (
            "POST",
            "PUT",
            "PATCH",
        ):
            skip_keys = (path_consumed_keys or set()) | consumed
            for k, v in list(working_inputs.items()):
                if k in skip_keys:
                    continue
                target_q = mapping.get(k, k)
                pairs.extend(self.serialize_param(target_q, v))
                consumed.add(k)

        remaining = {k: v for k, v in working_inputs.items() if k not in consumed}

        # Build query_dict representation (collapse singletons, list for multi-values)
        q_dict: Dict[str, Any] = {}
        for qk, qv in pairs:
            if qk in q_dict:
                if isinstance(q_dict[qk], list):
                    q_dict[qk].append(qv)
                else:
                    q_dict[qk] = [q_dict[qk], qv]
            else:
                q_dict[qk] = qv

        encoded_qs = self.encode_query_pairs(pairs)
        if encoded_qs:
            split_base = urlsplit(base_without_query)
            final_url = urlunsplit(
                (split_base.scheme, split_base.netloc, split_base.path, encoded_qs, split_base.fragment)
            )
        else:
            final_url = base_without_query

        return ResolvedQueryResult(
            url=final_url,
            base_url_without_query=base_without_query,
            query_pairs=pairs,
            query_dict=q_dict,
            remaining_inputs=remaining,
            consumed_keys=consumed,
            missing_required=missing_required,
        )


QueryParamHandler = UrlQueryParameterHandler
UrlQueryParamBuilder = UrlQueryParameterHandler

__all__ = [
    "QueryParamHandler",
    "QueryParamSpec",
    "ResolvedQueryResult",
    "UrlQueryParamBuilder",
    "UrlQueryParameterHandler",
]
