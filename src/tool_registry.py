import json
import os
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Union

try:
    import yaml
except ImportError:
    yaml = None

try:
    from gateway_config_manager import GatewayConfigManager
except ImportError:
    try:
        from .gateway_config_manager import GatewayConfigManager
    except ImportError:
        GatewayConfigManager = None  # type: ignore[assignment,misc]

try:
    from schema_controller import SchemaController
except ImportError:
    try:
        from .schema_controller import SchemaController
    except ImportError:
        SchemaController = None  # type: ignore[assignment,misc]

try:
    from tool_registry_client import (
        ToolRegistryClient,
        cosine_similarity,
        normalize_tags,
        normalize_tool_errors,
        parse_tags,
        resolve_default_embed_fn,
        resolve_tool_execution_error,
        upload_tools,
    )
except ImportError:
    try:
        from .tool_registry_client import (
            ToolRegistryClient,
            cosine_similarity,
            normalize_tags,
            normalize_tool_errors,
            parse_tags,
            resolve_default_embed_fn,
            resolve_tool_execution_error,
            upload_tools,
        )
    except ImportError:
        ToolRegistryClient = None  # type: ignore[assignment,misc]
        upload_tools = None  # type: ignore[assignment,misc]
        cosine_similarity = None  # type: ignore[assignment,misc]
        resolve_default_embed_fn = None  # type: ignore[assignment,misc]

        def parse_tags(raw_tags: Any) -> List[str]:
            """Parses comma-separated or iterable tags into a deduplicated list."""
            if raw_tags is None:
                return []
            items: Iterable[Any]
            if isinstance(raw_tags, str):
                items = [raw_tags]
            elif isinstance(raw_tags, (list, tuple, set)):
                items = raw_tags
            else:
                items = [str(raw_tags)]
            seen: set[str] = set()
            result: List[str] = []
            for item in items:
                for token in str(item).split(","):
                    cleaned = token.strip()
                    if cleaned and cleaned.lower() not in seen:
                        seen.add(cleaned.lower())
                        result.append(cleaned)
            return result

        def normalize_tags(
            raw_tags: Any,
            *,
            extra_tags: Any = None,
            default_tags: Any = "",
        ) -> str:
            """Normalizes tags into a canonical comma-separated string."""
            combined = parse_tags(raw_tags)
            seen = {t.lower() for t in combined}
            for extra in parse_tags(extra_tags):
                if extra.lower() not in seen:
                    seen.add(extra.lower())
                    combined.append(extra)
            if not combined and default_tags:
                combined = parse_tags(default_tags)
            return ",".join(combined)

        def normalize_tool_errors(raw_errors: Any) -> Dict[str, Any]:
            """Normalizes declarative tool error mappings into a string-keyed dictionary."""
            if raw_errors is None:
                return {}
            if isinstance(raw_errors, dict):
                return {
                    str(k).strip(): v
                    for k, v in raw_errors.items()
                    if str(k).strip()
                }
            if isinstance(raw_errors, list):
                normalized: Dict[str, Any] = {}
                for entry in raw_errors:
                    if not isinstance(entry, dict):
                        continue
                    key = (
                        entry.get("status_code")
                        if entry.get("status_code") is not None
                        else (
                            entry.get("status")
                            if entry.get("status") is not None
                            else entry.get("code")
                        )
                    )
                    if key is None:
                        continue
                    rest = {
                        k: v
                        for k, v in entry.items()
                        if k not in ("status_code", "status")
                    }
                    if set(rest.keys()) in ({"message"}, {"description"}):
                        normalized[str(key).strip()] = next(iter(rest.values()))
                    else:
                        normalized[str(key).strip()] = rest
                return normalized
            return {}

        def resolve_tool_execution_error(
            tool_def: Optional[Dict[str, Any]],
            *,
            status_code: int,
            response_data: Any = None,
            transport_error: Optional[str] = None,
            inputs: Optional[Dict[str, Any]] = None,
        ) -> Dict[str, Any]:
            """Resolves structured error descriptions from a tool definition and HTTP response."""
            tool = tool_def or {}
            raw_errors = tool.get("errors")
            if raw_errors is None and isinstance(tool.get("data"), dict):
                raw_errors = tool["data"].get("errors")
            errors_map = normalize_tool_errors(raw_errors)

            api_error: Optional[str] = None
            upstream_code: Optional[str] = None
            if isinstance(response_data, dict):
                raw_code = (
                    response_data.get("error_code")
                    or response_data.get("code")
                    or response_data.get("errorCode")
                )
                if raw_code is not None:
                    upstream_code = str(raw_code).strip()
                for msg_key in ("message", "detail", "error_description", "error"):
                    val = response_data.get(msg_key)
                    if isinstance(val, str) and val.strip():
                        api_error = val.strip()
                        break
            elif isinstance(response_data, str) and response_data.strip():
                api_error = response_data.strip()

            matched: Any = None
            matched_code: Optional[str] = upstream_code
            if upstream_code and upstream_code in errors_map:
                matched = errors_map[upstream_code]
            elif str(status_code) in errors_map:
                matched = errors_map[str(status_code)]
            elif f"{status_code // 100}xx" in errors_map:
                matched = errors_map[f"{status_code // 100}xx"]
            elif "default" in errors_map:
                matched = errors_map["default"]

            ctx: Dict[str, Any] = {
                "status_code": status_code,
                "http_code": status_code,
            }
            if inputs:
                ctx.update(inputs)

            def _interp(template: str) -> str:
                return re.sub(
                    r"\{([a-zA-Z0-9_.\-]+)\}",
                    lambda m: str(ctx[m.group(1)]) if m.group(1) in ctx and ctx[m.group(1)] is not None else m.group(0),
                    template,
                )

            details: Optional[Dict[str, Any]] = None
            description: Optional[str] = None
            if isinstance(matched, str):
                description = _interp(matched)
            elif isinstance(matched, dict):
                raw_desc = matched.get("description") or matched.get("message") or matched.get("error")
                if isinstance(raw_desc, str):
                    description = _interp(raw_desc)
                if matched.get("code") or matched.get("error_code"):
                    matched_code = str(matched.get("code") or matched.get("error_code"))
                extra = {
                    k: v
                    for k, v in matched.items()
                    if k not in ("description", "message", "error")
                }
                if extra:
                    details = extra

            fallback_msg = (
                description
                or transport_error
                or api_error
                or f"HTTP {status_code} error"
            )
            out: Dict[str, Any] = {
                "error": description or transport_error or api_error or fallback_msg,
                "error_description": fallback_msg,
                "error_code": matched_code or f"http_{status_code}",
            }
            if details is not None:
                out["error_details"] = details
            if api_error is not None:
                out["api_error"] = api_error
            return out

SOURCE_ALIASES = {
    "valkey": "redis",
    "mongo": "mongodb",
    "postgre": "postgres",
    "postgresql": "postgres",
    "pg": "postgres",
    "gcp_firestore": "firestore",
    "google_firestore": "firestore",
    "yaml": "json",
    "yml": "json",
    "file": "json",
}


try:
    from policy_store import PolicyStore
except ImportError:
    try:
        from policy import PolicyStore
    except ImportError:
        try:
            from .policy_store import PolicyStore
        except ImportError:
            try:
                from .policy import PolicyStore
            except ImportError:
                PolicyStore = None  # type: ignore[assignment,misc]

class ToolRegistry:
    """Expose a list of API tools loaded from JSON, Redis, MongoDB/Firestore or PostgreSQL.

    Call init() once at server start-up (the constructor does it for you).
    """

    def __init__(self, source: str, *, policy_store: Any = None, **options: Any):
        self.policy_store = policy_store
        self.tools: list[dict] = []
        self.source = source
        self.options = options
        self.init(source, policy_store=policy_store, **options)

    # ------------------------------------------------------------------ init
    def init(self, source: str, *, policy_store: Any = None, **o: Any) -> None:
        """source: 'json' | 'redis' | 'mongodb' ('mongo') | 'firestore' | 'postgres' ('postgre') | 'memory'
        json      -> path=...
        redis     -> client=<redis.Redis>, collection='tools'  (hash name -> json, or a JSON string key)
        mongodb   -> collection=<pymongo collection>
        firestore -> collection=<firestore CollectionReference>
        postgres  -> conn=<psycopg connection>, table='tools' (jsonb column 'definition')
        Optional for search: embed_fn=callable(str) -> list[float], vector_column='embedding'
        """
        if policy_store is not None:
            self.policy_store = policy_store
        norm_source = str(source or "").strip().lower()
        norm_source = SOURCE_ALIASES.get(norm_source, norm_source)
        loaders = {
            "json": self._load_json,
            "redis": self._load_redis,
            "mongodb": self._load_mongo,
            "firestore": self._load_firestore,
            "postgres": self._load_postgres,
            "memory": self._load_memory,
        }
        if norm_source not in loaders:
            raise ValueError(f"Unsupported source: {source}")
        self.source, self.options = norm_source, o
        self.tools = [self._normalize(dict(t), policy_store=self.policy_store) for t in loaders[norm_source](o)]
        if self.policy_store is not None:
            for t in self.tools:
                name = t.get("identity", {}).get("name")
                if name:
                    self.policy_store.ensure_tool_policy(name)

    def _load_memory(self, o):
        tools = o.get("tools")
        if tools is None:
            tools = o.get("initial_tools")
        if tools is None and isinstance(o.get("options"), dict):
            tools = o.get("options", {}).get("tools") or o.get("options", {}).get("initial_tools")
        return list(tools or [])

    @staticmethod
    def _extract_tools_from_data(data: Any) -> list[dict]:
        if isinstance(data, list):
            return [t for t in data if isinstance(t, dict)]
        if isinstance(data, dict):
            if "tools" in data and isinstance(data["tools"], list):
                return [t for t in data["tools"] if isinstance(t, dict)]
            if "identity" in data or "connection" in data:
                return [data]
        return []

    def _load_json(self, o):
        def _read_data_file(filepath: str) -> Any:
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read()
            if filepath.endswith((".yaml", ".yml")) and yaml is not None:
                return yaml.safe_load(content)
            try:
                return json.loads(content)
            except Exception:
                if yaml is not None:
                    return yaml.safe_load(content)
                raise

        path = o["path"]
        if os.path.isdir(path):
            tools = []
            seen_names = set()
            deduplicate = o.get("deduplicate", True)
            for root, dirs, files in os.walk(path):
                dirs.sort()
                for fname in sorted(files):
                    if not fname.endswith((".json", ".yaml", ".yml")):
                        continue
                    fpath = os.path.join(root, fname)
                    data = _read_data_file(fpath)
                    for tool in self._extract_tools_from_data(data):
                        name = tool.get("identity", {}).get("name")
                        if deduplicate and name:
                            if name in seen_names:
                                continue
                            seen_names.add(name)
                        tools.append(tool)
            return tools

        data = _read_data_file(path)
        return self._extract_tools_from_data(data)

    def _load_redis(self, o):
        client, key = o["client"], o.get("collection", "tools")
        kind = client.type(key)
        kind = kind.decode() if isinstance(kind, bytes) else kind
        if kind == "hash":
            return [json.loads(v) for v in client.hvals(key)]
        raw = client.get(key)
        return json.loads(raw).get("tools", []) if raw else []

    def _load_mongo(self, o):
        docs = []
        for doc in o["collection"].find():
            d = dict(doc)
            d.pop("_id", None)
            if "tools" in d and isinstance(d["tools"], list):
                docs.extend(d["tools"])
            else:
                docs.append(d)
        return docs

    def _load_firestore(self, o):
        docs = []
        for snap in o["collection"].stream():
            d = snap.to_dict() or {}
            if "tools" in d and isinstance(d["tools"], list):
                docs.extend(d["tools"])
            else:
                docs.append(d)
        return docs

    def _load_postgres(self, o):
        table = o.get("table", "tools")
        with o["conn"].cursor() as cur:
            cur.execute(f"SELECT definition FROM {table} ORDER BY definition->'identity'->>'name'")
            return [r[0] if isinstance(r[0], dict) else json.loads(r[0]) for r in cur.fetchall()]

    # ------------------------------------------------------------ annotations
    @staticmethod
    def _normalize(tool: dict, policy_store: Any = None) -> dict:
        """Ensure identity.tags, errors, annotations, and gateway strategy blocks exist."""
        ident = dict(tool.get("identity") or {})
        ident["tags"] = normalize_tags(ident.get("tags"))
        tool["identity"] = ident

        raw_errors = tool.get("errors")
        if raw_errors is None and isinstance(tool.get("data"), dict) and "errors" in tool["data"]:
            raw_errors = tool["data"].get("errors")
        tool["errors"] = normalize_tool_errors(raw_errors)

        a = dict(tool.get("annotations") or {})

        a.setdefault("title", ident.get("name", ""))
        a.setdefault("readOnlyHint", tool.get("connection", {}).get("method", "GET").upper() == "GET")
        a.setdefault("destructiveHint", False)
        a.setdefault("idempotentHint", False)
        a.setdefault("openWorldHint", False)
        a.setdefault("requireHITLHint", True)

        tool["annotations"] = a

        t_id = tool.get("tool_id") or tool.get("id") or ident.get("tool_id") or ident.get("id") or ident.get("name")
        if t_id:
            s_id = str(t_id).strip()
            tool["tool_id"] = s_id
            tool["id"] = s_id
            ident["tool_id"] = s_id
            ident["id"] = s_id

        if GatewayConfigManager is not None:
            GatewayConfigManager.normalize_tool_strategies(tool)
        else:
            tool.setdefault("throttling", {"enabled": False, "scopes": {}})
            tool.setdefault("rate_limiting", {"enabled": False, "scopes": {}})
            tool.setdefault("idempotency", {"enabled": False, "scopes": []})
        if SchemaController is not None:
            SchemaController.normalize_tool_schema(tool)

        t_name = ident.get("name")
        if policy_store is not None and t_name:
            try:
                policy_store.ensure_tool_policy(t_name)
            except Exception as _exc:
                pass

        return tool

    def get_tool(self, name: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single tool definition by identity.name or tool_id (case-insensitive)."""
        clean = str(name or "").strip().lower()
        if not clean:
            return None
        for t in self.tools:
            tname = (t.get("identity") or {}).get("name") or t.get("name")
            if tname and str(tname).strip().lower() == clean:
                return t
        for t in self.tools:
            tid = t.get("tool_id") or t.get("id") or (t.get("identity") or {}).get("tool_id") or (t.get("identity") or {}).get("id")
            if tid and str(tid).strip().lower() == clean:
                return t
        return None

    def get_tool_by_id(self, tool_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single tool definition by tool_id, id, or name (case-insensitive)."""
        clean = str(tool_id or "").strip().lower()
        if not clean:
            return None
        for t in self.tools:
            tid = t.get("tool_id") or t.get("id") or (t.get("identity") or {}).get("tool_id") or (t.get("identity") or {}).get("id")
            if tid and str(tid).strip().lower() == clean:
                return t
        for t in self.tools:
            tname = (t.get("identity") or {}).get("name") or t.get("name")
            if tname and str(tname).strip().lower() == clean:
                return t
        return None

    def find_matching_tool(self, url: str, method: str = "GET") -> Optional[Dict[str, Any]]:
        """Finds a registered tool whose connection url/template matches the target url."""
        if not url:
            return None
        from urllib.parse import urlparse
        target_parsed = urlparse(url)
        target_path = target_parsed.path.rstrip("/")
        m_upper = method.strip().upper()
        for t in self.tools:
            conn = t.get("connection") or {}
            tool_method = str(conn.get("method") or "GET").strip().upper()
            if tool_method != m_upper:
                continue
            tool_url = str(conn.get("url") or "")
            tool_parsed = urlparse(tool_url)
            if tool_parsed.netloc and target_parsed.netloc and tool_parsed.netloc.lower() != target_parsed.netloc.lower():
                continue
            t_path = tool_parsed.path.rstrip("/")
            pattern = re.sub(r"\{\{?[a-zA-Z0-9_\-\.]+\}\}?", r"[^/]+", t_path)
            if re.fullmatch(pattern, target_path) or t_path == target_path:
                return t
        return None

    # ------------------------------------------------------------------- list
    def list(self, limit: Optional[int] = None, offset: int = 0) -> dict:
        """Return all tools, optionally paginated (offset = starting index)."""
        end = None if limit is None else offset + limit
        return {"tools": self.tools[offset:end], "total": len(self.tools), "offset": offset}

    # ----------------------------------------------------------------- filter
    def filter(
        self,
        name: Optional[str] = None,
        auth: Optional[bool] = None,
        params: Optional[List[str]] = None,
        annotations: Optional[Dict[str, Any]] = None,
        tags: Optional[Union[str, List[str]]] = None,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> dict:
        """name: case-insensitive substring; auth: tool has api_key/api_secret;
        params: all names must be among the tool inputs;
        annotations: all key/value pairs must match tool['annotations'];
        tags: comma-separated string or list of tags that must all appear in identity['tags']."""
        req_tags = {tok.lower() for tok in parse_tags(tags)} if tags else set()
        out = []
        for t in self.tools:
            ident = t.get("identity", {})
            a, conn = t.get("annotations", {}), t.get("connection", {})
            if name and name.lower() not in ident.get("name", "").lower():
                continue
            if auth is not None and bool(conn.get("api_key") or conn.get("api_secret")) != auth:
                continue
            if params and not set(params) <= set(t.get("data", {}).get("input", {})):
                continue
            if req_tags:
                tool_tags = {tok.lower() for tok in parse_tags(ident.get("tags", ""))}
                if not req_tags <= tool_tags:
                    continue
            if annotations and not all(
                k in a
                and a[k] == v
                and (type(a[k]) is type(v) if isinstance(v, bool) or isinstance(a[k], bool) else True)
                for k, v in annotations.items()
            ):
                continue
            out.append(t)
        end = None if limit is None else offset + limit
        return {"tools": out[offset:end], "total": len(out), "offset": offset}

    # ----------------------------------------------------------------- search
    def search(
        self,
        query: Optional[str] = None,
        limit: int = 10,
        offset: int = 0,
        name: Optional[str] = None,
        tags: Optional[Union[str, List[str]]] = None,
        method: Optional[str] = None,
        category: Optional[str] = None,
        group: Optional[str] = None,
        author: Optional[str] = None,
        editor: Optional[str] = None,
        version: Optional[str] = None,
        block: Optional[str] = None,
        blocks: Optional[List[str]] = None,
        **keys: Any,
    ) -> dict:
        """Search tools matching a semantic query or key filters (name, tags, method, etc.).
        Supports block projection (block='connection') to retrieve specific blocks."""
        conn = self.options.get("conn")
        if self.source == "postgres" and conn:
            table = self.options.get("table", "tools")
            col = self.options.get("vector_column", "embedding")
            where_clauses: List[str] = []
            params: List[Any] = []

            if name:
                where_clauses.append("name ILIKE %s")
                params.append(f"%{name}%")
            if tags:
                tag_list = parse_tags(tags)
                for t in tag_list:
                    where_clauses.append("tags ILIKE %s")
                    params.append(f"%{t}%")
            if method:
                where_clauses.append("method = %s")
                params.append(method.strip().upper())
            if category:
                where_clauses.append("category ILIKE %s")
                params.append(f"%{category}%")
            if group:
                where_clauses.append('"group" ILIKE %s')
                params.append(f"%{group}%")
            if author:
                where_clauses.append("author ILIKE %s")
                params.append(f"%{author}%")
            if editor:
                where_clauses.append("editor ILIKE %s")
                params.append(f"%{editor}%")
            if version:
                where_clauses.append("version ILIKE %s")
                params.append(f"%{version}%")

            target_blocks: List[str] = [block] if block else (list(blocks) if blocks else [])
            if ToolRegistryClient is not None:
                for b in target_blocks:
                    ToolRegistryClient._validate_column_or_block(b)

            if target_blocks:
                quoted_cols = [
                    ToolRegistryClient._quote_ident(b) if ToolRegistryClient is not None else f'"{b}"'
                    for b in target_blocks
                ]
                select_clause = f"name, {', '.join(quoted_cols)}"
            else:
                select_clause = "definition"

            order_by = "name ASC"
            if query:
                embed = self.options.get("embed_fn")
                if embed is not None:
                    vec = embed(query)
                    vec_str = "[" + ",".join(str(float(x)) for x in vec) + "]"
                    order_by = f"{col} <=> %s::vector"
                    params.append(vec_str)
                else:
                    where_clauses.append("(name ILIKE %s OR description ILIKE %s OR tags ILIKE %s)")
                    params.extend([f"%{query}%", f"%{query}%", f"%{query}%"])

            where_str = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
            sql = f"SELECT {select_clause} FROM {table} {where_str} ORDER BY {order_by} LIMIT %s OFFSET %s"
            params.extend([limit, offset])

            with conn.cursor() as cur:
                cur.execute(sql, tuple(params))
                rows = cur.fetchall()

            if target_blocks:
                results: List[Dict[str, Any]] = []
                for row in rows:
                    item: Dict[str, Any] = {"name": row[0]}
                    for idx, b in enumerate(target_blocks, start=1):
                        raw_val = row[idx]
                        if isinstance(raw_val, str) and (raw_val.startswith("{") or raw_val.startswith("[")):
                            try:
                                item[b] = json.loads(raw_val)
                            except Exception:
                                item[b] = raw_val
                        else:
                            item[b] = raw_val
                    results.append(item)
                return {"tools": results, "total": len(results), "offset": offset, "limit": limit}
            else:
                loaded_tools: List[Dict[str, Any]] = []
                for r in rows:
                    defn = r[0] if isinstance(r[0], dict) else json.loads(r[0])
                    loaded_tools.append(self._normalize(dict(defn)))
                return {"tools": loaded_tools, "total": len(loaded_tools), "offset": offset, "limit": limit}

        # In-memory search fallback
        matching: List[Dict[str, Any]] = []
        req_tags = {tok.lower() for tok in parse_tags(tags)} if tags else set()
        for t in self.tools:
            ident = t.get("identity") or {}
            conn_block = t.get("connection") or {}
            if name and name.lower() not in ident.get("name", "").lower():
                continue
            if req_tags:
                tool_tags = {tok.lower() for tok in parse_tags(ident.get("tags", ""))}
                if not req_tags <= tool_tags:
                    continue
            if method and conn_block.get("method", "GET").upper() != method.strip().upper():
                continue
            if category and category.lower() not in ident.get("category", "").lower():
                continue
            if group and group.lower() not in ident.get("group", "").lower():
                continue
            if author and author.lower() not in ident.get("author", "").lower():
                continue
            if editor and editor.lower() not in ident.get("editor", "").lower():
                continue
            if version and version.lower() not in ident.get("version", "").lower():
                continue
            if keys:
                matched_all = True
                for k, v in keys.items():
                    if t.get(k) != v and ident.get(k) != v:
                        matched_all = False
                        break
                if not matched_all:
                    continue
            matching.append(t)

        total = len(matching)
        if query:
            embed = self.options.get("embed_fn")
            if embed is not None and cosine_similarity is not None:
                qvec = embed(query)
                scored = []
                for t in matching:
                    tvec = t.get("embedding")
                    sim = cosine_similarity(qvec, tvec) if isinstance(tvec, list) else 0.0
                    scored.append((sim, t))
                scored.sort(key=lambda x: x[0], reverse=True)
                matching = [t for _, t in scored]
            else:
                q = query.lower()
                matching = [
                    t for t in matching
                    if q in (t.get("identity") or {}).get("name", "").lower()
                    or q in (t.get("identity") or {}).get("description", "").lower()
                    or q in (t.get("identity") or {}).get("tags", "").lower()
                ]
        else:
            matching.sort(key=lambda t: (t.get("identity") or {}).get("name", ""))

        end = None if limit is None else offset + limit
        sliced = matching[offset:end]
        if block or blocks:
            if ToolRegistryClient is not None:
                projected = ToolRegistryClient._project_blocks(sliced, block=block, blocks=blocks)
            else:
                req_b = [block] if block else list(blocks or [])
                projected = []
                for t in sliced:
                    item = {"name": (t.get("identity") or {}).get("name", "")}
                    for b in req_b:
                        item[b] = t.get(b)
                    projected.append(item)
            return {"tools": projected, "total": total, "offset": offset, "limit": limit}
        return {"tools": sliced, "total": total, "offset": offset, "limit": limit}


__all__ = [
    "ToolRegistry",
    "ToolRegistryClient",
    "normalize_tags",
    "normalize_tool_errors",
    "parse_tags",
    "resolve_default_embed_fn",
    "resolve_tool_execution_error",
    "upload_tools",
]
