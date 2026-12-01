import json
import os
from typing import Any, Callable, Dict, List, Optional, Union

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
        normalize_tags,
        normalize_tool_errors,
        parse_tags,
        upload_tools,
    )
except ImportError:
    from .tool_registry_client import (
        ToolRegistryClient,
        normalize_tags,
        normalize_tool_errors,
        parse_tags,
        upload_tools,
    )

SOURCE_ALIASES = {
    "valkey": "redis",
    "mongo": "mongodb",
    "postgre": "postgres",
    "postgresql": "postgres",
    "pg": "postgres",
    "gcp_firestore": "firestore",
    "google_firestore": "firestore",
}


class ToolRegistry:
    """Expose a list of API tools loaded from JSON, Redis, MongoDB/Firestore or PostgreSQL.

    Call init() once at server start-up (the constructor does it for you).
    """

    def __init__(self, source: str, **options: Any):
        self.tools: list[dict] = []
        self.source = source
        self.options = options
        self.init(source, **options)

    # ------------------------------------------------------------------ init
    def init(self, source: str, **o: Any) -> None:
        """source: 'json' | 'redis' | 'mongodb' ('mongo') | 'firestore' | 'postgres' ('postgre') | 'memory'
        json      -> path=...
        redis     -> client=<redis.Redis>, collection='tools'  (hash name -> json, or a JSON string key)
        mongodb   -> collection=<pymongo collection>
        firestore -> collection=<firestore CollectionReference>
        postgres  -> conn=<psycopg connection>, table='tools' (jsonb column 'definition')
        Optional for search: embed_fn=callable(str) -> list[float], vector_column='embedding'
        """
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
        self.tools = [self._normalize(dict(t)) for t in loaders[norm_source](o)]

    def _load_memory(self, o):
        return list(o.get("tools", []))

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
        path = o["path"]
        if os.path.isdir(path):
            tools = []
            seen_names = set()
            deduplicate = o.get("deduplicate", True)
            for root, dirs, files in os.walk(path):
                dirs.sort()
                for fname in sorted(files):
                    if not fname.endswith(".json"):
                        continue
                    fpath = os.path.join(root, fname)
                    with open(fpath, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    for tool in self._extract_tools_from_data(data):
                        name = tool.get("identity", {}).get("name")
                        if deduplicate and name:
                            if name in seen_names:
                                continue
                            seen_names.add(name)
                        tools.append(tool)
            return tools

        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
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
    def _normalize(tool: dict) -> dict:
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

        if GatewayConfigManager is not None:
            GatewayConfigManager.normalize_tool_strategies(tool)
        else:
            tool.setdefault("throttling", {"enabled": False, "scopes": {}})
            tool.setdefault("rate_limiting", {"enabled": False, "scopes": {}})
            tool.setdefault("idempotency", {"enabled": False, "scopes": []})
        if SchemaController is not None:
            SchemaController.normalize_tool_schema(tool)
        return tool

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
    def search(self, query: str, limit: int = 10) -> dict:
        """Semantic search through a pgvector index (needs conn + embed_fn),
        otherwise falls back to name/description/tags text matching."""
        conn, embed = self.options.get("conn"), self.options.get("embed_fn")
        if self.source == "postgres" and conn and embed:
            table = self.options.get("table", "tools")
            col = self.options.get("vector_column", "embedding")
            vec = "[" + ",".join(str(x) for x in embed(query)) + "]"
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT definition FROM {table} ORDER BY {col} <=> %s::vector LIMIT %s",
                    (vec, limit),
                )
                rows = [r[0] if isinstance(r[0], dict) else json.loads(r[0]) for r in cur.fetchall()]
            return {"tools": [self._normalize(dict(r)) for r in rows]}
        q = query.lower()
        hits = [
            t
            for t in self.tools
            if q in t["identity"]["name"].lower()
            or q in t["identity"].get("description", "").lower()
            or q in t["identity"].get("tags", "").lower()
        ]
        return {"tools": hits[:limit]}


__all__ = [
    "ToolRegistry",
    "ToolRegistryClient",
    "normalize_tags",
    "normalize_tool_errors",
    "parse_tags",
    "upload_tools",
]
