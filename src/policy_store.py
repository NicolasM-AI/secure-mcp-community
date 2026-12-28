"""
Multi-Backend Policy Store for Secure MCP (`policy_store.py`).

Provides persistent storage, retrieval, lifecycle, and serialization of:
- `GlobalPolicy`: Server-wide security constraints (registry-only, disable_call_api,
  authentication requirements, rate limits, sensitive keys).
- `ToolPolicy`: Per-tool security constraints (custom inputs/headers, HITL gating,
  triggers, masking, execution hints).

Supported Datastore Backends:
- `"memory"`: In-memory dictionary store with thread-safe `threading.RLock` (default).
- `"redis"` / `"valkey"`: High-performance key-value & hash store using JSON serialization.
- `"postgres"` / `"postgresql"` / `"pg"`: Relational PostgreSQL JSONB storage with auto-created tables.
- `"mongodb"` / `"mongo"`: Document-based MongoDB collections.
- `"firestore"` / `"gcp_firestore"`: Google Cloud Firestore document collections.
"""

from __future__ import annotations

import copy
import json
import logging
from pathlib import Path
import threading
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Union

try:
    import yaml
except ImportError:
    yaml = None

if TYPE_CHECKING:
    from policy import GlobalPolicy, ToolPolicy

logger = logging.getLogger("secure-mcp.policy_store")

BACKEND_ALIASES: Dict[str, str] = {
    "memory": "memory",
    "in_memory": "memory",
    "inmemory": "memory",
    "redis": "redis",
    "valkey": "redis",
    "postgres": "postgres",
    "postgresql": "postgres",
    "postgre": "postgres",
    "pg": "postgres",
    "mongo": "mongodb",
    "mongodb": "mongodb",
    "firestore": "firestore",
    "gcp_firestore": "firestore",
    "google_firestore": "firestore",
}


def normalize_backend_name(backend: Optional[str]) -> str:
    """Normalizes backend name alias to canonical form."""
    raw = str(backend or "memory").strip().lower()
    return BACKEND_ALIASES.get(raw, raw)


def _get_global_policy_cls() -> Any:
    """Lazily imports and returns GlobalPolicy class to avoid circular imports."""
    try:
        from policy import GlobalPolicy
        return GlobalPolicy
    except ImportError:
        from .policy import GlobalPolicy
        return GlobalPolicy


def _get_tool_policy_cls() -> Any:
    """Lazily imports and returns ToolPolicy class to avoid circular imports."""
    try:
        from policy import ToolPolicy
        return ToolPolicy
    except ImportError:
        from .policy import ToolPolicy
        return ToolPolicy


class PolicyStore:
    """
    Multi-backend persistence store for `GlobalPolicy` and `ToolPolicy`.
    Supports `"memory"`, `"redis"` / `"valkey"`, `"postgres"`, `"mongodb"`, and `"firestore"`.
    """

    def __init__(
        self,
        backend: str = "memory",
        *,
        redis_client: Any = None,
        redis_url: Optional[str] = None,
        postgres_conn: Any = None,
        postgres_dsn: Optional[str] = None,
        mongo_collection: Any = None,
        mongo_client: Any = None,
        mongo_uri: Optional[str] = None,
        mongo_database: str = "secure_mcp",
        firestore_collection: Any = None,
        firestore_client: Any = None,
        global_table_name: str = "global_policies",
        tool_table_name: str = "tool_policies",
        default_global_policy: Optional[Any] = None,
    ) -> None:
        self.backend = normalize_backend_name(backend)
        self.global_table_name = str(global_table_name or "global_policies").strip()
        self.tool_table_name = str(tool_table_name or "tool_policies").strip()
        self._lock = threading.RLock()

        global_cls = _get_global_policy_cls()

        # In-memory store
        self._global_policy: Any = (
            default_global_policy
            if default_global_policy is not None
            else global_cls(
                name="default_global_policy",
                registry_only=True,
                disable_call_api=False,
                call_api_restricted_to_registry=True,
                require_authentication=True,
            )
        )
        self._tool_policies: Dict[str, Any] = {}

        # ------------------------------------------------------------- Redis
        self._redis = redis_client
        if self.backend == "redis" and self._redis is None and redis_url:
            import redis
            self._redis = redis.from_url(redis_url, decode_responses=True)

        # ---------------------------------------------------------- Postgres
        self._postgres_conn = postgres_conn
        if self.backend == "postgres" and self._postgres_conn is None and postgres_dsn:
            import psycopg2
            self._postgres_conn = psycopg2.connect(postgres_dsn)
            self._ensure_postgres_tables()

        # ----------------------------------------------------------- MongoDB
        self._mongo_col = mongo_collection
        self._mongo_global_col: Any = None
        if self.backend == "mongodb":
            if self._mongo_col is None:
                if mongo_client is None and mongo_uri:
                    import pymongo
                    mongo_client = pymongo.MongoClient(mongo_uri)
                if mongo_client is not None:
                    db = mongo_client[mongo_database] if hasattr(mongo_client, "__getitem__") else mongo_client.get_default_database()
                    self._mongo_col = db[self.tool_table_name]
                    self._mongo_global_col = db[self.global_table_name]
            else:
                db = getattr(self._mongo_col, "database", None)
                if db is not None:
                    self._mongo_global_col = db[self.global_table_name]

        # --------------------------------------------------------- Firestore
        self._firestore_col = firestore_collection
        self._firestore_global_col: Any = None
        if self.backend == "firestore":
            if self._firestore_col is None and firestore_client is not None:
                self._firestore_col = firestore_client.collection(self.tool_table_name)
                self._firestore_global_col = firestore_client.collection(self.global_table_name)
            elif self._firestore_col is not None:
                fs_db = getattr(self._firestore_col, "_client", None)
                if fs_db is not None:
                    self._firestore_global_col = fs_db.collection(self.global_table_name)

    def _ensure_postgres_tables(self) -> None:
        """Creates the Postgres tables for global and tool policies if not existing."""
        if self._postgres_conn is None:
            return
        try:
            with self._postgres_conn.cursor() as cur:
                cur.execute(
                    f"""
                    CREATE TABLE IF NOT EXISTS {self.global_table_name} (
                        policy_id VARCHAR(128) PRIMARY KEY,
                        definition JSONB NOT NULL,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE TABLE IF NOT EXISTS {self.tool_table_name} (
                        tool_name VARCHAR(128) PRIMARY KEY,
                        definition JSONB NOT NULL,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                    """
                )
            self._postgres_conn.commit()
        except Exception as exc:
            logger.warning("Could not auto-create postgres policy tables: %s", exc)

    # =========================================================================
    # Global Policy Management
    # =========================================================================

    def get_global_policy(self) -> Any:
        """Retrieves the active GlobalPolicy."""
        global_cls = _get_global_policy_cls()
        with self._lock:
            # 1. Redis
            if self.backend == "redis" and self._redis is not None:
                raw = self._redis.get(f"{self.global_table_name}:active")
                if raw:
                    try:
                        parsed = json.loads(raw)
                        return global_cls.from_dict(parsed)
                    except Exception as exc:
                        logger.warning("Failed to deserialize global policy from Redis: %s", exc)

            # 2. Postgres
            if self.backend == "postgres" and self._postgres_conn is not None:
                try:
                    with self._postgres_conn.cursor() as cur:
                        cur.execute(f"SELECT definition FROM {self.global_table_name} LIMIT 1;")
                        row = cur.fetchone()
                        if row and row[0]:
                            raw_def = row[0] if isinstance(row[0], dict) else json.loads(row[0])
                            return global_cls.from_dict(raw_def)
                except Exception as exc:
                    logger.warning("Failed to fetch global policy from Postgres: %s", exc)

            # 3. MongoDB
            if self.backend == "mongodb" and self._mongo_global_col is not None:
                try:
                    doc = self._mongo_global_col.find_one({"_id": "active"})
                    if doc and "definition" in doc:
                        raw_def = doc["definition"] if isinstance(doc["definition"], dict) else json.loads(doc["definition"])
                        return global_cls.from_dict(raw_def)
                except Exception as exc:
                    logger.warning("Failed to fetch global policy from MongoDB: %s", exc)

            # 4. Firestore
            if self.backend == "firestore" and self._firestore_global_col is not None:
                try:
                    doc = self._firestore_global_col.document("active").get()
                    if doc.exists:
                        data = doc.to_dict() or {}
                        raw_def = data.get("definition") or data
                        return global_cls.from_dict(raw_def)
                except Exception as exc:
                    logger.warning("Failed to fetch global policy from Firestore: %s", exc)

            # 5. In-Memory
            return self._global_policy

    def set_global_policy(self, policy: Any) -> None:
        """Stores the active GlobalPolicy."""
        global_cls = _get_global_policy_cls()
        if isinstance(policy, dict):
            policy = global_cls.from_dict(policy)

        with self._lock:
            self._global_policy = policy
            policy_dict = policy.to_dict()

            # 1. Redis
            if self.backend == "redis" and self._redis is not None:
                serialized = json.dumps(policy_dict, default=str)
                self._redis.set(f"{self.global_table_name}:active", serialized)

            # 2. Postgres
            if self.backend == "postgres" and self._postgres_conn is not None:
                try:
                    with self._postgres_conn.cursor() as cur:
                        cur.execute(
                            f"""
                            INSERT INTO {self.global_table_name} (policy_id, definition, updated_at)
                            VALUES (%s, %s, CURRENT_TIMESTAMP)
                            ON CONFLICT (policy_id) DO UPDATE SET definition = EXCLUDED.definition, updated_at = CURRENT_TIMESTAMP;
                            """,
                            (policy.policy_id, json.dumps(policy_dict, default=str)),
                        )
                    self._postgres_conn.commit()
                except Exception as exc:
                    logger.warning("Failed to store global policy in Postgres: %s", exc)

            # 3. MongoDB
            if self.backend == "mongodb" and self._mongo_global_col is not None:
                try:
                    self._mongo_global_col.update_one(
                        {"_id": "active"},
                        {"$set": {"policy_id": policy.policy_id, "definition": policy_dict}},
                        upsert=True,
                    )
                except Exception as exc:
                    logger.warning("Failed to store global policy in MongoDB: %s", exc)

            # 4. Firestore
            if self.backend == "firestore" and self._firestore_global_col is not None:
                try:
                    self._firestore_global_col.document("active").set({
                        "policy_id": policy.policy_id,
                        "definition": policy_dict,
                    })
                except Exception as exc:
                    logger.warning("Failed to store global policy in Firestore: %s", exc)

    def delete_global_policy(self) -> bool:
        """Resets the global policy to the default configuration."""
        global_cls = _get_global_policy_cls()
        with self._lock:
            self._global_policy = global_cls(
                name="default_global_policy",
                registry_only=True,
                disable_call_api=False,
                call_api_restricted_to_registry=True,
                require_authentication=True,
            )
            if self.backend == "redis" and self._redis is not None:
                self._redis.delete(f"{self.global_table_name}:active")
            if self.backend == "postgres" and self._postgres_conn is not None:
                try:
                    with self._postgres_conn.cursor() as cur:
                        cur.execute(f"DELETE FROM {self.global_table_name};")
                    self._postgres_conn.commit()
                except Exception as exc:
                    logger.warning("Failed to clear global policy in Postgres: %s", exc)
            if self.backend == "mongodb" and self._mongo_global_col is not None:
                try:
                    self._mongo_global_col.delete_one({"_id": "active"})
                except Exception as exc:
                    logger.warning("Failed to delete global policy in MongoDB: %s", exc)
            if self.backend == "firestore" and self._firestore_global_col is not None:
                try:
                    self._firestore_global_col.document("active").delete()
                except Exception as exc:
                    logger.warning("Failed to delete global policy in Firestore: %s", exc)
            return True

    # =========================================================================
    # Tool Policy Management
    # =========================================================================

    def get_tool_policy(self, tool_name: str) -> Optional[Any]:
        """Retrieves the ToolPolicy for a specific tool, or None if not configured."""
        clean_name = str(tool_name or "").strip()
        if not clean_name:
            return None

        tool_cls = _get_tool_policy_cls()
        with self._lock:
            # 1. Redis
            if self.backend == "redis" and self._redis is not None:
                raw = self._redis.hget(self.tool_table_name, clean_name)
                if raw:
                    try:
                        parsed = json.loads(raw)
                        return tool_cls.from_dict(parsed)
                    except Exception as exc:
                        logger.warning("Failed to deserialize tool policy for '%s' from Redis: %s", clean_name, exc)

            # 2. Postgres
            if self.backend == "postgres" and self._postgres_conn is not None:
                try:
                    with self._postgres_conn.cursor() as cur:
                        cur.execute(
                            f"SELECT definition FROM {self.tool_table_name} WHERE tool_name = %s;",
                            (clean_name,),
                        )
                        row = cur.fetchone()
                        if row and row[0]:
                            raw_def = row[0] if isinstance(row[0], dict) else json.loads(row[0])
                            return tool_cls.from_dict(raw_def)
                except Exception as exc:
                    logger.warning("Failed to fetch tool policy for '%s' from Postgres: %s", clean_name, exc)

            # 3. MongoDB
            if self.backend == "mongodb" and self._mongo_col is not None:
                try:
                    doc = self._mongo_col.find_one({"_id": clean_name})
                    if doc and "definition" in doc:
                        raw_def = doc["definition"] if isinstance(doc["definition"], dict) else json.loads(doc["definition"])
                        return tool_cls.from_dict(raw_def)
                except Exception as exc:
                    logger.warning("Failed to fetch tool policy for '%s' from MongoDB: %s", clean_name, exc)

            # 4. Firestore
            if self.backend == "firestore" and self._firestore_col is not None:
                try:
                    doc = self._firestore_col.document(clean_name).get()
                    if doc.exists:
                        data = doc.to_dict() or {}
                        raw_def = data.get("definition") or data
                        return tool_cls.from_dict(raw_def)
                except Exception as exc:
                    logger.warning("Failed to fetch tool policy for '%s' from Firestore: %s", clean_name, exc)

            # 5. In-Memory
            return self._tool_policies.get(clean_name)

    def set_tool_policy(self, policy: Any, tool_name: Optional[str] = None) -> None:
        """Stores or updates a ToolPolicy."""
        tool_cls = _get_tool_policy_cls()
        if isinstance(policy, dict):
            policy = tool_cls.from_dict(policy, tool_name=tool_name or policy.get("tool_name"))

        clean_name = str(policy.tool_name).strip()
        with self._lock:
            self._tool_policies[clean_name] = policy
            policy_dict = policy.to_dict()

            # 1. Redis
            if self.backend == "redis" and self._redis is not None:
                serialized = json.dumps(policy_dict, default=str)
                try:
                    self._redis.hset(self.tool_table_name, clean_name, serialized)
                except TypeError:
                    self._redis.hset(self.tool_table_name, mapping={clean_name: serialized})

            # 2. Postgres
            if self.backend == "postgres" and self._postgres_conn is not None:
                try:
                    with self._postgres_conn.cursor() as cur:
                        cur.execute(
                            f"""
                            INSERT INTO {self.tool_table_name} (tool_name, definition, updated_at)
                            VALUES (%s, %s, CURRENT_TIMESTAMP)
                            ON CONFLICT (tool_name) DO UPDATE SET definition = EXCLUDED.definition, updated_at = CURRENT_TIMESTAMP;
                            """,
                            (clean_name, json.dumps(policy_dict, default=str)),
                        )
                    self._postgres_conn.commit()
                except Exception as exc:
                    logger.warning("Failed to store tool policy for '%s' in Postgres: %s", clean_name, exc)

            # 3. MongoDB
            if self.backend == "mongodb" and self._mongo_col is not None:
                try:
                    self._mongo_col.update_one(
                        {"_id": clean_name},
                        {"$set": {"tool_name": clean_name, "definition": policy_dict}},
                        upsert=True,
                    )
                except Exception as exc:
                    logger.warning("Failed to store tool policy for '%s' in MongoDB: %s", clean_name, exc)

            # 4. Firestore
            if self.backend == "firestore" and self._firestore_col is not None:
                try:
                    self._firestore_col.document(clean_name).set({
                        "tool_name": clean_name,
                        "definition": policy_dict,
                    })
                except Exception as exc:
                    logger.warning("Failed to store tool policy for '%s' in Firestore: %s", clean_name, exc)

    def ensure_tool_policy(
        self, tool_name: str, default_if_missing: Optional[Any] = None
    ) -> Any:
        """
        Ensures that an associated policy item exists in the `tool_policies` table.
        Called automatically when a tool is registered in the tool registry.
        """
        clean_name = str(tool_name or "").strip()
        existing = self.get_tool_policy(clean_name)
        if existing is not None:
            return existing

        tool_cls = _get_tool_policy_cls()
        new_policy = (
            default_if_missing
            if default_if_missing is not None
            else tool_cls(tool_name=clean_name, is_empty=True)
        )
        self.set_tool_policy(new_policy)
        return new_policy

    def list_tool_policies(self) -> List[Any]:
        """Lists all registered tool policies."""
        tool_cls = _get_tool_policy_cls()
        with self._lock:
            # 1. Redis
            if self.backend == "redis" and self._redis is not None:
                all_raw = self._redis.hgetall(self.tool_table_name)
                res: List[Any] = []
                for _, raw in all_raw.items():
                    try:
                        res.append(tool_cls.from_dict(json.loads(raw)))
                    except Exception as exc:
                        logger.warning("Error parsing tool policy from Redis: %s", exc)
                return res

            # 2. Postgres
            if self.backend == "postgres" and self._postgres_conn is not None:
                try:
                    with self._postgres_conn.cursor() as cur:
                        cur.execute(f"SELECT definition FROM {self.tool_table_name};")
                        rows = cur.fetchall()
                        res = []
                        for row in rows:
                            raw_def = row[0] if isinstance(row[0], dict) else json.loads(row[0])
                            res.append(tool_cls.from_dict(raw_def))
                        return res
                except Exception as exc:
                    logger.warning("Failed to list tool policies from Postgres: %s", exc)

            # 3. MongoDB
            if self.backend == "mongodb" and self._mongo_col is not None:
                try:
                    res = []
                    for doc in self._mongo_col.find({}):
                        raw_def = doc.get("definition") or doc
                        if isinstance(raw_def, str):
                            raw_def = json.loads(raw_def)
                        res.append(tool_cls.from_dict(raw_def))
                    return res
                except Exception as exc:
                    logger.warning("Failed to list tool policies from MongoDB: %s", exc)

            # 4. Firestore
            if self.backend == "firestore" and self._firestore_col is not None:
                try:
                    res = []
                    for doc in self._firestore_col.stream():
                        data = doc.to_dict() or {}
                        raw_def = data.get("definition") or data
                        res.append(tool_cls.from_dict(raw_def))
                    return res
                except Exception as exc:
                    logger.warning("Failed to list tool policies from Firestore: %s", exc)

            # 5. In-Memory
            return list(self._tool_policies.values())

    def delete_tool_policy(self, tool_name: str) -> bool:
        """Deletes a tool policy from the store. Returns True if found and deleted."""
        clean_name = str(tool_name or "").strip()
        with self._lock:
            existed = clean_name in self._tool_policies
            self._tool_policies.pop(clean_name, None)

            if self.backend == "redis" and self._redis is not None:
                del_cnt = self._redis.hdel(self.tool_table_name, clean_name)
                existed = existed or (del_cnt > 0)

            if self.backend == "postgres" and self._postgres_conn is not None:
                try:
                    with self._postgres_conn.cursor() as cur:
                        cur.execute(
                            f"DELETE FROM {self.tool_table_name} WHERE tool_name = %s;",
                            (clean_name,),
                        )
                        existed = existed or (cur.rowcount > 0)
                    self._postgres_conn.commit()
                except Exception as exc:
                    logger.warning("Failed to delete tool policy for '%s' from Postgres: %s", clean_name, exc)

            if self.backend == "mongodb" and self._mongo_col is not None:
                try:
                    res = self._mongo_col.delete_one({"_id": clean_name})
                    existed = existed or (res.deleted_count > 0)
                except Exception as exc:
                    logger.warning("Failed to delete tool policy for '%s' from MongoDB: %s", clean_name, exc)

            if self.backend == "firestore" and self._firestore_col is not None:
                try:
                    self._firestore_col.document(clean_name).delete()
                    existed = True
                except Exception as exc:
                    logger.warning("Failed to delete tool policy for '%s' from Firestore: %s", clean_name, exc)

            return existed

    def clear(self) -> None:
        """Clears all stored tool policies and resets the global policy."""
        with self._lock:
            self._tool_policies.clear()
            self.delete_global_policy()

            if self.backend == "redis" and self._redis is not None:
                self._redis.delete(self.tool_table_name)

            if self.backend == "postgres" and self._postgres_conn is not None:
                try:
                    with self._postgres_conn.cursor() as cur:
                        cur.execute(f"DELETE FROM {self.tool_table_name};")
                    self._postgres_conn.commit()
                except Exception as exc:
                    logger.warning("Failed to clear tool policies from Postgres: %s", exc)

            if self.backend == "mongodb" and self._mongo_col is not None:
                try:
                    self._mongo_col.delete_many({})
                except Exception as exc:
                    logger.warning("Failed to clear tool policies from MongoDB: %s", exc)

    # =========================================================================
    # Serialization & Export / Import (JSON and YAML Multi-Policy Support)
    # =========================================================================

    def export_to_dict(self) -> Dict[str, Any]:
        """Exports all global and tool policies into a serializable dictionary bundle."""
        with self._lock:
            gp = self.get_global_policy()
            tps = self.list_tool_policies()
            return {
                "global_policy": gp.to_dict() if hasattr(gp, "to_dict") else gp,
                "tool_policies": {
                    tp.tool_name: (tp.to_dict() if hasattr(tp, "to_dict") else tp)
                    for tp in tps
                },
            }

    def export_to_json(self, indent: int = 2) -> str:
        """Serializes all policies to a formatted JSON string."""
        return json.dumps(self.export_to_dict(), indent=indent, default=str)

    def export_to_yaml(self) -> str:
        """Serializes all policies to a YAML formatted string."""
        if yaml is None:
            raise RuntimeError("PyYAML is not installed; cannot export to YAML.")
        return yaml.safe_dump(self.export_to_dict(), sort_keys=False, default_flow_style=False)

    def import_from_dict(
        self,
        data: Union[Dict[str, Any], List[Any]],
        overwrite: bool = True,
    ) -> Dict[str, int]:
        """
        Imports policies from a dictionary or list payload.
        Supports single policies, multi-policy bundles, lists of policies,
        and legacy dictionary formats.
        """
        imported_global = 0
        imported_tools = 0

        # Case 1: Top-level list of policies
        if isinstance(data, list):
            for item in data:
                if not isinstance(item, dict):
                    continue
                itype = str(item.get("type", "")).strip().lower()
                if itype == "global" or ("registry_only" in item and "tool_name" not in item):
                    if overwrite or not self.get_global_policy():
                        self.set_global_policy(item)
                        imported_global += 1
                elif itype == "tool" or "tool_name" in item:
                    tname = item.get("tool_name")
                    if tname and (overwrite or self.get_tool_policy(tname) is None):
                        self.set_tool_policy(item, tool_name=tname)
                        imported_tools += 1
            return {
                "global": imported_global,
                "tools": imported_tools,
                "global_policies_imported": imported_global,
                "tool_policies_imported": imported_tools,
            }

        if not isinstance(data, dict):
            raise ValueError("Expected a dictionary or list representing policy definitions.")

        # Case 2: Dict contains 'policies' list
        if "policies" in data and isinstance(data["policies"], list):
            return self.import_from_dict(data["policies"], overwrite=overwrite)

        # Case 3: Single global policy
        if data.get("type") == "global" or ("registry_only" in data and "tool_policies" not in data and "tool_name" not in data):
            if overwrite or not self.get_global_policy():
                self.set_global_policy(data)
                imported_global = 1
            return {
                "global": imported_global,
                "tools": imported_tools,
                "global_policies_imported": imported_global,
                "tool_policies_imported": imported_tools,
            }

        # Case 4: Single tool policy
        if data.get("type") == "tool" or ("tool_name" in data and "tool_policies" not in data):
            tname = data.get("tool_name")
            if tname and (overwrite or self.get_tool_policy(tname) is None):
                self.set_tool_policy(data, tool_name=tname)
                imported_tools = 1
            return {
                "global": imported_global,
                "tools": imported_tools,
                "global_policies_imported": imported_global,
                "tool_policies_imported": imported_tools,
            }

        # Case 5: Multi-policy bundle with 'global_policy' / 'global'
        gp_data = data.get("global_policy") or data.get("global")
        if gp_data and isinstance(gp_data, dict):
            if overwrite or not self.get_global_policy():
                self.set_global_policy(gp_data)
                imported_global = 1

        # Case 6: Multi-policy bundle with 'tool_policies' / 'tools'
        tp_data = data.get("tool_policies") or data.get("tools")
        if tp_data:
            if isinstance(tp_data, dict):
                for tname, pdef in tp_data.items():
                    if isinstance(pdef, dict):
                        if overwrite or self.get_tool_policy(tname) is None:
                            self.set_tool_policy(pdef, tool_name=tname)
                            imported_tools += 1
            elif isinstance(tp_data, list):
                for pdef in tp_data:
                    if isinstance(pdef, dict):
                        tname = pdef.get("tool_name")
                        if tname and (overwrite or self.get_tool_policy(tname) is None):
                            self.set_tool_policy(pdef, tool_name=tname)
                            imported_tools += 1

        return {
            "global": imported_global,
            "tools": imported_tools,
            "global_policies_imported": imported_global,
            "tool_policies_imported": imported_tools,
        }

    def save_to_file(self, path: Union[str, Path], fmt: Optional[str] = None) -> None:
        """Saves current policy state to a JSON or YAML file."""
        target = Path(path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = self.export_to_dict()

        is_yaml = False
        if fmt:
            is_yaml = fmt.strip().lower() in ("yaml", "yml")
        elif target.suffix.lower() in (".yaml", ".yml"):
            is_yaml = True

        if is_yaml:
            if yaml is None:
                raise RuntimeError("PyYAML is not installed; cannot save as YAML.")
            with target.open("w", encoding="utf-8") as f:
                yaml.safe_dump(payload, f, sort_keys=False, default_flow_style=False)
        else:
            with target.open("w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, default=str)

    def export_to_file(self, path: Union[str, Path], fmt: Optional[str] = None) -> None:
        """Alias for save_to_file."""
        self.save_to_file(path, fmt=fmt)

    def load_from_file(self, path: Union[str, Path], overwrite: bool = True) -> Dict[str, int]:
        """
        Loads and imports policies from a JSON or YAML file.
        Accepts single or multi-policy definitions.
        """
        target = Path(path).resolve()
        if not target.is_file():
            raise FileNotFoundError(f"Policy file not found: {target}")

        raw_content = target.read_text(encoding="utf-8")
        is_yaml = target.suffix.lower() in (".yaml", ".yml")

        data: Any = None
        if is_yaml and yaml is not None:
            data = yaml.safe_load(raw_content)
        else:
            try:
                data = json.loads(raw_content)
            except json.JSONDecodeError:
                if yaml is not None:
                    data = yaml.safe_load(raw_content)
                else:
                    raise

        if not isinstance(data, (dict, list)):
            raise ValueError(f"Invalid policy structure in file: {target}")

        return self.import_from_dict(data, overwrite=overwrite)

    def import_from_file(self, path: Union[str, Path], overwrite: bool = True) -> Dict[str, int]:
        """Alias for load_from_file."""
        return self.load_from_file(path, overwrite=overwrite)
