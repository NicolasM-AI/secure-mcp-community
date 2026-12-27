"""
Unit & end-to-end integration tests for `tool_registry_client.py`, `identity.tags`,
and `errors` descriptions returned by `execute` (`execute_from_config` / `call_from_config`).
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import socket
import sys
import tempfile
import threading
from typing import Any, Dict, List, Optional, Tuple
import unittest
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
MCP_CLIENT_DIR = PROJECT_ROOT.parent / "secure-mcp-client"
if (MCP_CLIENT_DIR / "src").is_dir() and str(MCP_CLIENT_DIR / "src") not in sys.path:
    sys.path.insert(0, str(MCP_CLIENT_DIR / "src"))
elif MCP_CLIENT_DIR.is_dir() and str(MCP_CLIENT_DIR) not in sys.path:
    sys.path.insert(0, str(MCP_CLIENT_DIR))

from generic_proxy import ProxyService, execute
from server import create_universal_mcp_server
from tool_registry import ToolRegistry
from tool_registry_client import (
    ToolRegistryClient,
    normalize_backend_name,
    normalize_tags,
    normalize_tool_errors,
    parse_tags,
    prepare_tool_definition,
    resolve_tool_execution_error,
    upload_tools,
)


# ---------------------------------------------------------------------------
# Realistic In-Memory Backend Doubles for Redis, Firestore, MongoDB, Postgres
# ---------------------------------------------------------------------------


class _FakeRedis:
    """In-memory Redis server emulation supporting hashes and strings."""

    def __init__(self) -> None:
        self._store: Dict[str, Any] = {}

    def type(self, key: str) -> bytes:
        if key not in self._store:
            return b"none"
        val = self._store[key]
        return b"hash" if isinstance(val, dict) else b"string"

    def delete(self, key: str) -> int:
        return 1 if self._store.pop(key, None) is not None else 0

    def hset(
        self,
        key: str,
        field: Optional[Union[str, Dict[str, str]]] = None,
        value: Optional[str] = None,
        mapping: Optional[Dict[str, str]] = None,
    ) -> int:
        bucket = self._store.setdefault(key, {})
        if not isinstance(bucket, dict):
            raise TypeError("WRONGTYPE Operation against a key holding the wrong kind of value")
        m: Dict[str, Any] = {}
        if isinstance(field, dict):
            m.update(field)
        elif field is not None and value is not None:
            m[str(field)] = value
        if mapping:
            m.update(mapping)
        added = sum(1 for k in m if k not in bucket)
        for k, v in m.items():
            bucket[k] = v.encode("utf-8") if isinstance(v, str) else v
        return added

    def hget(self, key: str, field: str) -> Optional[bytes]:
        bucket = self._store.get(key)
        if not isinstance(bucket, dict):
            return None
        return bucket.get(field)

    def hvals(self, key: str) -> List[bytes]:
        bucket = self._store.get(key)
        return list(bucket.values()) if isinstance(bucket, dict) else []

    def hdel(self, key: str, field: str) -> int:
        bucket = self._store.get(key)
        if not isinstance(bucket, dict) or field not in bucket:
            return 0
        del bucket[field]
        if not bucket:
            del self._store[key]
        return 1

    def set(self, key: str, value: str) -> bool:
        self._store[key] = value.encode("utf-8")
        return True

    def get(self, key: str) -> Optional[bytes]:
        val = self._store.get(key)
        return val if isinstance(val, bytes) else None


class _FakeFirestoreSnap:
    def __init__(self, doc_id: str, data: Optional[Dict[str, Any]], ref: "_FakeFirestoreDocRef") -> None:
        self.id = doc_id
        self._data = data
        self.exists = data is not None
        self.reference = ref

    def to_dict(self) -> Optional[Dict[str, Any]]:
        return json.loads(json.dumps(self._data)) if self._data is not None else None


class _FakeFirestoreDocRef:
    def __init__(self, col: "_FakeFirestoreCollection", doc_id: str) -> None:
        self._col = col
        self.id = doc_id

    def set(self, data: Dict[str, Any]) -> None:
        self._col._docs[self.id] = json.loads(json.dumps(data))

    def get(self) -> _FakeFirestoreSnap:
        return _FakeFirestoreSnap(self.id, self._col._docs.get(self.id), self)

    def delete(self) -> None:
        self._col._docs.pop(self.id, None)


class _FakeFirestoreBatch:
    def __init__(self) -> None:
        self._ops: List[Tuple[_FakeFirestoreDocRef, Dict[str, Any]]] = []
        self.committed = False

    def set(self, doc_ref: _FakeFirestoreDocRef, data: Dict[str, Any]) -> None:
        self._ops.append((doc_ref, data))

    def commit(self) -> None:
        for ref, payload in self._ops:
            ref.set(payload)
        self.committed = True


class _FakeFirestoreCollection:
    def __init__(self) -> None:
        self._docs: Dict[str, Dict[str, Any]] = {}

    def document(self, doc_id: str) -> _FakeFirestoreDocRef:
        return _FakeFirestoreDocRef(self, doc_id)

    def stream(self) -> List[_FakeFirestoreSnap]:
        return [
            _FakeFirestoreSnap(doc_id, data, _FakeFirestoreDocRef(self, doc_id))
            for doc_id, data in sorted(self._docs.items())
        ]


class _FakeFirestoreClient:
    def __init__(self) -> None:
        self.collections: Dict[str, _FakeFirestoreCollection] = {}
        self.batches: List[_FakeFirestoreBatch] = []

    def collection(self, name: str) -> _FakeFirestoreCollection:
        return self.collections.setdefault(name, _FakeFirestoreCollection())

    def batch(self) -> _FakeFirestoreBatch:
        b = _FakeFirestoreBatch()
        self.batches.append(b)
        return b


class _FakeDeleteResult:
    def __init__(self, count: int) -> None:
        self.deleted_count = count


class _FakeMongoCollection:
    """In-memory PyMongo collection emulation."""

    def __init__(self) -> None:
        self._docs: List[Dict[str, Any]] = []
        self.indexes: List[Any] = []

    def create_index(self, keys: Any, **kwargs: Any) -> str:
        self.indexes.append((keys, kwargs))
        return "identity.name_1"

    @staticmethod
    def _get_nested(doc: Dict[str, Any], dotted: str) -> Any:
        curr: Any = doc
        for part in dotted.split("."):
            if not isinstance(curr, dict):
                return None
            curr = curr.get(part)
        return curr

    def _matches(self, doc: Dict[str, Any], flt: Dict[str, Any]) -> bool:
        for k, cond in flt.items():
            val = self._get_nested(doc, k)
            if isinstance(cond, dict):
                if "$nin" in cond:
                    if val in cond["$nin"]:
                        return False
                if "$regex" in cond:
                    pattern = cond["$regex"]
                    flags = re.IGNORECASE if cond.get("$options") == "i" else 0
                    if not re.search(pattern, str(val or ""), flags):
                        return False
            elif val != cond:
                return False
        return True

    def replace_one(self, flt: Dict[str, Any], replacement: Dict[str, Any], upsert: bool = False) -> None:
        for idx, existing in enumerate(self._docs):
            if self._matches(existing, flt):
                doc_copy = json.loads(json.dumps(replacement))
                doc_copy["_id"] = existing.get("_id", f"oid_{idx}")
                self._docs[idx] = doc_copy
                return
        if upsert:
            doc_copy = json.loads(json.dumps(replacement))
            doc_copy["_id"] = f"oid_{len(self._docs)}"
            self._docs.append(doc_copy)

    def find(self, flt: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        flt = flt or {}
        return [json.loads(json.dumps(d)) for d in self._docs if self._matches(d, flt)]

    def find_one(self, flt: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        for d in self._docs:
            if self._matches(d, flt):
                return json.loads(json.dumps(d))
        return None

    def delete_one(self, flt: Dict[str, Any]) -> _FakeDeleteResult:
        for idx, d in enumerate(self._docs):
            if self._matches(d, flt):
                self._docs.pop(idx)
                return _FakeDeleteResult(1)
        return _FakeDeleteResult(0)

    def delete_many(self, flt: Dict[str, Any]) -> _FakeDeleteResult:
        if not flt:
            n = len(self._docs)
            self._docs.clear()
            return _FakeDeleteResult(n)
        kept = [d for d in self._docs if not self._matches(d, flt)]
        removed = len(self._docs) - len(kept)
        self._docs = kept
        return _FakeDeleteResult(removed)


class _FakePostgresCursor:
    def __init__(self, conn: "_FakePostgresConn") -> None:
        self._conn = conn
        self._rows: List[Tuple[Any, ...]] = []
        self.rowcount: int = 0

    def __enter__(self) -> "_FakePostgresCursor":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        pass

    def execute(self, sql: str, params: Optional[Tuple[Any, ...]] = None) -> None:
        norm = " ".join(sql.strip().split())
        self._conn.executed_sql.append(norm)
        p = list(params or ())

        if (
            norm.upper().startswith("CREATE EXTENSION")
            or norm.upper().startswith("ALTER TABLE")
            or norm.upper().startswith("CREATE INDEX")
        ):
            return

        if norm.upper().startswith("CREATE TABLE"):
            m = re.search(r"CREATE TABLE IF NOT EXISTS\s+([A-Za-z_][A-Za-z0-9_]*)", norm, re.I)
            if m:
                self._conn.tables.setdefault(m.group(1), {})
            return

        if norm.upper().startswith("INSERT INTO"):
            m = re.match(r"INSERT INTO\s+([A-Za-z_][A-Za-z0-9_]*)", norm, re.I)
            assert m is not None
            tbl = self._conn.tables.setdefault(m.group(1), {})
            defn = json.loads(p[0]) if isinstance(p[0], str) else p[0]
            vec = json.loads(p[1]) if len(p) > 1 and isinstance(p[1], str) else (defn.get("embedding") if isinstance(defn, dict) else None)
            name = defn["identity"]["name"]
            tbl[name] = {"definition": defn, "embedding": vec}
            self.rowcount = 1
            return

        if norm.upper().startswith("DELETE FROM"):
            m = re.match(r"DELETE FROM\s+([A-Za-z_][A-Za-z0-9_]*)", norm, re.I)
            assert m is not None
            tbl = self._conn.tables.setdefault(m.group(1), {})
            if "NOT IN" in norm.upper():
                keep = set(p)
                before = len(tbl)
                for k in list(tbl.keys()):
                    if k not in keep:
                        del tbl[k]
                self.rowcount = before - len(tbl)
            elif "WHERE" in norm.upper():
                target = p[0]
                self.rowcount = 1 if tbl.pop(target, None) is not None else 0
            else:
                self.rowcount = len(tbl)
                tbl.clear()
            return

        if norm.upper().startswith("UPDATE"):
            self.rowcount = 1
            return

        if norm.upper().startswith("SELECT"):
            # Table name extraction
            m = re.search(r"FROM\s+([A-Za-z_][A-Za-z0-9_]*)", norm, re.I)
            assert m is not None, f"Could not find table in SELECT: {norm}"
            tbl = self._conn.tables.get(m.group(1), {})

            # Filter candidates
            records = list(tbl.values())

            # Evaluate WHERE clauses if present
            param_cursor = 0
            if "WHERE" in norm.upper():
                where_part = norm.split("WHERE", 1)[1]
                if "ORDER BY" in where_part:
                    where_part = where_part.split("ORDER BY", 1)[0]
                elif "LIMIT" in where_part:
                    where_part = where_part.split("LIMIT", 1)[0]

                clauses = [c.strip() for c in where_part.split(" AND ") if c.strip()]
                filtered = []
                for rec in records:
                    d = rec["definition"]
                    ident = d.get("identity") or {}
                    conn_block = d.get("connection") or {}
                    matched = True

                    curr_idx = 0
                    for clause in clauses:
                        val = p[curr_idx]
                        curr_idx += 1
                        needle = str(val).strip("%").lower()
                        if "name = %s" in clause or "name ILIKE %s" in clause or "definition->'identity'->>'name' = %s" in clause:
                            t_name = ident.get("name", "").lower()
                            if needle != t_name and needle not in t_name:
                                matched = False
                                break
                        elif "tags ILIKE %s" in clause:
                            t_tags = ident.get("tags", "").lower()
                            if needle not in t_tags:
                                matched = False
                                break
                        elif "method" in clause:
                            t_method = conn_block.get("method", "GET").upper()
                            if str(val).upper() != t_method:
                                matched = False
                                break
                        elif "category" in clause:
                            t_cat = ident.get("category", "").lower()
                            if needle not in t_cat:
                                matched = False
                                break
                        elif "group" in clause:
                            t_grp = ident.get("group", "").lower()
                            if needle not in t_grp:
                                matched = False
                                break
                    if matched:
                        filtered.append(rec)
                records = filtered
                param_cursor += len(clauses)

            if "<=>" in norm:
                # Semantic vector search
                qvec_raw = p[param_cursor]
                param_cursor += 1
                qvec = json.loads(qvec_raw) if isinstance(qvec_raw, str) else qvec_raw
                scored = []
                for rec in records:
                    rvec = rec["embedding"] or [0.0] * len(qvec)
                    dot = sum(float(a) * float(b) for a, b in zip(qvec, rvec))
                    scored.append((-dot, rec))
                scored.sort(key=lambda x: x[0])
                records = [rec for _, rec in scored]
            else:
                records.sort(key=lambda r: (r["definition"].get("identity") or {}).get("name", ""))

            # Handle COUNT(*)
            if norm.upper().startswith("SELECT COUNT(*)"):
                self._rows = [(len(records),)]
                return

            # Handle LIMIT and OFFSET
            limit = None
            offset = 0
            if "LIMIT %s OFFSET %s" in norm:
                limit = int(p[-2])
                offset = int(p[-1])
            elif "LIMIT %s" in norm:
                limit = int(p[-1])

            end = None if limit is None else offset + limit
            sliced = records[offset:end]

            # Determine selected columns
            select_cols_part = norm.split("FROM", 1)[0].replace("SELECT", "", 1).strip()
            col_names = [c.strip().strip('"') for c in select_cols_part.split(",")]

            rows = []
            for rec in sliced:
                d = rec["definition"]
                row_vals = []
                for col in col_names:
                    col_lower = col.lower()
                    if col_lower == "definition":
                        row_vals.append(d)
                    elif col_lower == "name":
                        row_vals.append((d.get("identity") or {}).get("name", ""))
                    elif col_lower in (
                        "identity", "connection", "data", "schema_control",
                        "errors", "throttling", "rate_limiting", "annotations", "idempotency",
                    ):
                        row_vals.append(d.get(col_lower))
                    elif col_lower == "method":
                        row_vals.append((d.get("connection") or {}).get("method", "GET").upper())
                    elif col_lower in ("description", "version", "tags", "group", "category", "author", "editor"):
                        row_vals.append((d.get("identity") or {}).get(col_lower, ""))
                    elif col_lower in ("embedding", "vector"):
                        row_vals.append(rec.get("embedding"))
                    else:
                        row_vals.append(d.get(col_lower))
                rows.append(tuple(row_vals))
            self._rows = rows
            return

        raise AssertionError(f"Unhandled SQL in _FakePostgresCursor: {norm}")

    def fetchall(self) -> List[Tuple[Any, ...]]:
        return list(self._rows)

    def fetchone(self) -> Optional[Tuple[Any, ...]]:
        return self._rows[0] if self._rows else None


class _FakePostgresConn:
    def __init__(self) -> None:
        self.tables: Dict[str, Dict[str, Dict[str, Any]]] = {}
        self.executed_sql: List[str] = []
        self.commits: int = 0

    def cursor(self) -> _FakePostgresCursor:
        return _FakePostgresCursor(self)

    def commit(self) -> None:
        self.commits += 1


def _sample_tools() -> Dict[str, Any]:
    return {
        "tools": [
            {
                "identity": {
                    "name": "get_account_balance",
                    "group": "Accounts",
                    "category": "Accounts",
                    "description": "Retrieve real-time account balance by accountId",
                    "version": "1.2.0",
                    "tags": "accounts, balance , read, core-banking, accounts",
                },
                "connection": {
                    "method": "GET",
                    "url": "https://api.bank.example.com/v1/accounts/{accountId}/balance",
                    "headers": {"Accept": "application/json"},
                    "auth_mechanism": "token",
                    "auth_id": "bank_oauth",
                },
                "data": {
                    "input": {"accountId": "string"},
                    "output": {"balance": "object"},
                },
                "errors": {
                    "400": "Invalid accountId format '{accountId}'.",
                    "401": "Authentication token is missing or expired.",
                    "403": "Caller lacks permission to view account '{accountId}'.",
                    "404": {
                        "code": "ACCOUNT_NOT_FOUND",
                        "description": "Account '{accountId}' does not exist.",
                        "retryable": False,
                    },
                    "429": "Account balance rate limit exceeded; retry shortly.",
                    "5xx": "Core banking ledger service is temporarily unavailable.",
                },
            },
            {
                "identity": {
                    "name": "create_sepa_transfer",
                    "group": "Payments",
                    "category": "Payments",
                    "description": "Initiate an outbound SEPA credit transfer",
                    "version": "1.2.0",
                    "tags": ["payments", "sepa", "write"],
                },
                "connection": {
                    "method": "POST",
                    "url": "https://api.bank.example.com/v1/transfers/sepa",
                    "headers": {"Accept": "application/json", "Content-Type": "application/json"},
                    "auth_mechanism": "token",
                    "auth_id": "bank_oauth",
                },
                "data": {
                    "input": {"debtorAccountId": "string", "creditorIban": "string", "amount": "number"},
                    "output": {"transfer": "object"},
                },
                "errors": {
                    "400": "Invalid SEPA transfer payload.",
                    "INSUFFICIENT_FUNDS": "Debtor account '{debtorAccountId}' has insufficient funds for transfer.",
                    "IBAN_BLOCKED": "Creditor IBAN '{creditorIban}' is blocked by compliance screening.",
                    "default": "SEPA transfer failed with HTTP {status_code}.",
                },
            },
        ]
    }


# ---------------------------------------------------------------------------
# Unit & Multi-Backend Upload Tests
# ---------------------------------------------------------------------------


class TestTagsAndToolRegistryClientUploads(unittest.TestCase):
    """Tests comma-separated `identity.tags`, `errors` normalization, and uploads to all 4 stores."""

    def test_tags_normalization_and_error_normalization(self) -> None:
        self.assertEqual(
            normalize_tags(" kyc , identities,read , KYC , "),
            "kyc,identities,read",
        )
        self.assertEqual(
            normalize_tags(["payments", "sepa, iban", "payments"], extra_tags="instant,sepa"),
            "payments,sepa,iban,instant",
        )
        self.assertEqual(normalize_tags(None, default_tags="general,api"), "general,api")
        self.assertEqual(parse_tags("alpha, beta ,gamma"), ["alpha", "beta", "gamma"])

        # List-of-dicts errors & integer status keys normalize cleanly
        norm_errs = normalize_tool_errors(
            [
                {"status_code": 404, "code": "NOT_FOUND", "description": "Missing item"},
                {"status": 400, "message": "Invalid input"},
            ]
        )
        self.assertEqual(norm_errs["404"], {"code": "NOT_FOUND", "description": "Missing item"})
        self.assertEqual(norm_errs["400"], "Invalid input")

        # Backend aliases ('mongo', 'postgre', 'redis', 'firestore')
        self.assertEqual(normalize_backend_name("redis"), "redis")
        self.assertEqual(normalize_backend_name("firestore"), "firestore")
        self.assertEqual(normalize_backend_name("mongo"), "mongodb")
        self.assertEqual(normalize_backend_name("postgre"), "postgres")

    def test_upload_and_roundtrip_redis_hash_and_json_modes(self) -> None:
        fake_redis = _FakeRedis()
        for mode in ("hash", "json"):
            client = ToolRegistryClient(
                "redis",
                redis_client=fake_redis,
                collection=f"tools_{mode}",
                redis_mode=mode,
            )
            summary = client.upload(_sample_tools(), extra_tags=" banking ")
            self.assertTrue(summary["success"])
            self.assertEqual(summary["uploaded"], 2)

            bal = client.get_tool("get_account_balance")
            assert bal is not None
            self.assertIsInstance(bal["identity"]["tags"], str)
            self.assertEqual(bal["identity"]["tags"], "accounts,balance,read,core-banking,banking")
            self.assertIn("404", bal["errors"])

            # Load directly into ToolRegistry and verify tag search & filtering
            reg = client.to_registry()
            self.assertEqual(reg.list()["total"], 2)
            sepa_only = reg.filter(tags="sepa,banking")
            self.assertEqual([t["identity"]["name"] for t in sepa_only["tools"]], ["create_sepa_transfer"])
            tag_hits = reg.search("core-banking")
            self.assertEqual([t["identity"]["name"] for t in tag_hits["tools"]], ["get_account_balance"])

            # Delete one tool & verify replace=True
            self.assertTrue(client.delete_tool("create_sepa_transfer"))
            self.assertEqual(len(client.list_tools()), 1)

    def test_upload_and_roundtrip_firestore(self) -> None:
        fs_client = _FakeFirestoreClient()
        client = ToolRegistryClient(
            "firestore",
            firestore_client=fs_client,
            collection="mcp_tools",
        )
        res = client.upload(_sample_tools(), include_standard_http_errors=True)
        self.assertEqual(res["uploaded"], 2)
        self.assertTrue(fs_client.batches[0].committed)

        sepa = client.get_tool("create_sepa_transfer")
        assert sepa is not None
        self.assertEqual(sepa["identity"]["tags"], "payments,sepa,write")
        # Standard 401 description added while custom 400 & INSUFFICIENT_FUNDS preserved
        self.assertIn("401", sepa["errors"])
        self.assertEqual(sepa["errors"]["400"], "Invalid SEPA transfer payload.")
        self.assertIn("INSUFFICIENT_FUNDS", sepa["errors"])

        reg = client.to_registry()
        self.assertEqual(reg.list()["total"], 2)

        # replace=True removes tools not in new upload
        single = _sample_tools()["tools"][:1]
        client.upload(single, replace=True)
        self.assertEqual([t["identity"]["name"] for t in client.list_tools()], ["get_account_balance"])

    def test_upload_and_roundtrip_mongo(self) -> None:
        mongo_col = _FakeMongoCollection()
        res = upload_tools(
            "mongo",
            _sample_tools(),
            mongo_collection=mongo_col,
        )
        self.assertEqual(res["backend"], "mongodb")
        self.assertEqual(res["uploaded"], 2)
        self.assertEqual(len(mongo_col.indexes), 1)

        client = ToolRegistryClient("mongo", mongo_collection=mongo_col)
        # Re-uploading updates existing document rather than duplicating
        updated = _sample_tools()
        updated["tools"][0]["identity"]["tags"] = "accounts,updated"
        client.upload(updated["tools"][0])
        self.assertEqual(len(client.list_tools()), 2)
        got = client.get_tool("get_account_balance")
        assert got is not None
        self.assertEqual(got["identity"]["tags"], "accounts,updated")

        reg = ToolRegistry("mongo", collection=mongo_col)
        self.assertEqual(len(reg.filter(tags="updated")["tools"]), 1)
        self.assertTrue(client.delete_tool("get_account_balance"))
        self.assertEqual(len(client.list_tools()), 1)

    def test_upload_and_roundtrip_postgre_with_pgvector_and_directory_source(self) -> None:
        pg_conn = _FakePostgresConn()

        def toy_embed(text: str) -> List[float]:
            low = text.lower()
            return [
                1.0 if "sepa" in low or "transfer" in low else 0.0,
                1.0 if "balance" in low or "account" in low else 0.0,
                float(len(low) % 10) / 10.0,
            ]

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            for idx, tool in enumerate(_sample_tools()["tools"]):
                (tdir / f"tool_{idx}.json").write_text(json.dumps(tool), encoding="utf-8")

            client = ToolRegistryClient(
                "postgre",
                postgres_conn=pg_conn,
                table="mcp_tools",
                embed_fn=toy_embed,
            )
            res = client.upload(tdir)
            self.assertEqual(res["backend"], "postgres")
            self.assertEqual(res["uploaded"], 2)
            self.assertGreaterEqual(pg_conn.commits, 1)

            reg = client.to_registry()
            sem = reg.search("initiate a sepa transfer", limit=1)
            self.assertEqual(sem["tools"][0]["identity"]["name"], "create_sepa_transfer")

        # Unsafe SQL table identifier MUST be rejected
        with self.assertRaises(ValueError):
            ToolRegistryClient("postgre", postgres_conn=pg_conn, table="tools; DROP TABLE users;--")

    def test_postgres_schema_creation_and_identity_and_block_columns(self) -> None:
        pg_conn = _FakePostgresConn()
        client = ToolRegistryClient(
            "postgre",
            postgres_conn=pg_conn,
            table="custom_tools",
        )
        client.upload(_sample_tools())

        # Validate that table creation and migrations define identity columns, method column, and block columns
        sql_joined = " \n ".join(pg_conn.executed_sql)
        self.assertIn("name TEXT GENERATED ALWAYS AS (definition->'identity'->>'name') STORED", sql_joined)
        self.assertIn("description TEXT GENERATED ALWAYS AS (definition->'identity'->>'description') STORED", sql_joined)
        self.assertIn("version TEXT GENERATED ALWAYS AS (definition->'identity'->>'version') STORED", sql_joined)
        self.assertIn("tags TEXT GENERATED ALWAYS AS (definition->'identity'->>'tags') STORED", sql_joined)
        self.assertIn('"group" TEXT GENERATED ALWAYS AS (definition->\'identity\'->>\'group\') STORED', sql_joined)
        self.assertIn("category TEXT GENERATED ALWAYS AS (definition->'identity'->>'category') STORED", sql_joined)
        self.assertIn("author TEXT GENERATED ALWAYS AS (definition->'identity'->>'author') STORED", sql_joined)
        self.assertIn("editor TEXT GENERATED ALWAYS AS (definition->'identity'->>'editor') STORED", sql_joined)
        self.assertIn("method TEXT GENERATED ALWAYS AS (UPPER(COALESCE(definition->'connection'->>'method', 'GET'))) STORED", sql_joined)
        self.assertIn("identity JSONB GENERATED ALWAYS AS (definition->'identity') STORED", sql_joined)
        self.assertIn("connection JSONB GENERATED ALWAYS AS (definition->'connection') STORED", sql_joined)
        self.assertIn("data JSONB GENERATED ALWAYS AS (definition->'data') STORED", sql_joined)
        self.assertIn("errors JSONB GENERATED ALWAYS AS (definition->'errors') STORED", sql_joined)
        self.assertIn("annotations JSONB GENERATED ALWAYS AS (definition->'annotations') STORED", sql_joined)
        self.assertIn("idx_custom_tools_method", sql_joined)

    def test_embeddings_computed_and_non_empty_across_backends(self) -> None:
        # 1. Postgres
        pg_conn = _FakePostgresConn()
        pg_client = ToolRegistryClient("postgre", postgres_conn=pg_conn)
        pg_client.upload(_sample_tools())
        pg_tools = pg_client.list_tools()
        self.assertEqual(len(pg_tools), 2)
        for t in pg_tools:
            emb = t.get("embedding")
            self.assertIsInstance(emb, list)
            self.assertEqual(len(emb), 1536)
            self.assertTrue(any(v != 0.0 for v in emb))

        # 2. Redis
        redis_cli = _FakeRedis()
        redis_client = ToolRegistryClient("redis", redis_client=redis_cli)
        redis_client.upload(_sample_tools())
        redis_tools = redis_client.list_tools()
        self.assertEqual(len(redis_tools), 2)
        for t in redis_tools:
            emb = t.get("embedding")
            self.assertIsInstance(emb, list)
            self.assertEqual(len(emb), 1536)
            self.assertTrue(any(v != 0.0 for v in emb))

        # 3. MongoDB
        mongo_col = _FakeMongoCollection()
        mongo_client = ToolRegistryClient("mongo", mongo_collection=mongo_col)
        mongo_client.upload(_sample_tools())
        mongo_tools = mongo_client.list_tools()
        self.assertEqual(len(mongo_tools), 2)
        for t in mongo_tools:
            emb = t.get("embedding")
            self.assertIsInstance(emb, list)
            self.assertEqual(len(emb), 1536)
            self.assertTrue(any(v != 0.0 for v in emb))

    def test_client_search_semantic_and_key_filtering_and_block_projection(self) -> None:
        # Test across Postgres, Redis, and Mongo backends
        backends = [
            ("postgre", {"postgres_conn": _FakePostgresConn()}),
            ("redis", {"redis_client": _FakeRedis()}),
            ("mongo", {"mongo_collection": _FakeMongoCollection()}),
        ]

        for backend_name, opts in backends:
            client = ToolRegistryClient(backend_name, **opts)
            client.upload(_sample_tools())

            # 1. Key search by name
            res_name = client.search(name="get_account_balance")
            self.assertEqual(len(res_name["tools"]), 1)
            self.assertEqual(res_name["tools"][0]["identity"]["name"], "get_account_balance")

            # 2. Key search by tags
            res_tags = client.search(tags="sepa,payments")
            self.assertEqual(len(res_tags["tools"]), 1)
            self.assertEqual(res_tags["tools"][0]["identity"]["name"], "create_sepa_transfer")

            # 3. Key search by method
            res_method_post = client.search(method="POST")
            self.assertEqual(len(res_method_post["tools"]), 1)
            self.assertEqual(res_method_post["tools"][0]["identity"]["name"], "create_sepa_transfer")

            res_method_get = client.search(method="GET")
            self.assertEqual(len(res_method_get["tools"]), 1)
            self.assertEqual(res_method_get["tools"][0]["identity"]["name"], "get_account_balance")

            # 4. Semantic search by query
            res_query = client.search(query="account balance and ledger amount")
            self.assertGreaterEqual(len(res_query["tools"]), 1)
            self.assertEqual(res_query["tools"][0]["identity"]["name"], "get_account_balance")

            # 5. Block projection: single block 'connection'
            res_proj_conn = client.search(name="get_account_balance", block="connection")
            self.assertEqual(len(res_proj_conn["tools"]), 1)
            tool_item = res_proj_conn["tools"][0]
            self.assertEqual(tool_item["name"], "get_account_balance")
            self.assertIn("connection", tool_item)
            self.assertNotIn("data", tool_item)
            self.assertNotIn("identity", tool_item)

            # 6. Block projection: multiple blocks ['identity', 'connection']
            res_proj_multi = client.search(name="create_sepa_transfer", blocks=["identity", "connection"])
            self.assertEqual(len(res_proj_multi["tools"]), 1)
            multi_item = res_proj_multi["tools"][0]
            self.assertEqual(multi_item["name"], "create_sepa_transfer")
            self.assertIn("identity", multi_item)
            self.assertIn("connection", multi_item)
            self.assertNotIn("data", multi_item)

            # 7. client.get_tool with block projection
            conn_block = client.get_tool("get_account_balance", block="connection")
            self.assertIsInstance(conn_block, dict)
            self.assertEqual(conn_block.get("method"), "GET")
            self.assertNotIn("identity", conn_block)


# ---------------------------------------------------------------------------
# Live End-to-End Execution Error Return Tests
# ---------------------------------------------------------------------------


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class TestExecuteReturnsToolErrorDescriptionsEndToEnd(unittest.IsolatedAsyncioTestCase):
    """Verifies `execute` (`ProxyService.execute`, `server.execute`, MCP `call_from_config`) returns configured tool errors."""

    def setUp(self) -> None:
        self.port = _find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"

        class ErrorUpstreamHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def _reply(self, status: int, body: Dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                path = urlparse(self.path).path
                if path == "/v1/accounts/acc_ok/balance":
                    self._reply(200, {"accountId": "acc_ok", "amount": 1250.50, "currency": "EUR"})
                elif path == "/v1/accounts/acc_missing/balance":
                    self._reply(404, {"message": "upstream record missing"})
                elif path == "/v1/accounts/acc_down/balance":
                    self._reply(503, {"message": "ledger maintenance"})
                else:
                    self._reply(400, {"message": "bad account request"})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                if body.get("amount", 0) > 1000:
                    self._reply(
                        422,
                        {
                            "error_code": "INSUFFICIENT_FUNDS",
                            "message": "Available balance is lower than requested amount",
                        },
                    )
                elif body.get("creditorIban") == "DE00BLOCKED":
                    self._reply(403, {"code": "IBAN_BLOCKED", "detail": "Sanctions match"})
                else:
                    self._reply(418, {"detail": "unmapped status"})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), ErrorUpstreamHandler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

        tools_dict = _sample_tools()
        tools_dict["tools"][0]["connection"]["url"] = f"{self.base_url}/v1/accounts/{{accountId}}/balance"
        tools_dict["tools"][1]["connection"]["url"] = f"{self.base_url}/v1/transfers/sepa"

        self.fake_redis = _FakeRedis()
        self.reg_client = ToolRegistryClient("redis", redis_client=self.fake_redis)
        self.reg_client.upload(tools_dict)

        self.mcp_server = create_universal_mcp_server(
            mock_mode=True,
            registry=self.reg_client.to_registry(),
        )

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    async def test_execute_returns_structured_tool_errors_and_exposes_tags_and_errors(self) -> None:
        # 1. Verify MCP server exposes `tags` (comma-separated string) and `errors` on tool listings
        from fastmcp import Client

        async with Client(self.mcp_server) as mcp_cli:
            listed_raw = await mcp_cli.call_tool("list_tools", {})
            listed = json.loads(listed_raw.content[0].text)
            by_name = {t["name"]: t for t in listed["tools"]}

            self.assertEqual(
                by_name["get_account_balance"]["tags"],
                "accounts,balance,read,core-banking",
            )
            self.assertIn("404", by_name["get_account_balance"]["errors"])

            # Filter by comma-separated tags over MCP
            flt_raw = await mcp_cli.call_tool("filter_tools", {"tags": "payments,sepa"})
            flt = json.loads(flt_raw.content[0].text)
            self.assertEqual([t["name"] for t in flt["tools"]], ["create_sepa_transfer"])

            # 2. Successful execution does NOT attach error keys
            ok_res = await self.mcp_server.execute(
                tool_name="get_account_balance",
                inputs={"accountId": "acc_ok"},
            )
            self.assertTrue(ok_res["success"])
            self.assertEqual(ok_res["data"]["amount"], 1250.50)
            self.assertNotIn("error", ok_res)

            # 3. 404 structured error dict with `{accountId}` interpolation + `error_details` + `api_error`
            err_404 = await self.mcp_server.execute(
                tool_name="get_account_balance",
                inputs={"accountId": "acc_missing"},
            )
            self.assertFalse(err_404["success"])
            self.assertEqual(err_404["status_code"], 404)
            self.assertEqual(err_404["error"], "Account 'acc_missing' does not exist.")
            self.assertEqual(err_404["error_description"], "Account 'acc_missing' does not exist.")
            self.assertEqual(err_404["error_code"], "ACCOUNT_NOT_FOUND")
            self.assertEqual(err_404["error_details"], {"code": "ACCOUNT_NOT_FOUND", "retryable": False})
            self.assertEqual(err_404["api_error"], "upstream record missing")

            # 4. 5xx wildcard error resolution on HTTP 503
            err_503 = await self.mcp_server.execute(
                tool_name="get_account_balance",
                inputs={"accountId": "acc_down"},
            )
            self.assertFalse(err_503["success"])
            self.assertEqual(err_503["status_code"], 503)
            self.assertEqual(
                err_503["error"],
                "Core banking ledger service is temporarily unavailable.",
            )

            # 5. Business error code `INSUFFICIENT_FUNDS` matched from upstream JSON payload
            err_funds = await self.mcp_server.execute(
                tool_name="create_sepa_transfer",
                inputs={
                    "debtorAccountId": "acc_001",
                    "creditorIban": "FR7630006000011234567890189",
                    "amount": 5000,
                },
            )
            self.assertFalse(err_funds["success"])
            self.assertEqual(err_funds["status_code"], 422)
            self.assertEqual(err_funds["error_code"], "INSUFFICIENT_FUNDS")
            self.assertEqual(
                err_funds["error"],
                "Debtor account 'acc_001' has insufficient funds for transfer.",
            )
            self.assertEqual(
                err_funds["api_error"],
                "Available balance is lower than requested amount",
            )

            # 6. `default` fallback in tool `errors` when status 418 has no specific key
            err_default = await execute(
                config=self.reg_client.get_tool("create_sepa_transfer"),
                inputs={
                    "debtorAccountId": "acc_001",
                    "creditorIban": "FR7630006000011234567890189",
                    "amount": 10,
                },
            )
            self.assertFalse(err_default["success"])
            self.assertEqual(err_default["status_code"], 418)
            self.assertEqual(err_default["error"], "SEPA transfer failed with HTTP 418.")

            # 7. MCP search_tools with query, keys (tags, method), and block projection
            mcp_search_tags = await mcp_cli.call_tool("search_tools", {"tags": "payments,sepa"})
            tags_res = json.loads(mcp_search_tags.content[0].text)
            self.assertEqual([t["name"] for t in tags_res["tools"]], ["create_sepa_transfer"])

            mcp_search_method = await mcp_cli.call_tool("search_tools", {"method": "GET"})
            method_res = json.loads(mcp_search_method.content[0].text)
            self.assertEqual([t["name"] for t in method_res["tools"]], ["get_account_balance"])

            mcp_search_block = await mcp_cli.call_tool("search_tools", {"name": "get_account_balance", "block": "connection"})
            block_res = json.loads(mcp_search_block.content[0].text)
            self.assertEqual(len(block_res["tools"]), 1)
            self.assertEqual(block_res["tools"][0]["name"], "get_account_balance")
            self.assertIn("connection", block_res["tools"][0])

            # 8. Observability recorded the resolved tool error_code & error_message
            calls = self.mcp_server.observability_db.query_tool_calls()
            by_status = {c["status_code"]: c for c in calls if c.get("tool_name") != "list_tools"}
            self.assertEqual(by_status[404]["error_code"], "ACCOUNT_NOT_FOUND")
            self.assertEqual(by_status[404]["error_message"], "Account 'acc_missing' does not exist.")
            self.assertEqual(by_status[422]["error_code"], "INSUFFICIENT_FUNDS")


if __name__ == "__main__":
    unittest.main()
