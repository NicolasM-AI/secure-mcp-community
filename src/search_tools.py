#!/usr/bin/env python3
"""CLI utility to search tools in ToolRegistryClient and return full JSON tool definitions."""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure local directory and src/ are on sys.path so tool_registry_client can be imported
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
if (SCRIPT_DIR / "src").is_dir() and str(SCRIPT_DIR / "src") not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR / "src"))
if (SCRIPT_DIR.parent / "src").is_dir() and str(SCRIPT_DIR.parent / "src") not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR.parent / "src"))

try:
    from tool_registry_client import ToolRegistryClient, normalize_backend_name
except ImportError as exc:
    sys.stderr.write(f"Error importing ToolRegistryClient: {exc}\n")
    sys.exit(1)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="search_tools.py",
        description="Search tools in ToolRegistryClient and output full JSON tool definitions.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  ./search_tools.py "retrieve account balance"
  ./search_tools.py --name "account_get"
  ./search_tools.py --tags "accounts, core-banking" --method GET
  ./search_tools.py "transfer money" --block connection
  ./search_tools.py "accounts" --limit 3 --include-embedding
  ./search_tools.py -i    # Interactive REPL mode
""",
    )

    # Search Query
    parser.add_argument(
        "query",
        nargs="?",
        default=None,
        help="Semantic search query (e.g. 'search accounts by IBAN'). If omitted in a terminal, prompts interactively.",
    )
    parser.add_argument(
        "--query",
        "-q",
        dest="query_opt",
        default=None,
        help="Semantic search query option (alternative to positional argument).",
    )

    # Key / Metadata Filters
    parser.add_argument("--name", default=None, help="Filter by tool identity name (exact or substring).")
    parser.add_argument("--tags", default=None, help="Filter by comma-separated tags (e.g. 'accounts, core-banking').")
    parser.add_argument("--method", default=None, help="Filter by HTTP method (e.g. 'GET', 'POST').")
    parser.add_argument("--category", default=None, help="Filter by tool category.")
    parser.add_argument("--group", default=None, help="Filter by tool group.")
    parser.add_argument("--author", default=None, help="Filter by tool author.")
    parser.add_argument("--editor", default=None, help="Filter by tool editor.")
    parser.add_argument("--version", default=None, help="Filter by tool version.")

    # Block Projections
    parser.add_argument(
        "--block",
        default=None,
        help="Retrieve only a specific block (e.g. 'connection', 'data', 'identity', 'errors').",
    )
    parser.add_argument(
        "--blocks",
        default=None,
        help="Comma-separated list of blocks to retrieve (e.g. 'identity,connection').",
    )

    # Pagination & Output Formatting
    parser.add_argument("--limit", "-n", type=int, default=10, help="Maximum number of tools to return (default: 10).")
    parser.add_argument("--offset", type=int, default=0, help="Pagination offset (default: 0).")
    parser.add_argument(
        "--include-embedding",
        action="store_true",
        default=False,
        help="Include the 1536-dimensional embedding vector in the JSON output (omitted by default to keep output readable).",
    )
    parser.add_argument(
        "--only-tools",
        action="store_true",
        default=False,
        help="Output only the list of tool JSON objects instead of the full response wrapper.",
    )
    parser.add_argument(
        "--single",
        action="store_true",
        default=False,
        help="Output only the first matching tool object directly as a single JSON object.",
    )
    parser.add_argument(
        "--summary",
        "--card",
        dest="summary_view",
        action="store_true",
        default=False,
        help="Display human-readable summary cards instead of full JSON.",
    )
    parser.add_argument("--interactive", "-i", action="store_true", help="Run in interactive search mode.")

    # Backend Connection Options
    parser.add_argument(
        "--backend",
        "-b",
        default=None,
        help="Backend store: 'postgre' ('postgres'), 'redis', 'mongo', or 'firestore' "
        "(default: $TOOL_REGISTRY_BACKEND or auto-detect 'postgre').",
    )
    parser.add_argument(
        "--collection",
        "--table",
        "-c",
        dest="collection",
        default=None,
        help="Collection / table name (default: 'tools').",
    )
    parser.add_argument("--postgres-host", default=None, help="Postgres host (default: $PGHOST or '127.0.0.1').")
    parser.add_argument("--postgres-port", type=int, default=None, help="Postgres port (default: $PGPORT or 5432).")
    parser.add_argument("--postgres-user", default=None, help="Postgres user (default: $PGUSER or 'mcp').")
    parser.add_argument("--postgres-password", default=None, help="Postgres password (default: $PGPASSWORD or 'mcp').")
    parser.add_argument("--postgres-db", default=None, help="Postgres dbname (default: $PGDATABASE or 'mcp').")
    parser.add_argument("--postgres-dsn", default=None, help="Postgres connection DSN (default: $DATABASE_URL).")
    parser.add_argument("--redis-url", default=None, help="Redis URL (default: $REDIS_URL or 'redis://127.0.0.1:6379/0').")
    parser.add_argument("--mongo-uri", default=None, help="MongoDB URI (default: $MONGO_URI).")

    return parser


def create_client(args: argparse.Namespace) -> ToolRegistryClient:
    """Instantiates a ToolRegistryClient with sensible environment / local fallbacks."""
    backend_env = (
        args.backend
        or os.getenv("TOOL_REGISTRY_BACKEND")
        or ("redis" if os.getenv("REDIS_URL") and not (os.getenv("PGHOST") or os.getenv("DATABASE_URL")) else "postgre")
    )
    backend = normalize_backend_name(backend_env)

    if backend == "postgres":
        host = args.postgres_host or os.getenv("PGHOST") or os.getenv("POSTGRES_HOST") or "127.0.0.1"
        port = args.postgres_port or (int(os.getenv("PGPORT")) if os.getenv("PGPORT") else 5432)
        user = args.postgres_user or os.getenv("PGUSER") or os.getenv("POSTGRES_USER") or "mcp"
        password = args.postgres_password or os.getenv("PGPASSWORD") or os.getenv("POSTGRES_PASSWORD") or "mcp"
        dbname = args.postgres_db or os.getenv("PGDATABASE") or os.getenv("POSTGRES_DB") or "mcp"
        dsn = args.postgres_dsn or os.getenv("POSTGRES_DSN") or os.getenv("DATABASE_URL")

        return ToolRegistryClient(
            "postgres",
            collection=args.collection,
            postgres_dsn=dsn,
            postgres_host=host,
            postgres_port=port,
            postgres_user=user,
            postgres_password=password,
            postgres_dbname=dbname,
        )

    if backend == "redis":
        redis_url = args.redis_url or os.getenv("REDIS_URL") or "redis://127.0.0.1:6379/0"
        return ToolRegistryClient(
            "redis",
            collection=args.collection,
            redis_url=redis_url,
        )

    if backend == "mongodb":
        mongo_uri = args.mongo_uri or os.getenv("MONGO_URI") or "mongodb://localhost:27017"
        return ToolRegistryClient(
            "mongo",
            collection=args.collection,
            mongo_uri=mongo_uri,
        )

    if backend == "firestore":
        return ToolRegistryClient(
            "firestore",
            collection=args.collection,
        )

    return ToolRegistryClient(backend, collection=args.collection)


def print_tool_card(idx: int, tool: Dict[str, Any]) -> None:
    """Nicely formats and prints a tool summary card."""
    is_projected = "identity" not in tool and "definition" not in tool and "name" in tool

    if is_projected:
        name = tool.get("name", "unnamed")
        print(f"\033[1;36m[{idx}]\033[0m \033[1m{name}\033[0m (Projected Blocks)")
        for k, v in tool.items():
            if k == "name":
                continue
            if isinstance(v, (dict, list)):
                formatted_v = json.dumps(v, indent=2)
                indented = "\n".join("      " + line for line in formatted_v.splitlines())
                print(f"    \033[33m{k}\033[0m:\n{indented}")
            else:
                print(f"    \033[33m{k}\033[0m: {v}")
        print()
        return

    ident = tool.get("identity") or {}
    conn = tool.get("connection") or {}
    name = ident.get("name") or tool.get("name", "unnamed")
    method = conn.get("method", "GET").upper()
    url = conn.get("url", "")
    desc = ident.get("description", "")
    tags = ident.get("tags", "")
    group = ident.get("group") or ""
    cat = ident.get("category") or ""
    version = ident.get("version") or ""

    method_color = "\033[32m" if method in ("GET", "HEAD") else "\033[34m" if method == "POST" else "\033[33m"
    print(f"\033[1;36m[{idx}]\033[0m \033[1m{name}\033[0m ({method_color}{method}\033[0m)")
    if group or cat or version:
        meta_parts = []
        if group:
            meta_parts.append(f"Group: \033[35m{group}\033[0m")
        if cat:
            meta_parts.append(f"Category: \033[35m{cat}\033[0m")
        if version:
            meta_parts.append(f"Version: {version}")
        print(f"    {' | '.join(meta_parts)}")

    if tags:
        print(f"    Tags:        \033[33m{tags}\033[0m")
    if url:
        print(f"    Endpoint:    \033[4m{url}\033[0m")
    if desc:
        print(f"    Description: {desc}")

    data_block = tool.get("data")
    if data_block and isinstance(data_block, dict):
        inputs = data_block.get("input")
        if isinstance(inputs, dict) and inputs:
            param_names = list(inputs.keys())
            print(f"    Parameters:  ({len(param_names)}) {', '.join(param_names[:8])}{'...' if len(param_names) > 8 else ''}")

    print()


def clean_tool_dict(t: Dict[str, Any], include_embedding: bool) -> Dict[str, Any]:
    """Returns a cleaned copy of a tool dictionary, optionally omitting the large vector embedding."""
    if include_embedding or "embedding" not in t:
        return t
    return {k: v for k, v in t.items() if k != "embedding"}


def execute_search(
    client: ToolRegistryClient,
    query: Optional[str],
    args: argparse.Namespace,
) -> None:
    blocks_arg = None
    if args.blocks:
        blocks_arg = [b.strip() for b in args.blocks.split(",") if b.strip()]

    result = client.search(
        query=query,
        name=args.name,
        tags=args.tags,
        method=args.method,
        category=args.category,
        group=args.group,
        author=args.author,
        editor=args.editor,
        version=args.version,
        block=args.block,
        blocks=blocks_arg,
        limit=args.limit,
        offset=args.offset,
    )

    tools: List[Dict[str, Any]] = [
        clean_tool_dict(t, args.include_embedding) for t in result.get("tools", [])
    ]

    # Human-readable summary cards if requested
    if args.summary_view:
        total = result.get("total", len(tools))
        offset = result.get("offset", 0)
        query_desc = f"query='{query}'" if query else "metadata filters"
        print(f"\nFound \033[1m{total}\033[0m tools matching {query_desc} (displaying {len(tools)} tools from offset {offset}):\n")
        if not tools:
            print("  (No tools found. Try adjusting your query or filter arguments)\n")
            return
        for i, t in enumerate(tools, start=offset + 1):
            print_tool_card(i, t)
        return

    # Default output: Full JSON
    if args.single:
        if tools:
            print(json.dumps(tools[0], indent=2))
        else:
            print("null")
        return

    if args.only_tools:
        print(json.dumps(tools, indent=2))
        return

    output_payload = {
        "tools": tools,
        "total": result.get("total", len(tools)),
        "limit": result.get("limit", args.limit),
        "offset": result.get("offset", args.offset),
    }
    print(json.dumps(output_payload, indent=2))


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    effective_query = args.query_opt or args.query

    try:
        client = create_client(args)
    except Exception as exc:
        sys.stderr.write(f"\033[1;31mConnection Error:\033[0m Failed to initialize {args.backend or 'registry'} client: {exc}\n")
        sys.exit(1)

    # Interactive mode requested or no arguments and TTY
    is_interactive = args.interactive or (
        effective_query is None
        and not any([args.name, args.tags, args.method, args.category, args.group, args.author, args.editor, args.block, args.blocks])
        and sys.stdin.isatty()
    )

    if is_interactive:
        print(f"\033[1;32m=== ToolRegistryClient Search Interactive CLI ===\033[0m")
        print(f"Backend: \033[1m{client.backend}\033[0m | Collection: \033[1m{client.collection_name}\033[0m")
        print("Type a search query to get the full JSON (or 'exit' / 'q' to quit):\n")
        try:
            while True:
                try:
                    user_q = input("\033[1;34mSearch Query>\033[0m ").strip()
                except (EOFError, KeyboardInterrupt):
                    print("\nExiting.")
                    break
                if not user_q:
                    continue
                if user_q.lower() in ("exit", "quit", "q"):
                    print("Goodbye!")
                    break
                execute_search(client, user_q, args)
        finally:
            client.close()
    else:
        try:
            execute_search(client, effective_query, args)
        finally:
            client.close()


if __name__ == "__main__":
    main()
