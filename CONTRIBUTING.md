# Contributing to Secure MCP Community Edition

Thank you for your interest in contributing to **Secure MCP Community Edition** (`secure-mcp-community`)! We welcome bug reports, security improvements, documentation updates, test coverage, and feature contributions from the community.

By participating in this project or submitting a contribution (via Pull Request, patch, issue, or discussion), you agree to abide by our **Community Code of Conduct** and our **Contributor Agreement & Licensing Terms** below.

---

## Table of Contents

1. [Licensing & Community Stewardship Model](#1-licensing--community-stewardship-model)
2. [Contributor Agreement (Community Contribution Terms)](#2-contributor-agreement-community-contribution-terms)
3. [Community Code of Conduct](#3-community-code-of-conduct)
4. [Reporting Security Vulnerabilities](#4-reporting-security-vulnerabilities)
5. [Ways to Contribute](#5-ways-to-contribute)
6. [Development Environment & Testing](#6-development-environment--testing)
7. [Coding, Security & Pull Request Guidelines](#7-coding-security--pull-request-guidelines)

---

## 1. Licensing & Community Stewardship Model

**Secure MCP Community Edition** follows an open/community server stewardship model under the following terms:

* **Community Server License (`AGPL-3.0`)**: The core `secure-mcp-community` codebase is distributed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** (`Copyright © 2026 Harry & Lisa SAS` — see [`LICENSE`](./LICENSE)). Under Section 13 of AGPL-3.0, if you modify the Program and offer interaction with it remotely over a computer network, you must prominently offer network users access to the Corresponding Source of your modified version at no charge.
* **Ancillary Tooling & Commercial Licensing**: Client SDKs, connectors, or companion templates distributed in separate repositories are governed by their respective repository licenses. **Harry & Lisa SAS** acts as the project steward and copyright holder, enabling unified governance, long-term maintenance, relicensing flexibility, and dual-licensing for commercial or enterprise distributions.

---

## 2. Contributor Agreement (Community Contribution Terms)

To maintain a clean intellectual property provenance across community and enterprise distributions, all external contributions to this repository are governed by the following terms between you (**"You"** or **"Contributor"**) and **Harry & Lisa SAS** (**"Steward"**, **"We"**, or **"Us"**):

### 2.1 Definitions

* **"You" (or "Contributor")** means the individual or legal entity submitting a Contribution to Us. For legal entities, "You" includes the entity making the Contribution and all other entities that control, are controlled by, or are under common control with that entity.
* **"Contribution"** means any original work of authorship—including source code, patches, configuration schemas, tests, or documentation, as well as any modifications or additions to an existing work—that is intentionally submitted by You to Us for inclusion in, or documentation of, any project managed by Harry & Lisa SAS (whether via GitHub Pull Request, issue tracker, patch, electronic mail, or other communication channel).

### 2.2 Copyright Assignment & Moral Rights Waiver

1. **Assignment of Copyright**: By submitting a Contribution, You hereby assign to **Harry & Lisa SAS** all right, title, and interest worldwide in and to any copyright and database rights You hold in the Contribution, for the full duration of copyright protection (including any renewals and extensions), effective upon submission.
2. **Fallback Exclusive License (Jurisdictional Safeguard)**: To the extent that any portion of the foregoing copyright assignment is held invalid, ineffective, or unenforceable under applicable mandatory law (for example, in civil-law jurisdictions restricting the transfer of certain rights), You hereby grant to **Harry & Lisa SAS** an exclusive, perpetual, irrevocable, worldwide, royalty-free, fully paid-up, transferable, and unrestrictedly sublicensable license to exercise all rights in the Contribution in any medium and under any license model (open-source, source-available, copyleft, permissive, or proprietary).
3. **Waiver & Non-Assertion of Moral Rights**: To the maximum extent permitted by applicable law, You waive and agree never to assert against Harry & Lisa SAS, its successors, licensees, or downstream users any moral rights, rights of attribution or integrity, database rights, or similar rights that may interfere with Our ownership, modification, relicensing, or distribution of the Contribution.
4. **Public Availability & Grant Back**: Once accepted into `secure-mcp-community`, Harry & Lisa SAS makes the merged codebase publicly available to You and the community under the repository's outbound license ([`LICENSE`](./LICENSE)). In addition, Harry & Lisa SAS grants back to You a non-exclusive, worldwide, royalty-free, irrevocable license to use, reproduce, prepare derivative works of, and distribute Your own Contribution as You originally submitted it.

### 2.3 Patent License & Defensive Termination

* **Patent Grant**: Subject to the terms and conditions of this Agreement, You hereby grant to **Harry & Lisa SAS** and to recipients of software distributed by Harry & Lisa SAS a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable (except as stated in this section) patent license to make, have made, use, offer to sell, sell, import, and otherwise transfer the Contribution, where such license applies only to those patent claims licensable by You that are necessarily infringed by Your Contribution(s) alone or by combination of Your Contribution(s) with the project to which such Contribution(s) were submitted.
* **Defensive Patent Termination**: If You institute patent litigation against any entity (including a cross-claim or counterclaim in a lawsuit) alleging that the project or a Contribution incorporated within the project constitutes direct or contributory patent infringement, then any patent licenses granted to You for that project shall terminate as of the date such litigation is filed.

### 2.4 Representations, Authority & Employer Approval

By submitting a Contribution, You represent and warrant that:

1. **Originality**: Each Contribution is Your original creation and does not knowingly violate or misappropriate any third-party copyright, patent, trademark, trade secret, or contractual obligation.
2. **Legal Authority & Employer Rights**: You are legally entitled to assign the copyright and grant the licenses set forth herein. If Your employer(s) or a client has rights to intellectual property that You create (such as code written within the scope of employment or on company equipment), You represent that You have received explicit permission to submit the Contribution under these terms on behalf of that employer, or that Your employer has waived such rights for Your Contribution, or has executed a separate Corporate Contributor Agreement with Harry & Lisa SAS.
3. **Third-Party Material**: You will **not** include third-party code or material in a Pull Request unless its license is explicitly disclosed in the Pull Request description, is compatible with [`LICENSE`](./LICENSE) and Our distribution requirements, and is clearly marked as `"Submitted on behalf of a third-party: [Name / License]"` rather than Your original work.

### 2.5 No Obligation & Disclaimer of Warranty ("AS IS")

* **No Obligation to Include**: You understand that the decision to include, modify, or remove any Contribution in any project or release is entirely at the discretion of Harry & Lisa SAS, and this Agreement does not obligate You to provide support for Your Contributions.
* **"AS IS" Basis**: Except to the extent required by applicable law or as expressly represented in Section 2.4, Your Contributions are provided on an **"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND**, either express or implied, including, without limitation, any warranties or conditions of merchantability, fitness for a particular purpose, or absence of defects.

### 2.6 Acknowledging These Terms on Pull Requests

Every commit and Pull Request submitted to this repository must include a sign-off line (`git commit -s`) confirming Your agreement to the Contributor Agreement terms in this `CONTRIBUTING.md`:

```text
Signed-off-by: Your Full Name <your.email@example.com>
```

---

## 3. Community Code of Conduct

Our community spaces (issues, pull requests, code reviews, and discussions) are dedicated to providing a welcoming, respectful, and harassment-free experience for everyone—regardless of experience level, gender identity and expression, sexual orientation, disability, personal appearance, race, ethnicity, age, religion, or nationality.

### Expected Behavior

* **Be respectful and collaborative**: Critique code, architecture, and ideas constructively—never people.
* **Be inclusive and welcoming**: Help newcomers navigate the codebase and frame feedback clearly.
* **Assume good intent, act with care**: Seek clarification when requirements or design trade-offs are ambiguous, and acknowledge mistakes gracefully.
* **Prioritize security and user trust**: Treat credential safety, tenant isolation, and backward compatibility with care.

### Unacceptable Behavior

* Harassment, intimidation, personal attacks, derogatory language, or discriminatory jokes and imagery.
* Trolling, sustained disruption of technical discussions, or bad-faith engagement.
* Publishing others' private information (physical or electronic addresses, tokens, or internal infrastructure details) without explicit permission.
* Submitting intentionally malicious code, backdoors, or undisclosed vulnerabilities.

### Enforcement

Project maintainers have the right and responsibility to remove, edit, or reject comments, commits, code, issues, and Pull Requests that do not align with this Code of Conduct, and to ban contributors temporarily or permanently for severe or repeated violations.

---

## 4. Reporting Security Vulnerabilities

**Secure MCP** sits directly in the authentication, authorization, and secret-handling path between AI agents and production APIs.

> **Do NOT report security vulnerabilities in public GitHub issues or public Pull Requests.**

If you discover a security vulnerability (for example: credential leakage into LLM tool metadata or observability logs, authentication/permission bypass, SSRF, TLS verification bypass, or injection flaws):

1. Report it privately to the **Harry & Lisa SAS** maintainers via GitHub Private Vulnerability Reporting (Security Advisories) on the repository or through the maintainers' private security contact channel.
2. Include affected module(s) (`src/...`), reproduction steps or minimal proof-of-concept using mock credentials, and potential impact.
3. Allow reasonable time for triage, patch verification, and coordinated disclosure before sharing details publicly.

---

## 5. Ways to Contribute

* **Bug Reports**: Open an issue describing the expected behavior, actual behavior, Python version, transport (`stdio`, `sse`, or `streamable-http`), and minimal reproduction configuration (with all secrets redacted).
* **Feature Proposals**: For non-trivial changes (new `ToolRegistry` backends, authentication flows, gateway algorithms, or MCP tool surface changes), open a design issue first to align on configuration syntax and security invariants before writing large patches.
* **Code & Tests**: Submit focused Pull Requests fixing bugs, improving performance, or expanding unit/integration coverage in `tests/`.
* **Documentation**: Improve [`README.md`](./README.md), [`docs/documentation.md`](./docs/documentation.md), or [`docs/format.md`](./docs/format.md).

---

## 6. Development Environment & Testing

### Prerequisites

* **Python**: `>= 3.10` (container builds use Python `3.13`).
* **Package Manager**: [`uv`](https://docs.astral.sh/uv/) (recommended) or `python3 -m venv` + `pip`.

### Setup

```bash
# Option A: Using uv (recommended)
uv sync

# Option B: Using venv + pip
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Running the Server Locally (Mock Mode)

Source modules reside in [`src/`](./src). Include `PYTHONPATH=src` and run inside the project virtual environment (`uv run` or `.venv/bin/python`):

```bash
PYTHONPATH=src uv run python src/server.py \
  --transport streamable-http \
  --host 127.0.0.1 \
  --port 8000 \
  --mock-mode
```

### Running the Test Suite

All unit and integration tests in [`tests/`](./tests) use local ephemeral mock HTTP/OAuth2 servers and in-memory backends by default (no live external credentials required):

```bash
# Run all test suites (or substitute `.venv/bin/python` for `uv run python`)
PYTHONPATH=src uv run python -m unittest discover -s tests -v

# Run a single test module
PYTHONPATH=src uv run python -m unittest tests/test_auth.py -v
PYTHONPATH=src uv run python -m unittest tests/test_gateway.py -v
PYTHONPATH=src uv run python -m unittest tests/test_schema_controller.py -v
PYTHONPATH=src uv run python -m unittest tests/test_observability.py -v
PYTHONPATH=src uv run python -m unittest tests/test_agent_onboarding.py -v
PYTHONPATH=src uv run python -m unittest tests/test_url_placeholders.py -v
```

---

## 7. Coding, Security & Pull Request Guidelines

### Mandatory Security Rules

1. **Zero Clear-Text Secrets**: Never commit real API keys, OAuth2 client secrets, JWTs, Vault tokens, database passwords, or private PEM keys in source files, JSON fixtures, tests, or documentation. Vault access keys (`secret_manager.key`) must always reference environment variable *names*, never literal token values.
2. **LLM Context & Telemetry Redaction**: Ensure `list_tools`, `filter_tools`, `search_tools`, error payloads, and `observability.py` records never leak `api_key`, `api_secret`, `client_secret`, `Authorization` headers, or session tokens.
3. **Strict Input & URL Safety**: Preserve RFC 3986 percent-encoding (`safe=""`) on URL path placeholders, reject `None` values on path placeholders, and keep `SchemaController` validation deterministic before any outbound HTTP call is made.
4. **TLS Consistency**: Outbound HTTP, secret manager, cache, and database clients must honor shared TLS settings and custom CA bundles via `src/tls_utils.py`.

### Code & Documentation Standards

* **Python Style**: Write clean, idiomatic Python 3.10+ with explicit type annotations, docstrings for public classes/functions, and non-blocking `asyncio` I/O (`httpx.AsyncClient`) on request paths. Preserve existing comments and docstrings unrelated to your change.
* **Configuration Compatibility**: Follow existing `snake_case` / `kebab-case` key normalization and layered precedence (`CLI flags` > `server_config.json` > `Environment variables` > `Built-in defaults`).
* **Documentation Updates**: Any change to CLI flags, environment variables, JSON configuration schemas (`tools.json`, `server_config.json`, `gateway_config.json`, `frontend_auth_config.json`, `agent_onboarding_config.json`), or MCP tool signatures must update [`README.md`](./README.md) and the corresponding sections in [`docs/`](./docs).

### Pull Request Checklist

Before opening a Pull Request, verify that:

- [ ] Your commits are signed off (`git commit -s`) under the [Contributor Agreement](#2-contributor-agreement-community-contribution-terms).
- [ ] All existing tests pass (`PYTHONPATH=src uv run python -m unittest discover -s tests -v`) and new unit/integration tests cover your changes.
- [ ] Zero secrets, credentials, or internal URLs appear in the diff.
- [ ] Relevant documentation in `README.md` and `docs/` has been updated.
- [ ] Your PR description clearly explains **what** changed, **why** it changed, and **how** it was tested.
