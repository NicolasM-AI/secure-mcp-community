# Référence de Syntaxe des Fichiers de Configuration (`format.md`)

Ce document décrit les règles de syntaxe, les schémas attendus, les alias pris en charge et les valeurs par défaut de **`tools.json`** ainsi que de l'ensemble des fichiers de paramètres utilisés par **Secure MCP** :

1. [Règles générales et ordre de priorité](#1-règles-générales-et-ordre-de-priorité)
2. [`tools.json` / `tools.yaml` — Définitions d'outils et contrôle de schéma](#2-toolsjson--toolsyaml--définitions-doutils-et-contrôle-de-schéma)
3. [`server_config.json` / `server_config.yaml` — Configuration globale du serveur MCP](#3-server_configjson--server_configyaml--configuration-globale-du-serveur-mcp)
4. [`gateway_config.json` / `gateway_config.yaml` — Throttling, Rate Limiting et Idempotence](#4-gateway_configjson--gateway_configyaml--throttling-rate-limiting-et-idempotence)
5. [`frontend_auth_config.json` / `frontend_auth_config.yaml` — Authentification Frontend (IdP tiers)](#5-frontend_auth_configjson--frontend_auth_configyaml--authentification-frontend-idp-tiers)
6. [`agent_onboarding_config.json` / `agent_onboarding_config.yaml` — Onboarding et permissions des agents](#6-agent_onboarding_configjson--agent_onboarding_configyaml--onboarding-et-permissions-des-agents)
7. [`policy_bundle.json` / `policy_bundle.yaml` — Définition des politiques et gouvernance HITL](#7-policy_bundlejson--policy_bundleyaml--définition-des-politiques-et-gouvernance-hitl)
8. [`decisions.json` / `decisions.yaml` — Fichier de décisions Human-in-the-Loop (HITL) en lot](#8-decisionsjson--decisionsyaml--fichier-de-décisions-human-in-the-loop-hitl-en-lot)
9. [Paramètres de déploiement Helm (`values.yaml` dans `secure-mcp-helm-charts`)](#9-paramètres-de-déploiement-helm-valuesyaml-dans-secure-mcp-helm-charts)

---

## 1. Règles générales et ordre de priorité

* **Encodage et formats acceptés** : Tous les fichiers de configuration sont encodés en **UTF-8**. L'ensemble de la suite Secure MCP (`secure-mcp-community` et `secure-mcp-client`) prend en charge de façon universelle le format **JSON** (`.json`) ainsi que le format **YAML** (`.yaml`, `.yml`). La détection s'effectue automatiquement selon l'extension du fichier ou par analyse de syntaxe via `yaml.safe_load`.
* **Casse des clés** : La majorité des parseurs (`server_config`, `schema_control`, `frontend_auth_config`, `agent_onboarding_config`, `policy_bundle`) normalisent automatiquement le `kebab-case` en `snake_case` (ex. `"client-id-secret"` $\rightarrow$ `"client_id_secret"`). Privilégiez `snake_case` par cohérence.
* **Ordre de priorité au démarrage (`server.py`)** :
  1. Arguments de ligne de commande (`--flag`)
  2. Fichier `server_config.json` ou `server_config.yaml` (`--server-config` ou `SERVER_CONFIG`)
  3. Variables d'environnement (`TOKEN_URL`, `TOOLS_PATH`, `VAULT_ADDR`, etc.)
  4. Valeurs par défaut internes
* **Ordre de précédence des politiques de sécurité (`PolicyManager`)** :
  1. `global_locked` (défaut) : La `GlobalPolicy` fait autorité absolue ; une `ToolPolicy` ne peut qu'ajouter des restrictions.
  2. `tool_preferred` : Une `ToolPolicy` déclarée spécifiquement pour un outil surcharge les paramètres globaux.
  3. `most_restrictive` : La règle la plus stricte l'emporte dynamiquement champ par champ.
* **Résolution des chemins relatifs** : Dans `server_config`, les chemins relatifs vers `tools_path`, `gateway_config`, `frontend_auth_config`, `agent_onboarding_config` et `policy_file` sont résolus par rapport au répertoire courant, puis automatiquement par rapport au dossier contenant le fichier de configuration du serveur.
* **Zéro secret en clair** : Les jetons d'accès aux gestionnaires de secrets (`secret_manager.key` pour Vault, `client_id_env` / `client_secret_env` pour le frontend, `admin_api_key_env`, `connection.api_key`) doivent référencer des **noms de variables d'environnement** (ou des secrets Vault / Google Secret Manager), jamais des secrets en clair dans les fichiers JSON ou YAML.

---

## 2. `tools.json` / `tools.yaml` — Définitions d'outils et contrôle de schéma

Chargé via `--tools-path` (`TOOLS_PATH`), importé en base via `src/tool_registry_client.py` (ou `secure-mcp-tools` / `secure-mcp tool push`), ou transmis directement à `call_from_config`.

### 2.1 Formes racines acceptées

Le chargeur (`ToolRegistry` / `extract_tools_from_source` / `config_loader.py`) accepte **4 structures**, indifféremment en JSON ou en YAML :

1. **Catalogue objet (recommandé)** :
   ```json
   {
     "tools": [ { "identity": { ... }, "connection": { ... } } ],
     "inputs": { "param_global_par_defaut": "valeur" }
   }
   ```
2. **Tableau JSON direct** : `[ { "identity": { ... }, "connection": { ... } } ]`
3. **Outil unique** : `{ "identity": { "name": "...", "tool_id": "..." }, "display_fields": ["tool_id", "name", "input"], "connection": { ... } }`
4. **Répertoire de fichiers `.json`** : parcours récursif trié alphabétiquement de tous les `.json`, avec déduplication automatique par `identity.name` (`deduplicate: true`).

---

### 2.2 Bloc `identity` (Métadonnées de l'outil)

| Clé | Type | Requis | Défaut | Description / Règles de syntaxe |
| :--- | :--- | :---: | :--- | :--- |
| `name` | `string` | **Oui** | — | Identifiant unique de l'outil (ex. `"create_sepa_transfer"`). |
| `description` | `string` | Non | `""` | Description fonctionnelle exploitée par la recherche texte / vectorielle (`pgvector`). |
| `version` | `string` | Non | — | Version sémantique de l'outil (ex. `"1.0.0"`). |
| `tags` | `string` ou `string[]` | Non | `""` | Liste de tags séparés par des virgules (`"payments,sepa,write"`) ou tableau JSON normalisé automatiquement en chaîne séparée par des virgules (sans doublons, insensible à la casse). |
| `group` / `category` | `string` | Non | — | Regroupement logique / métier de l'outil. |
| `author` / `editor` | `string` | Non | — | Équipe ou auteur responsable de la définition. |

---

### 2.3 Bloc `connection` (Appel HTTP et authentification amont)

| Clé | Type | Requis | Défaut | Description / Règles de syntaxe |
| :--- | :--- | :---: | :--- | :--- |
| `url` | `string` | **Oui** | — | URL complète ou chemin contenant des placeholders `{param}` ou `{{param}}` (caractères autorisés : `a-zA-Z0-9_.-`). Les placeholders sont obligatoires, non-nullables et encodés selon RFC 3986. |
| `method` | `string` | Non | `"GET"` | Méthode HTTP (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, etc.), normalisée en majuscules. Pour `POST`/`PUT`/`PATCH`, les paramètres hors URL sont envoyés en corps JSON ; pour les autres méthodes, en query string (les valeurs `null` sont omises). |
| `headers` | `object` | Non | `{}` | En-têtes HTTP statiques (ex. `{"Accept": "application/json"}`). |
| `auth_mechanism` | `string` | Non | auto | `"token"` (jeton Bearer / OAuth2 géré par le serveur) ou `"api_secret"`. |
| `auth_id` | `string` | Non | `null` | Identifiant logique d'authentification (alias : `auth_config_id`, `auth_config.id`). Dès qu'il est renseigné, active le mécanisme `"token"` (`OAuth2TokenManager` global du serveur ou `_token_<auth_id>` dans `session_state`). |
| `auth_type` | `string` | Non | auto | `"oauth2"`, `"token"`, `"bearer"` (mode jeton) ; ou `"basic"` (`Authorization: Basic`), `"custom"` (`X-API-Key` + `X-API-Secret`), `"bearer"` avec `api_key`. |
| `api_key` | `string` | Non | `null` | Nom de la variable d'environnement contenant la clé API (résolu via `os.getenv(api_key, api_key)`). |
| `api_secret` | `string` | Non | `null` | Nom de la variable d'environnement contenant le secret API (pour `basic` ou `X-API-Secret`). |

---

### 2.4 Bloc `data` (Entrées, valeurs par défaut, mapping et sortie)

| Clé | Type | Requis | Défaut | Description / Règles de syntaxe |
| :--- | :--- | :---: | :--- | :--- |
| `input` | `object` | Non | `{}` | Dictionnaire `{ "<nom_param>": <type_ou_règle> }`. Chaque entrée peut être un type simple (`"text"`, `"int"`, `"real"`, `"boolean"`, `"list"`, `"object"`), une union de types (`["int", "text"]`), ou un objet complet de règles (voir § 2.5). |
| `input_values` | `object` | Non | `{}` | Valeurs par défaut injectées lors de l'exécution si l'appelant ne les fournit pas. |
| `mapping` | `object` | Non | `{}` | Renommage bidirectionnel `{ "nom_cote_mcp": "nom_cote_api" }`. S'applique aux placeholders d'URL, au corps JSON / query params et à la validation de schéma. Le paramètre réservé Python `from_` est aussi automatiquement converti en `from` s'il n'est pas déclaré tel quel. |
| `output` | `object` | Non | `{"result": "object"}` | Schéma documentaire de la réponse retournée par l'API (exposé par `list_tools`/`search_tools`, **non validé à l'exécution**). |

**Ordre de précédence des valeurs d'entrée** (du plus faible au plus fort) :
1. Valeurs globales du fichier (`inputs`, `input`, `arguments`, `params`, `values` à la racine du JSON)
2. `tool.inputs` (à la racine de l'outil)
3. `tool.data.input_values`
4. Dictionnaire `inputs` passé lors de l'appel MCP
5. Arguments nommés supplémentaires (`kwargs`) de l'appel

---

### 2.5 Bloc `schema_control` (Validation stricte des entrées — `schema_controller.py`)

Les règles de validation peuvent être définies directement dans `data.input.<champ>` et/ou surchargées dans `schema_control` (alias : `input_schema_control`, `data.schema_control`, `annotations.schema_control`). Toute violation bloque l'appel **avant** la requête HTTP amont avec `status_code: 400` et `error_code: "schema_validation_failed"`.

#### Paramètres de niveau racine de `schema_control`

| Clé | Type | Défaut | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `true` | Active ou désactive le contrôle de schéma pour cet outil (peut aussi être directement un booléen `"schema_control": false`). |
| `allow_unknown_fields` | `boolean` | `true` | Si `false`, rejette tout paramètre d'entrée absent de `data.input`, `schema_control.fields` et `data.mapping`. |
| `behaviour` / `behavior` | `string` | — | Si défini à `"strict"`, `"forbid_extra"` ou `"closed"`, force automatiquement `allow_unknown_fields: false`. |
| `required` | `string[]` | `[]` | Liste des noms de paramètres obligatoires (en plus des placeholders d'URL `{param}`, toujours requis). |
| `fields` | `object` | `{}` | Règles par paramètre (alias acceptés : `properties`, `parameters`, `input`, ou clés placées directement dans `schema_control`). |

#### Types canoniques supportés (`type` / `types`)

* **`"text"`** (alias : `"string"`, `"str"`)
* **`"int"`** (alias : `"integer"`, `"long"`) — exclut strictement les booléens (`true`/`false`) et les flottants.
* **`"real"`** (alias : `"real_number"`, `"real_numbers"`, `"real number"`, `"real numbers"`, `"float"`, `"double"`, `"decimal"`, `"number"`) — accepte `int` et `float` finis ; rejette strictement `bool`, `NaN` et `Infinity`.
* **`"boolean"`** (alias : `"bool"`)
* **`"list"`** (alias : `"array"`, `"sequence"`)
* **`"object"`** (alias : `"dict"`, `"dictionary"`, `"map"`, `"record"`)
* **`"any"`** (alias : `"*"`)
* **Union de types** : tableau de types, ex. `"type": ["int", "text"]`.

#### Règles communes à tous les types

| Règle (et alias) | Type attendu | Description |
| :--- | :--- | :--- |
| `required` | `boolean` | Rend le paramètre obligatoire (`false` par défaut à la racine, `true` pour les placeholders d'URL et les clés d'un `expected_keys` dict). |
| `nullable` | `boolean` | Autorise la valeur `null` (`false` par défaut ; forcé à `false` sur les placeholders d'URL). |
| `equal` (`equals`, `eq`, `const`, `exact`) | `any` | Égalité stricte de type et de valeur (`true != 1`). |
| `in_list` (`enum`, `allowed_values`) | `list` | La valeur doit appartenir à la liste fournie. |
| `not_in_list` (`not_in`, `excluded_values`) | `list` | La valeur ne doit pas figurer dans la liste interdite. |

#### Règles pour les nombres (`int` et `real`)

| Règle (et alias) | Format attendu | Description |
| :--- | :--- | :--- |
| `in_range` | `[min, max]` ou `{"min": x, "max": y, "inclusive": true, "inclusive_min": true, "inclusive_max": true}` | Nombre compris dans l'intervalle (`min <= max`). Inclusif par défaut. |
| `outside_range` | `[min, max]` ou `{"min": x, "max": y, ...}` | Nombre strictement en dehors de l'intervalle interdit. |
| `above` (`gt`, `greater_than`) | `number` | Strictement supérieur (`val > x`). |
| `above_or_equal` (`gte`, `minimum`) | `number` | Supérieur ou égal (`val >= x`). |
| `below` (`lt`, `less_than`) | `number` | Strictement inférieur (`val < x`). |
| `below_or_equal` (`lte`, `maximum`) | `number` | Inférieur ou égal (`val <= x`). |

> **Attention** : Pour borner un nombre, utilisez `in_range: [min, max]` ou `minimum` / `maximum` (`gte` / `lte`), et non `min` / `max` seuls à la racine du champ.

#### Règles pour les chaînes de caractères (`text`)

| Règle (et alias) | Format attendu | Description |
| :--- | :--- | :--- |
| `strictly_equal` | `string` | Égalité exacte sensible à la casse. |
| `length_min` (`min_length`) | `int` | Longueur minimale de la chaîne. |
| `length_max` (`max_length`) | `int` | Longueur maximale de la chaîne. |
| `regex` (`pattern`) | `string` | Expression régulière Python valide (utilisée avec `re.fullmatch` par défaut, ou `re.search` si `"regex_fullmatch": false`). Permet notamment de contrôler le format syntaxique d'une date (ex. `"^\\d{4}-\\d{2}-\\d{2}$"`). |
| `is_email` | `boolean` | Vérifie la syntaxe d'adresse e-mail. |
| `is_iban` | `boolean` | Vérifie la structure ISO 13616, la longueur par pays et la clé **MOD-97** de l'IBAN (espaces tolérés). |
| `is_phone_number` (`is_phone`) | `boolean` | Vérifie un numéro de téléphone E.164 ou formaté (7 à 15 chiffres). |
| `text_distance` | `object` | Contrôle de distance d'édition par rapport à une ou plusieurs cibles (`"target"` : `string` ou `string[]`). |

**Syntaxe de `text_distance`** (deux conventions équivalentes supportées) :
```json
{
  "distance": "levenshtein",
  "distance_value": 2,
  "target": ["SEPA", "INSTANT_SEPA"],
  "mode": "max"
}
```
ou `{"distance": 2, "distance_value": "SEPA", "metric": "levenshtein", "mode": "max"}`.
* **Métriques (`distance` / `metric`)** : `"levenshtein"` (`"edit"`), `"damerau_levenshtein"` (`"damerau"`), `"hamming"`, `"normalized_levenshtein"` (`"normalized"`), `"jaro_winkler"` (`"jaro"`).
* **Modes (`mode`)** : `"max"` (défaut : `dist <= seuil`), `"min"` (`dist >= seuil`), `"equal"` (`dist == seuil`).

#### Règles pour les listes (`list`)

| Règle (et alias) | Format attendu | Description |
| :--- | :--- | :--- |
| `list_length` | `int`, `[min, max]` ou `{"min": x, "max": y, "equal": z}` | Contrainte sur le nombre d'éléments de la liste. |
| `list_length_min` / `list_length_max` | `int` | Bornes minimale / maximale du nombre d'éléments (alias `length_min` / `length_max` si le type est exclusivement `"list"`). |
| `list_element_types` (`list_element_type`, `items`, `elem_type`) | `string`, `string[]` ou `object` | Type simple, union de types ou sous-schéma complet validé récursivement sur chaque élément `list[i]`. |

#### Règles pour les objets (`object`)

| Règle (et alias) | Format attendu | Description |
| :--- | :--- | :--- |
| `expected_keys` (`properties`, `fields`) | `string[]` ou `object` | Liste des noms de clés attendues, ou dictionnaire `{ "<clé>": <sous-schéma> }` validé récursivement. Dans la forme dictionnaire, chaque clé a `required: true` par défaut (sauf si `"required": false` est précisé sur la sous-clé). |
| `behaviour` (`behavior`, `key_behaviour`, `mode`) | `string` | Politique sur les clés attendues et supplémentaires (défaut : `"allow_extra"`) :<br>• `"strict"` (`"exact"`, ou `"additional_properties": false`) : toutes les `expected_keys` requises + **aucune clé supplémentaire**.<br>• `"allow_extra"` (`"open"`, `"flexible"`) : toutes les `expected_keys` requises + clés supplémentaires autorisées.<br>• `"forbid_extra"` (`"subset"`, `"closed"`, `"no_extra"`) : `expected_keys` optionnelles (sauf `required_keys`) + **aucune clé hors `expected_keys`**.<br>• `"partial"` (`"optional"`) : `expected_keys` optionnelles (sauf `required_keys`) + clés supplémentaires autorisées. |
| `required_keys` | `string[]` | Liste explicite de clés obligatoires dans l'objet (même en mode `"partial"` ou `"forbid_extra"`). |
| `elem_type` (`element_type`, `value_type`, `additional_properties`) | `string`, `string[]` ou `object` | Sous-schéma appliqué aux valeurs des clés dynamiques n'ayant pas de schéma dédié dans `expected_keys`. |

---

### 2.6 Bloc `annotations` (Indicateurs comportementaux MCP)

Normalisé automatiquement au chargement avec les valeurs par défaut suivantes :

| Clé | Type | Défaut | Description |
| :--- | :--- | :--- | :--- |
| `title` | `string` | `identity.name` | Titre lisible de l'outil. |
| `readOnlyHint` | `boolean` | `method == "GET"` | Indique si l'outil est sans effet de bord. |
| `writeHint` | `boolean` | `method in {POST,PUT,PATCH,DELETE}` | Surcharge optionnelle utilisée par la Gateway pour déterminer si l'appel est une écriture (`write_only`). |
| `destructiveHint` | `boolean` | `false` | Indique une action destructive (suppression, révocation). |
| `idempotentHint` | `boolean` | `false` | Indique si des appels répétés produisent le même effet. |
| `openWorldHint` | `boolean` | `false` | Indique une interaction avec un système externe ouvert. |
| `requireHITLHint` | `boolean` | `true` | Indique si une confirmation humaine (*Human-in-the-Loop*) est recommandée. |

---

### 2.7 Bloc `errors` (Mapping déclaratif des erreurs HTTP et métier)

Placé à la racine de l'outil (`tool.errors`) ou dans `tool.data.errors`. Accepte un **dictionnaire** (recommandé) ou une **liste d'objets** (`[{"code": "404", "description": "..."}]`).

* **Clés de correspondance évaluées par ordre de priorité** :
  1. Code erreur métier extrait de la réponse JSON amont (`error_code`, `code`, `type`, `reason`, `status`, `error.code`, ex. `"INSUFFICIENT_FUNDS"`).
  2. Erreurs réseau : `"timeout"`, `"network_error"`, `"connection_error"`.
  3. Code HTTP exact en chaîne : `"400"`, `"401"`, `"403"`, `"404"`, `"409"`, `"422"`, `"429"`, `"500"`, etc.
  4. Classe HTTP générique : `"4xx"` ou `"5xx"`.
  5. Clé de repli : `"default"`.
* **Valeur associée** : simple `string` de description ou objet `{"code": "...", "description": "...", "retryable": false, ...}` (alias de description : `message`, `detail`, `summary`).
* **Variables dynamiques interpolables dans les messages** : tout paramètre d'entrée `{nom_param}`, ainsi que `{status_code}`, `{http_code}`, `{tool_name}` et `{api_error}`.

---

### 2.8 Exemple complet de fichier `tools.json`

```json
{
  "tools": [
    {
      "identity": {
        "name": "execute_sepa_wire",
        "group": "Payments",
        "category": "Transfers",
        "author": "Platform Team",
        "version": "1.0.0",
        "description": "Exécute un virement SEPA après contrôle strict des paramètres",
        "tags": "payments,sepa,iban,write"
      },
      "connection": {
        "method": "POST",
        "url": "https://api.bank.example.com/v1/wires/{wire_type}",
        "headers": {
          "Accept": "application/json",
          "Content-Type": "application/json"
        },
        "auth_mechanism": "token",
        "auth_id": "main_oauth"
      },
      "data": {
        "input": {
          "wire_type": "text",
          "beneficiary_iban": { "type": "text", "required": true, "is_iban": true },
          "amount": { "type": "real", "required": true, "in_range": [0.01, 100000.0] },
          "execution_date": { "type": "text", "regex": "^\\d{4}-\\d{2}-\\d{2}$" },
          "tags": {
            "type": "list",
            "list_length": [1, 5],
            "list_element_types": { "type": "text", "length_max": 32 }
          },
          "contact": {
            "type": "object",
            "required": true,
            "behaviour": "strict",
            "expected_keys": {
              "email": { "type": "text", "is_email": true },
              "phone": { "type": "text", "is_phone_number": true, "required": false }
            }
          }
        },
        "input_values": {
          "wire_type": "SEPA"
        },
        "mapping": {
          "beneficiary_iban": "creditorIban"
        },
        "output": {
          "transfer_id": "string",
          "status": "string"
        }
      },
      "schema_control": {
        "enabled": true,
        "allow_unknown_fields": false
      },
      "annotations": {
        "readOnlyHint": false,
        "destructiveHint": false,
        "idempotentHint": true,
        "requireHITLHint": true
      },
      "errors": {
        "400": "Requête SEPA invalide pour le type '{wire_type}'.",
        "INSUFFICIENT_FUNDS": {
          "code": "INSUFFICIENT_FUNDS",
          "description": "Provision insuffisante pour un montant de {amount} EUR.",
          "retryable": false
        },
        "5xx": "Service bancaire temporairement indisponible (HTTP {status_code}).",
        "default": "Échec de '{tool_name}' (HTTP {status_code}) : {api_error}"
      },
      "throttling": {
        "algorithm": "gcra",
        "behavior": "wait_and_retry",
        "max_wait_seconds": 3.0,
        "scopes": {
          "endpoint": { "quota": "50/s", "burst": 60 }
        }
      },
      "rate_limiting": {
        "algorithm": "token_bucket",
        "behavior": "429",
        "scopes": {
          "endpoint*user_id": { "limit": 10, "window": "1m" },
          "endpoint*user_id*input_param": {
            "limit": 1,
            "window": "30s",
            "param_names": ["beneficiary_iban", "amount"]
          }
        }
      },
      "idempotency": {
        "enabled": true,
        "ttl_seconds": 300,
        "scopes": ["endpoint*user_id*input_param"],
        "duplicate_behavior": "return_cached",
        "in_flight_behavior": "wait_and_retry"
      }
    }
  ]
}
```

---

## 3. `server_config.json` / `server_config.yaml` — Configuration globale du serveur MCP

Chargé via `--server-config` (`-f`) ou la variable d'environnement `SERVER_CONFIG` (`load_server_config` dans `src/server.py`). Le fichier peut être fourni indifféremment en format **JSON** (`.json`) ou **YAML** (`.yaml`, `.yml`).

* **Utilisation avec Docker au runtime** : montez le fichier (et tout dossier référencé par `tools_path`, `gateway_config`, `frontend_auth_config`, `agent_onboarding_config`, `policy_file`) en lecture seule via `-v "$(pwd)/config:/config:ro"` puis passez `--server-config /config/server_config.json` (ou `.yaml`) ou `-e SERVER_CONFIG=/config/server_config.yaml`. Définissez `"host": "0.0.0.0"` dans la configuration pour exposer le port du conteneur (`-p`) et assurez-vous que les fichiers montés sont lisibles par l'utilisateur non-root `mcp` (`uid=10001`, ex. `chmod 0644` ou `--user "$(id -u):$(id -g)"`).

### 3.1 Organisation des sections

Les clés peuvent être placées **à plat à la racine** ou regroupées dans les sous-objets dédiés suivants :
* `secret_manager` : connexion à **HashiCorp Vault** ou **Google Secret Manager** et références des secrets OAuth2 backend.
* `oauth` (alias : `auth`, `backend_auth`) : configuration OAuth2 `client_credentials` vers les API amont.
* `registry` : source du registre d'outils (`json`, `yaml`, `postgres`, `redis`, `mongodb`, `firestore`, `memory`).
* `server` : transport MCP, hôte, port, URL de base, mode mock, `schema_control_enabled`.
* `tls` : certificats serveur HTTPS et mTLS.
* `observability` : activation et URL Redis/Valkey dédiée à l'observabilité.
* `gateway` / `gateway_config` : chemin vers `gateway_config.json` / `.yaml` ou objet inline (voir § 4).
* `frontend_auth` / `frontend_auth_config` : chemin vers `frontend_auth_config.json` / `.yaml` ou objet inline (voir § 5).
* `agent_onboarding` / `agent_onboarding_config` (alias `onboarding_config`) : chemin vers `agent_onboarding_config.json` / `.yaml` ou objet inline (voir § 6).
* `policy` / `policy_file` / `policy_config` : chemin vers `policy_bundle.json` / `.yaml` ou objet inline (voir § 7).

### 3.2 Paramètres détaillés de `server_config.json`

| Section / Clé | Type | Variable d'env. / Flag CLI | Défaut | Règles et valeurs acceptées |
| :--- | :--- | :--- | :--- | :--- |
| **`secret_manager.provider`** (alias `type`, ou `secret_manager` string) | `string` | `SECRET_MANAGER_PROVIDER` / `--secret-manager` | `"gcp"` | `"vault"` (`"hashicorp"`, `"hashicorp_vault"`, `"hcv"`) ou `"gcp"` (`"google"`, `"google_secret_manager"`, `"gsm"`). |
| **`secret_manager.key`** (alias `vault_key`, `vault_token_env`, `key_env`) | `string` | `SECRET_MANAGER_KEY` / `--secret-manager-key` | `"VAULT_TOKEN"` (Vault) / ADC (GCP) | **Vault** : **obligatoirement** le nom d'une variable d'environnement (ex. `"VAULT_TOKEN"`, jamais le jeton en clair).<br>**GCP** : optionnel ; nom d'une variable d'env. ou chemin d'un fichier JSON de Service Account (si omis : ADC / Workload Identity). |
| **`secret_manager.role_id_env`** & **`secret_id_env`** | `string` | `VAULT_ROLE_ID` / `VAULT_SECRET_ID` | `null` | Noms des variables d'env. pour l'authentification AppRole Vault (alternative à `key`). |
| **`secret_manager.project_id`** | `string` | `SECRET_PROJECT_ID` (`GOOGLE_CLOUD_PROJECT` / `VAULT_SECRET_PREFIX`) | `null` | ID du projet GCP, ou préfixe de chemin sous le moteur KV Vault (`<mount>/data/<project_id>/<secret>`). |
| **`secret_manager.vault_addr`** | `string` | `VAULT_ADDR` / `--vault-addr` | `"http://127.0.0.1:8200"` | URL du serveur HashiCorp Vault. |
| **`secret_manager.mount_point`** (alias `vault_mount`) | `string` | `VAULT_MOUNT_POINT` / `--vault-mount` | `"secret"` | Point de montage du moteur KV Vault. |
| **`secret_manager.namespace`** | `string` | `VAULT_NAMESPACE` / `--vault-namespace` | `null` | Namespace Vault Enterprise / HCP. |
| **`secret_manager.kv_version`** | `int` | `VAULT_KV_VERSION` | `2` | Version du moteur KV Vault (`1` ou `2`). |
| **`secret_manager.client_id_secret`** (alias `client_id_secret_name`, `secrets.client_id`) | `string` | `CLIENT_ID_SECRET` / `--client-id-secret` | `null` | Référence du secret contenant le `client_id` OAuth2 backend (voir formats ci-dessous). |
| **`secret_manager.client_secret_secret`** (alias `client_secret_name`, `secret_name`, `secrets.client_secret`) | `string` | `CLIENT_SECRET_SECRET` / `--client-secret-secret` | `null` | Référence du secret contenant le `client_secret` OAuth2 backend. |
| **`secret_manager.client_id_version`** / **`client_secret_version`** | `string` | — | `"latest"` | Version du secret à lire dans GCP ou Vault KV v2. |
| **`oauth.token_url`** | `string` | `TOKEN_URL` / `--token-url` | `"http://localhost"` | Endpoint OAuth2 pour la génération du jeton backend (`grant_type=client_credentials`). |
| **`oauth.scope`** | `string` ou `string[]` | `SCOPE` / `--scope` | `"default"` | Scopes OAuth2 séparés par un espace ou liste de chaînes. |
| **`oauth.client_id`** / **`client_secret`** | `string` | `CLIENT_ID` / `CLIENT_SECRET` | `""` | Identifiants directs (déconseillé en production ; préférer `client_id_secret` / `client_secret_secret`). |
| **`oauth.mock_mode`** | `boolean` | `MOCK_MODE` / `--mock-mode` | `false` | Génère des jetons simulés hors-ligne pour les tests locaux. |
| **`registry.registry_source`** | `string` | `REGISTRY_SOURCE` / `--registry-source` | auto | `"json"`, `"postgres"` (`"postgre"`, `"postgresql"`), `"redis"`, `"mongodb"` (`"mongo"`), `"firestore"`, `"memory"`. |
| **`registry.tools_path`** | `string` | `TOOLS_PATH` / `--tools-path` | `./tools` | Chemin d'un fichier `tools.json` ou d'un dossier de fichiers `.json`. |
| **`registry.registry_options`** | `object` | `POSTGRES_DSN`, `REDIS_URL`, `MONGO_URI`, etc. | `{}` | Options spécifiques passées à `ToolRegistry` (`table`, `collection`, `dsn`, `url`, `uri`, `db_name`, `project_id`, `vector_column`). |
| **`server.transport`** | `string` | `MCP_TRANSPORT` / `--transport` | `"stdio"` | `"stdio"`, `"sse"` ou `"streamable-http"`. |
| **`server.host`** / **`server.port`** | `string` / `int` | `HOST` / `PORT` | `"127.0.0.1"` / `8000` | Interface et port d'écoute HTTP/SSE. |
| **`server.api_base_url`** | `string` | `API_BASE_URL` / `--api-base-url` | `"http://localhost"` | URL de base préfixée aux appels `call_api` utilisant un chemin relatif (`/v1/...`). |
| **`server.schema_control_enabled`** | `boolean` | `SCHEMA_CONTROL_ENABLED` / `--schema-control` | `true` | Active/désactive globalement `SchemaController`. |
| **`server.agent_registration`** (alias `require_agent_registration`) | `boolean` | `REQUIRE_AGENT_REGISTRATION` / `--agent-registration` | `null` | Active/désactive l'obligation d'onboarding et de validation d'un agent avant toute connexion à un endpoint. |
| **`server.tool_display_fields`** | `string` ou `string[]` | `TOOL_DISPLAY_FIELDS` / `--tool-display-fields` | `null` | Liste des attributs d'un outil exposés aux agents (`"tool_id,name,description,input"`). Les secrets d'authentification sont strictement filtrés et jamais exposés. |
| **`server.allow_partial_config`** | `boolean` | `ALLOW_PARTIAL_CONFIG` / `--partial-config` | `false` | Permet à `call_from_config` d'exécuter des configurations partielles en complétant automatiquement l'URL, la méthode et l'authentification depuis le registre. |
| **`rate_limit_cache_url`** (alias `gateway_cache_url`, `cache_url`, `store_url`) | `string` | `RATE_LIMIT_CACHE_URL` / `--rate-limit-cache-url` | `"memory"` | Store du rate-limiting : `"memory"`, `"redis://..."`, `"rediss://..."`, `"valkey://..."`, `"valkeys://..."`, `"unix://..."`. |
| **`observability.enabled`** | `boolean` | `OBSERVABILITY_ENABLED` / `--observability` | `true` | Active l'enregistrement des appels d'outils et métriques serveur. |
| **`observability.redis_url`** (alias `store_url`, `cache_url`) | `string` | `OBSERVABILITY_REDIS_URL` / `--observability-redis-url` | mémoire dédiée | URL Redis/Valkey dédiée à la base d'observabilité. |
| **`tls.certfile`** / **`tls.keyfile`** | `string` | `TLS_CERTFILE` / `TLS_KEYFILE` | `null` | Certificat et clé privée PEM pour activer HTTPS (TLS 1.2+) sur `streamable-http` / `sse`. |
| **`tls.ca_certs`** | `string` | `TLS_CA_CERTS` / `--tls-ca-certs` | `null` | Bundle CA PEM utilisé pour les connexions sortantes et la vérification mTLS. |
| **`tls.client_auth`** | `boolean` | `TLS_CLIENT_AUTH` / `--tls-client-auth` | `false` | Exige un certificat client valide (mTLS `CERT_REQUIRED`). |

#### Syntaxe des références de secrets (`client_id_secret` / `client_secret_secret`)
Trois notations sont prises en charge :
1. **Secrets séparés** : `"client_id_secret": "mcp-oauth-id"`, `"client_secret_secret": "mcp-oauth-secret"`.
2. **Sélecteur de clé `#<champ>`** dans un secret structuré : `"client_id_secret": "oauth#client_id"`, `"client_secret_secret": "oauth#client_secret"` (ou via `"client_id_secret_key"` / `"client_secret_secret_key"`).
3. **Extraction JSON automatique** : si le secret `"oauth"` contient un JSON `{"client_id": "...", "client_secret": "..."}`, pointer les deux propriétés vers `"oauth"` extrait automatiquement chaque champ.

### 3.3 Exemple complet de `server_config.json`

```json
{
  "secret_manager": {
    "provider": "vault",
    "vault_addr": "https://vault.corp.internal:8200",
    "mount_point": "secret",
    "project_id": "secure-mcp",
    "key": "VAULT_TOKEN",
    "client_id_secret": "oauth#client_id",
    "client_secret_secret": "oauth#client_secret"
  },
  "oauth": {
    "token_url": "https://auth.api.example.com/oauth2/token",
    "scope": ["accounts:read", "transfers:write"]
  },
  "registry": {
    "registry_source": "json",
    "tools_path": "./tools.json"
  },
  "server": {
    "api_base_url": "https://api.example.com",
    "transport": "streamable-http",
    "host": "0.0.0.0",
    "port": 8000,
    "schema_control_enabled": true
  },
  "rate_limit_cache_url": "rediss://rate-limit-cache.internal:6379/0",
  "observability": {
    "enabled": true,
    "redis_url": "rediss://observability-cache.internal:6379/0"
  },
  "tls": {
    "certfile": "/etc/mcp-tls/tls.crt",
    "keyfile": "/etc/mcp-tls/tls.key",
    "ca_certs": "/etc/mcp-tls/ca.crt",
    "client_auth": false
  },
  "gateway_config": "./gateway_config.json",
  "frontend_auth_config": "./frontend_auth_config.json",
  "agent_onboarding_config": "./agent_onboarding_config.json"
}
```

---

## 4. `gateway_config.json` / `gateway_config.yaml` — Throttling, Rate Limiting et Idempotence

Chargé via `--gateway-config`, `GATEWAY_CONFIG`, ou la clé `gateway` / `gateway_config` de `server_config.json` (`gateway_config_manager.py`). Supporte **JSON** et **YAML**.

### 4.1 Structure racine et ordre de fusion

```json
{
  "defaults": {
    "throttling": { ... },
    "rate_limiting": { ... },
    "idempotency": { ... }
  },
  "tools": {
    "<nom_outil>": {
      "throttling": { ... },
      "rate_limiting": { ... },
      "idempotency": { ... }
    }
  },
  "endpoints": {
    "POST /v1/transfers/*": {
      "throttling": { ... },
      "rate_limiting": { ... },
      "idempotency": { ... }
    }
  }
}
```

* **Clés de `endpoints`** : `"<MÉTHODE> <URL_ou_chemin>"` (ex. `"GET https://api.example.com/v1/users/{id}"`, `"POST /v1/wires/*"`, `"* /v1/public/*"`, ou simplement `"/v1/items"`). Supporte les placeholders `{id}` / `{{id}}` et le joker `*`. `endpoints` peut aussi être une liste d'objets contenant `"endpoint"` (ou `"url"`/`"path"`) et `"method"`.
* **Priorité de résolution** : `defaults` $\rightarrow$ règles inline définies sur l'outil dans `tools.json` $\rightarrow$ surcharges dans `gateway_config.json` (`tools` puis `endpoints`), fusionnées scope par scope (un bloc `{"enabled": false}` sans règles désactive explicitement la section héritée).

### 4.2 Les 5 niveaux de granularité (`scopes`)

Évalués dans cet ordre déterministe (du plus global au plus fin) :

| Scope canonique | Alias acceptés | Clé de comptage | Particularité |
| :--- | :--- | :--- | :--- |
| `endpoint` | `global`, `tool`, `endpoint_level` | Par outil / endpoint globalement | Protège la capacité globale du service amont. |
| `endpoint*ip` | `ip`, `client_ip`, `endpoint_ip` | Endpoint $\times$ IP cliente | Limite les rafales par adresse IP. |
| `endpoint*session_level` | `session`, `session_id`, `session_level`, `endpoint*session` | Endpoint $\times$ `session_id` MCP | Régule les boucles d'un agent dans une session. |
| `endpoint*user_id` | `user`, `user_id`, `endpoint*user` | Endpoint $\times$ `user_id` | Quotas équitables par utilisateur. |
| `endpoint*user_id*input_param` | `user_param`, `input_param`, `endpoint_user_param` | Endpoint $\times$ `user_id` $\times$ empreinte SHA-256 des paramètres | Par défaut **`write_only: true`** (s'applique uniquement aux écritures `POST`/`PUT`/`PATCH`/`DELETE` ou `writeHint: true`). |

### 4.3 Syntaxe de `throttling` et `rate_limiting`

Formes raccourcies acceptées : `false` (désactivé), `"50/s"` (quota direct sur le scope `endpoint`), ou objet complet :

| Clé (et alias) | Type | Défaut (`throttling` / `rate_limiting`) | Valeurs et règles |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `true` si des règles existent, sinon `false` | Active ou désactive la politique. |
| `algorithm` (`using`, `strategy`) | `string` | `"token_bucket"` / `"sliding_window"` | `"fixed_window"` (`"fixed"`), `"sliding_window"` (`"sliding"`), `"token_bucket"` (`"token"`), `"leaking_bucket"` (`"leaky_bucket"`), `"gcra"`. |
| `behavior` (`on_limit`, `exceed_behavior`, `action`) | `string` | `"wait_and_retry"` / `"429"` | `"429"` (alias `"deny"`, `"reject"`, rejet immédiat HTTP 429) ou `"wait_and_retry"` (alias `"wait"`, `"queue"`, mise en file d'attente puis réessai). |
| `max_wait_seconds` (`timeout`) | `number` | `10.0` | Attente maximale en file (`>= 0`) en mode `wait_and_retry` avant rejet `429`. |
| `max_queue_size` | `int` | `100` | Taille maximale de la file d'attente par clé de scope (`>= 0`). |
| `scopes` (`rules`) | `object` ou `list` | `{}` | Map `{ "<scope>": <règle> }` ou liste `[{"scope": "...", ...}]`. |

**Champs d'une règle de scope** (exigent soit `quota`, soit `limit > 0`) :
* **`quota`** (alias `rate`) : chaîne `throttled-py` de la forme `"<limite>/<unité>"`, ex. `"50/s"`, `"120/m"`, `"1000/h"`, `"5000/d"` (optionnellement `"50/s burst 60"`).
* **`limit`** (alias `max_requests`, `requests`) + **`window`** (alias `window_seconds`, `period`) : entier positif + durée en secondes ou avec unité (`ms`, `s`/`sec`, `m`/`min`, `h`/`hr`, `d`/`day`, `w`/`week` — ex. `60`, `"500ms"`, `"30s"`, `"5m"`, `"1h"` ; défaut `60s` si `window` est omis).
* **`burst`** (`int`) : capacité de rafale maximale.
* **`cost`** (`int`, défaut `1`) : poids consommé par requête (`>= 1`).
* **`param_names`** (alias `input_params`, `params`) : liste de noms de paramètres (ou chaîne séparée par virgules, ou `"*"` pour tous) entrant dans le calcul du condensat `endpoint*user_id*input_param`.
* **`write_only`** (`boolean`, défaut `true` sur `endpoint*user_id*input_param`, `false` ailleurs ; ou `"apply_to_readonly": true`).

### 4.4 Syntaxe de `idempotency`

Accepte `true` (active avec les valeurs par défaut), `false`, ou un objet :

| Clé (et alias) | Type | Défaut | Valeurs et règles |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `true` | Active la déduplication idempotente. |
| `ttl_seconds` (`ttl`, `window_seconds`) | `number` ou `string` | `300.0` (`5m`) | Durée de conservation du résultat en cache (accepte `"5m"`, `300`, etc.). |
| `scopes` (`scope`) | `string` ou `string[]` | `["endpoint*user_id*input_param"]` | Scopes utilisés lorsque aucun en-tête `Idempotency-Key` explicite n'est fourni. |
| `param_names` (`input_params`, `params`) | `string[]` ou `string` | tous (`null`) | Sous-ensemble des paramètres d'entrée composant la clé d'idempotence. |
| `write_only` | `boolean` | `true` | Limite l'idempotence aux requêtes d'écriture (sauf si `methods` est défini ou `apply_to_readonly: true`). |
| `methods` | `string[]` | `null` | Liste explicite de méthodes HTTP ciblées (ex. `["POST", "PATCH"]`). |
| `duplicate_behavior` (`on_duplicate`, `behavior`) | `string` | `"return_cached"` | `"return_cached"` (`"replay"`, `"cache"`), `"409"` (`"conflict"`) ou `"429"` (`"deny"`). |
| `in_flight_behavior` (`on_in_flight`) | `string` | `"wait_and_retry"` | Comportement si une requête identique est déjà en cours d'exécution : `"wait_and_retry"` (`"wait"`), `"409"` ou `"429"`. |
| `max_wait_seconds` (`timeout`) | `number` | `15.0` | Temps d'attente maximal de fin d'exécution d'une requête *in-flight*. |
| `cache_errors` | `boolean` | `false` | Si `false`, les réponses en erreur amont relâchent le verrou au lieu d'être mises en cache. |

---

## 5. `frontend_auth_config.json` / `frontend_auth_config.yaml` — Authentification Frontend (IdP tiers)

Chargé via `--frontend-auth-config`, `FRONTEND_AUTH_CONFIG` ou `server_config.json` / `server_config.yaml` (`frontend_auth_config.py`). Configure l'authentification des utilisateurs/clients auprès d'un serveur d'identité tiers avant l'exécution des outils MCP. Les formats **JSON** et **YAML** sont acceptés.

### 5.1 Structure racine

Supporte le mode **multi-fournisseurs** (recommandé) ou un objet fournisseur unique directement à la racine :

```json
{
  "default_provider": "company_auth",
  "expose_mcp_tools": true,
  "providers": {
    "company_auth": { ... }
  }
}
```
* `default_provider` (`string`) : identifiant du provider utilisé par défaut.
* `expose_mcp_tools` (`boolean`, défaut `false`) : expose sur le serveur MCP les outils d'authentification (`auth_login`, `auth_oauth_authorize_url`, `auth_oauth_exchange`, `auth_status`, `auth_refresh`, `auth_logout`, etc.).

### 5.2 Configuration d'un fournisseur (`providers.<id>`)

| Clé / Sous-bloc | Type | Requis | Défaut | Règles de syntaxe |
| :--- | :--- | :---: | :--- | :--- |
| `name` | `string` | Non | `<provider_id>` | Nom d'affichage du fournisseur d'identité. |
| `enabled` | `boolean` | Non | `true` | Active/désactive ce fournisseur. |
| `mock_mode` | `boolean` | Non | `false` | Désactive l'obligation de définir les endpoints HTTP réels lors de tests locaux. |
| `methods` (`auth_methods`) | `string[]` ou `string` | Non | `["oauth2", "id_password"]` | Au moins une méthode parmi :<br>• `"oauth2"` (alias `oauth`, `oidc`, `openid`, `openid_connect`)<br>• `"id_password"` (alias `password`, `credentials`, `login`, `username_password`, `basic`)<br>• `"bearer_token"` (alias `bearer`, `token`, `jwt`, `access_token`). |
| `endpoints` | `object` | **Oui** *(hors mock)* | — | Si `"oauth2"` est activé, `endpoints.token` est obligatoire. Si `"id_password"` est activé, `endpoints.login` ou `endpoints.token` est obligatoire. |
| `workflow` | `object` | Non | voir § 5.4 | Pipeline d'étapes, grant OAuth2, PKCE, vérification et propagation des jetons. |
| `validated_id_types` (`id_validation`) | `object` ou `list` | Non | `["email", "phone"]` | Formats d'identifiants acceptés pour `id_password` (peut aussi être imbriqué sous `id_password`). |
| `password_policy` | `object` | Non | voir § 5.5 | Règles de complexité du mot de passe avant envoi à l'IdP. |
| `oauth` | `object` | Non | `{}` | `client_id_env`, `client_secret_env` (variables d'env.), `scope`/`scopes` (`string` ou `string[]`), `redirect_uri`, `audience`. |
| `default_credentials` | `object` | Non | `{}` | Identifiants par défaut optionnels via indirection `id_env`, `password_env`, `access_token_env` (`token_env`). |

### 5.3 Bloc `endpoints`

* **`base_url`** (alias `issuer`) : URL de base préfixée aux endpoints relatifs.
* **Endpoints standards reconnus** : `authorize` (`auth_url`), `token` (`token_url`), `login` (`signin`, `authenticate`), `userinfo` (`profile`), `introspect`, `refresh` (`refresh_url`), `revoke` (`logout`), `jwks` (`jwks_uri`), `device_authorization` (`device_code`), `mfa_verify` (`mfa`, `challenge`), plus tout endpoint personnalisé dans `custom` ou directement dans `endpoints`.
* Chaque endpoint peut être une simple **chaîne URL** (`"/oauth2/token"`) ou un **objet détaillé** :
  ```json
  {
    "url": "/api/v1/auth/login",
    "method": "POST",
    "content_type": "application/json",
    "headers": {},
    "id_field": "id",
    "password_field": "password",
    "id_type_field": "id_type",
    "id_type_field_map": { "email": "email_address", "phone": "msisdn" },
    "auth_mode": "body",
    "extra_params": {},
    "timeout_seconds": 15.0
  }
  ```
  (`auth_mode` : `"body"` | `"basic"` | `"bearer"` | `"none"`).

### 5.4 Bloc `workflow`

| Clé | Type | Défaut | Valeurs acceptées |
| :--- | :--- | :--- | :--- |
| `default_method` | `string` | 1re méthode de `methods` | `"oauth2"`, `"id_password"` ou `"bearer_token"`. |
| `oauth_grant_type` (`grant_type`, `oauth_flow`) | `string` | `"authorization_code"` | `"authorization_code"`, `"authorization_code_pkce"` (`"pkce"`), `"client_credentials"`, `"password"` (`"ropc"`), `"refresh_token"`, `"device_code"`. |
| `use_pkce` | `boolean` | `false` (`true` si `pkce`) | Active PKCE `S256` sur le flux Authorization Code. |
| `steps` | `object` ou `string[]` | auto selon `grant_type` | Séquence d'étapes par méthode parmi : `validate_id`, `validate_password`, `authenticate_credentials`, `oauth_authorize`, `oauth_exchange_code`, `oauth_client_credentials`, `oauth_password_grant`, `oauth_device_code`, `extract_tokens`, `verify_token`, `fetch_userinfo`, `refresh_token`, `mfa_challenge`. |
| `token_verification` (`verify_on_tool_call`) | `string` | `"cache_only"` | `"cache_only"` (`"session"`), `"userinfo"`, `"introspect"`, `"none"` (`"disabled"`). |
| `auto_refresh` | `boolean` | `true` | Rafraîchit automatiquement les jetons expirés disposant d'un `refresh_token`. |
| `require_auth_for_tool_calls` (`require_auth`) | `boolean` | `true` | Exige une session authentifiée pour `call_api` et `call_from_config`. |
| `protect_discovery_tools` | `boolean` | `false` | Si `true`, exige aussi l'authentification sur `list_tools`, `filter_tools`, `search_tools`. |
| `protected_tools` / `exempt_tools` | `string[]` | `[]` | Liste blanche / liste d'exemption explicite de noms d'outils MCP. |
| `propagate_token_to_backend` | `boolean` | `false` | Transmet le Bearer token utilisateur à l'API backend si aucun jeton backend dédié n'est utilisé. |
| `propagate_user_to_gateway` | `boolean` | `true` | Injecte le `user_id` authentifié dans le contexte de la Gateway (quotas `endpoint*user_id`). |
| `session_ttl_seconds` / `token_buffer_seconds` | `int` | `3600` / `60` | Durée de vie de session en cache et marge d'expiration anticipée (secondes). |
| `token_response_mapping` | `object` | OIDC standard | Mapping des clés de la réponse jeton (`access_token`, `refresh_token`, `expires_in`, `token_type`, `user_id`: `"sub"`). |

### 5.5 Blocs `validated_id_types` et `password_policy`

* **`validated_id_types`** (alias `id_validation`) :
  * `types` : liste non vide parmi `"email"` (`mail`), `"phone"` (`mobile`, `tel`, `msisdn`), `"username"` (`login`), `"uuid"` (`guid`), `"employee_id"` (`matricule`, `staff_id`, `badge_id`), `"numeric_id"` (`account_id`), ou types personnalisés définis dans `custom_patterns` (`{"corp_id": "^EMP-[0-9]{6}$"}`).
  * Paramètres optionnels : `min_phone_digits` (`7`), `max_phone_digits` (`15`), `min_username_length` (`3`), `max_username_length` (`64`), `normalize_lowercase_email` (`true`), `normalize_strip_phone_separators` (`false`).

* **`password_policy`** (les compteurs acceptent un entier `>= 0` ou un booléen `true` $\rightarrow 1$ / `false` $\rightarrow 0$) :
  * `min_length` (défaut `8`) / `max_length` (défaut `128`, ou `null` sans limite) — ou `length` (`int` ou `{"min": 10, "max": 128}`).
  * `capital` (alias `min_uppercase`, `uppercase`, `require_uppercase` ; défaut `0` si le bloc `password_policy` est présent mais la clé omise, `1` si `password_policy` est omis).
  * `lowercase` (alias `min_lowercase`, `require_lowercase` ; défaut `0`).
  * `numbers` (alias `min_numbers`, `digits`, `min_digits`, `require_digits` ; défaut `0` si omis dans le dict).
  * `special_characters` (alias `min_special_characters`, `special_chars`, `symbols` ; accepte aussi directement une chaîne de caractères spéciaux ce qui fixe le minimum à `1`).
  * `special_characters_set` (alias `allowed_special_characters`, `special_charset`).
  * `forbid_whitespace` (alias `no_spaces`, inverse de `allow_whitespace` ; défaut `false`).
  * `disallow_id_in_password` (alias `forbid_id_in_password` ; défaut `false`).
  * `custom_regex` (`string`, optionnel).

*(Voir le fichier de référence complet [`frontend_auth_config.json`](./frontend_auth_config.json) à la racine du dépôt.)*

---

## 6. `agent_onboarding_config.json` / `agent_onboarding_config.yaml` — Onboarding et permissions des agents

Chargé via `--agent-onboarding-config`, `AGENT_ONBOARDING_CONFIG` ou `server_config.json` / `server_config.yaml` (`agent_onboarding.py` & `agent_permissioning.py`). Les formats **JSON** et **YAML** sont acceptés.

### 6.1 Règles de politique (`AgentOnboardingPolicy`)

> **Important** : Dès qu'un fichier ou dictionnaire `agent_onboarding_config` est chargé explicitement, **`enforce_agent_permissions` vaut `true` par défaut** (sauf si `"enforce_agent_permissions": false` est précisé). Les listes acceptent un tableau JSON `["a", "b"]` ou une chaîne séparée par des virgules `"a,b"`. La comparaison texte est insensible à la casse ; une liste `blocked_*` l'emporte toujours sur `allowed_*`.

| Clé | Type | Défaut | Description |
| :--- | :--- | :--- | :--- |
| `allowed_providers` / `blocked_providers` | `string[]` | `[]` | Fournisseurs d'agents autorisés / bloqués (ex. `["google", "anthropic"]`). |
| `allowed_organizations` / `blocked_organizations` | `string[]` | `[]` | Organisations clientes ou éditrices autorisées / bloquées. |
| `allowed_roles` / `blocked_roles` | `string[]` | `[]` | Rôles fonctionnels d'agents autorisés / bloqués. |
| `allowed_clients` / `blocked_clients` | `string[]` | `[]` | Applications clientes autorisées / bloquées. |
| `allowed_llms` / `blocked_llms` | `string[]` | `[]` | Modèles LLM autorisés / bloqués. |
| `allowed_languages` | `string[]` | `[]` | Langages d'implémentation autorisés (ex. `["python", "typescript"]`). |
| `allowed_ip_ranges` / `blocked_ip_ranges` | `string[]` | `[]` | Adresses IPv4/IPv6 ou plages CIDR (ex. `["10.0.0.0/8", "192.168.1.0/24"]`). |
| `allowed_endpoints` / `disallowed_endpoints` | `string[]` | `[]` | Outils ou patterns d'endpoints que les agents ont le droit (ou l'interdiction) de demander à l'onboarding. |
| `enforce_agent_permissions` (alias `agent_registration`, `require_agent_registration`, `agent_registration_required`) | `boolean` | `true` *(avec fichier)* | Contrôle les permissions de l'agent sur chaque appel `call_api`, `call_from_config` et `call_from_tool_id`. Bloque les appels anonymes si activé. |
| `require_agent_token` | `boolean` | `false` | Exige un `agent_token` valide (`agtok_...` via `X-Agent-Token` ou `agent_context`) sur chaque appel. |
| `require_ip_match` | `boolean` | `false` | Vérifie que l'IP appelante correspond à `agent_ip_address` déclarée lors de l'onboarding. |
| `auto_approve_permissions` (alias `auto_approve`) | `boolean` | `false` | Approuve immédiatement les `endpoints` demandés à l'onboarding sans validation administrateur manuelle. |
| `auto_approve_permission_requests` | `boolean` | `false` | Approuve automatiquement les demandes ultérieures d'extension de permissions. |
| `protect_discovery_tools` | `boolean` | `false` | Applique également le contrôle de permissions sur `list_tools`, `filter_tools`, `search_tools`. |
| `expose_mcp_tools` | `boolean` | `false` | Expose les outils MCP d'onboarding et de demande de permissions aux agents. |
| `admin_api_key_env` | `string` | `"AGENT_ADMIN_API_KEY"` | Nom de la variable d'environnement contenant la clé d'administration (`X-Admin-Key`) pour approuver/révoquer les permissions via les routes `/agents/*`. |

#### Syntaxe des permissions d'endpoints (`endpoints`, `allowed_endpoints`, `disallowed_endpoints`)
* `"*"` : accès complet à tous les outils et endpoints.
* `"execute_sepa_wire"` ou `"tool:execute_sepa_wire"` : accès à un outil nommé du registre (`tool:*` autorise tous les outils nommés).
* `"GET /v1/accounts/{id}"` ou `"POST /v1/transfers/*"` : méthode HTTP + chemin/URL avec placeholders `{id}` ou wildcard `*`.
* `"/v1/accounts/*"` ou `"ANY /v1/accounts/*"` : toute méthode HTTP sur ce chemin.

### 6.2 Exemple de `agent_onboarding_config.json`

```json
{
  "allowed_providers": ["google", "anthropic", "internal"],
  "allowed_organizations": ["acme-finops", "acme-treasury"],
  "allowed_languages": ["python", "typescript"],
  "allowed_ip_ranges": ["10.0.0.0/8", "127.0.0.1/32"],
  "blocked_ip_ranges": ["10.99.0.0/16"],
  "allowed_endpoints": ["execute_sepa_wire", "GET /v1/accounts/*"],
  "disallowed_endpoints": ["DELETE *"],
  "enforce_agent_permissions": true,
  "require_agent_token": true,
  "require_ip_match": true,
  "auto_approve_permissions": false,
  "admin_api_key_env": "AGENT_ADMIN_API_KEY"
}
```

### 6.3 Schéma du payload `agent_identity` (soumis à `POST /agents/onboard`)

Les **9 champs suivants sont obligatoires** (acceptés dans un wrapper `{"agent_identity": {...}}` ou à plat) :

| Champ obligatoire | Alias acceptés | Format attendu |
| :--- | :--- | :--- |
| `agent_name` | `name` | Chaîne non vide. |
| `agent_provider` | `provider` | Chaîne non vide (ex. `"google"`). |
| `agent_author_organization` | `author_organization`, `organization`, `org`, `author_org` | Chaîne non vide (sert aussi à rattacher `organization_id` dans l'observabilité). |
| `agent_role` | `role` | Chaîne non vide (ex. `"treasury_assistant"`). |
| `agent_client` | `client`, `client_app` | Chaîne non vide. |
| `agent_primary_language` | `primary_language`, `language`, `lang` | Chaîne non vide (ex. `"python"`). |
| `agent_llm` | `llm`, `model`, `foundation_model` | Chaîne non vide (ex. `"gemini-2.5-pro"`). |
| `agent_ip_address` | `ip_address`, `ip`, `client_ip` | Adresse IPv4/IPv6 ou CIDR valide (ex. `"10.12.4.15"`). |
| `endpoints` | `requested_endpoints`, `endpoints_to_access`, `tools`, `permissions` | Liste de chaînes (ou chaîne séparée par virgules) utilisant la syntaxe de permissions ci-dessus. |

Champs optionnels : `agent_id` (`id`) et `metadata` (`object`).

---

## 7. `policy_bundle.json` / `policy_bundle.yaml` — Définition des politiques et gouvernance HITL

Chargé au démarrage du serveur via `--policy-file` (`POLICY_FILE`), ou administré dynamiquement à chaud via les routes REST `/policies/*` et la CLI `secure-mcp-policies` / `secure-mcp policy push`. Les fichiers peuvent être rédigés indifféremment en **JSON** ou en **YAML**.

### 7.1 Structure racine du bundle (`PolicyBundle`)

Un bundle regroupe la politique globale, la stratégie de précédence et les politiques spécifiques par outil :

| Clé | Type | Requis | Défaut | Description |
| :--- | :--- | :---: | :--- | :--- |
| `version` | `string` | Non | `"1.0"` | Version du format de bundle de politiques. |
| `precedence` | `string` | Non | `"global_locked"` | Stratégie d'arbitrage entre `GlobalPolicy` et `ToolPolicy` : `"global_locked"`, `"tool_preferred"` ou `"most_restrictive"`. |
| `global_policy` | `object` | Non | `{}` | Règles de gouvernance par défaut s'appliquant à tous les outils du catalogue. |
| `tool_policies` | `object` | Non | `{}` | Dictionnaire `{ "<nom_outil>": { ... } }` contenant les règles spécifiques par outil. |

### 7.2 Schéma des règles (`GlobalPolicy` et `ToolPolicy`)

Chaque politique globale ou par outil peut déclarer les contraintes suivantes :

| Clé | Type | Défaut | Description |
| :--- | :--- | :--- | :--- |
| `auth_required` | `boolean` | `true` | Exige une session ou un jeton d'authentification valide pour exécuter l'outil. |
| `registry_only` | `boolean` | `true` | Interdit l'appel d'endpoints arbitraires non déclarés préalablement dans le registre d'outils. |
| `allowed_schemes` | `string[]` | `["https", "http"]` | Schémas d'URL amont autorisés (ex. interdire `http` en production). |
| `allowed_domains` | `string[]` | `[]` *(tous autorisés)* | Liste blanche de domaines ou FQDN autorisés (supporte les wildcards tels que `*.acme.corp`). |
| `blocked_domains` | `string[]` | `[]` | Liste noire de domaines formellement interdits (l'emporte sur `allowed_domains`). |
| `allowed_tools` | `string[]` | `["*"]` | Liste des noms d'outils MCP autorisés. |
| `blocked_tools` | `string[]` | `[]` | Liste des noms d'outils MCP formellement interdits. |
| `allowed_methods` | `string[]` | `[]` *(toutes autorisées)* | Méthodes HTTP autorisées (`GET`, `POST`, `PUT`, `DELETE`, etc.). |
| `blocked_methods` | `string[]` | `[]` | Méthodes HTTP interdites. |
| `rate_limit` | `int` | `null` | Limite optionnelle de requêtes par minute appliquée par la politique. |
| `hitl` / `hitl_config` | `object` | `null` | Configuration de la porte d'approbation humaine avant exécution (voir § 7.3). |

### 7.3 Bloc `hitl` / `hitl_config` (Human-in-the-Loop)

Lorsqu'une politique active HITL, tout appel d'outil déclenche la création d'un enregistrement d'approbation (`ApprovalRecord`), suspend l'appel et retourne un statut `403 pending_approval` contenant un `approval_id`.

| Clé | Type | Défaut | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `false` | Active la suspension systématique pour approbation humaine. |
| `approvers` | `string[]` | `[]` | Liste des identifiants d'utilisateurs, adresses email ou rôles habilités à valider la demande. |
| `timeout_seconds` | `float` | `300.0` | Délai maximum en secondes alloué pour recueillir la décision humaine (défaut : 5 minutes). |
| `auto_reject_on_timeout` | `boolean` | `true` | Rejette automatiquement la requête avec statut `expired` si aucun approbateur n'a statué avant expiration. |
| `notify_channel` | `string` | `"none"` | Canal d'alerte pour les approbateurs (`"slack"`, `"teams"`, `"email"`, `"webhook"`, etc.). |
| `notify_target` | `string` | `""` | Cible du canal (URL de webhook, nom de salon Slack `#ops-approvals`, ou liste d'emails). |
| `allow_self_approval` | `boolean` | `false` | Interdit ou autorise l'agent ou l'utilisateur initiateur à approuver sa propre requête. |
| `conditions` | `object` | `{}` | Règles métier conditionnelles (ex. seuils financiers `{"amount_gt": 10000}`). |

### 7.4 Exemples complets de bundle de politiques

#### Exemple YAML (`policy_bundle.yaml`)

```yaml
version: "1.0"
precedence: global_locked

global_policy:
  auth_required: true
  registry_only: true
  allowed_schemes:
    - https
  allowed_domains:
    - "*.acme.internal"
    - "api.partner.com"
  blocked_domains:
    - "malicious.test"
  allowed_methods:
    - GET
    - POST
  blocked_methods:
    - DELETE

tool_policies:
  execute_sepa_wire:
    auth_required: true
    hitl:
      enabled: true
      approvers:
        - "treasury-lead@acme.corp"
        - "risk-officer@acme.corp"
      timeout_seconds: 600.0
      auto_reject_on_timeout: true
      notify_channel: slack
      notify_target: "#treasury-approvals"
      allow_self_approval: false

  get_account_balance:
    auth_required: true
    hitl:
      enabled: false
```

#### Exemple JSON équivalent (`policy_bundle.json`)

```json
{
  "version": "1.0",
  "precedence": "global_locked",
  "global_policy": {
    "auth_required": true,
    "registry_only": true,
    "allowed_schemes": ["https"],
    "allowed_domains": ["*.acme.internal", "api.partner.com"],
    "blocked_domains": ["malicious.test"],
    "allowed_methods": ["GET", "POST"],
    "blocked_methods": ["DELETE"]
  },
  "tool_policies": {
    "execute_sepa_wire": {
      "auth_required": true,
      "hitl": {
        "enabled": true,
        "approvers": ["treasury-lead@acme.corp", "risk-officer@acme.corp"],
        "timeout_seconds": 600.0,
        "auto_reject_on_timeout": true,
        "notify_channel": "slack",
        "notify_target": "#treasury-approvals",
        "allow_self_approval": false
      }
    },
    "get_account_balance": {
      "auth_required": true,
      "hitl": {
        "enabled": false
      }
    }
  }
}
```

---

## 8. `decisions.json` / `decisions.yaml` — Fichier de décisions Human-in-the-Loop (HITL) en lot

Ce fichier est utilisé par l'utilitaire en ligne de commande `secure-mcp-approvals decide --batch <fichier>` ainsi que par le client d'approbation Python (`ApprovalClient.decide_batch()`) pour valider ou rejeter en une seule transaction un lot de requêtes en attente.

### 8.1 Structure du fichier de décisions

La racine contient la clé **`decisions`**, associée à une liste d'objets de décision :

| Clé par décision | Type | Requis | Valeurs acceptées | Description |
| :--- | :--- | :---: | :--- | :--- |
| `approval_id` | `string` | **Oui** | Identifiant valide | Identifiant unique de la demande d'approbation (ex. `"appr_01HXYZ..."`). |
| `decision` | `string` | **Oui** | `"approve"`, `"reject"` | Décision humaine appliquée à la demande (accepte aussi `"approved"`, `"rejected"`). |
| `comment` / `reason` | `string` | Non | `""` | Motif ou justification consigné dans l'historique d'audit. |
| `reviewer` | `string` | Non | `"operator"` | Identifiant ou adresse email de l'opérateur humain ayant pris la décision. |

### 8.2 Exemples de fichiers de décisions

#### Exemple YAML (`decisions.yaml`)

```yaml
decisions:
  - approval_id: "appr_01J8A4F129B8C"
    decision: "approve"
    reviewer: "alice@acme.corp"
    comment: "Plafond de virement et bénéficiaire conformes au protocole."

  - approval_id: "appr_01J8A4G882K19"
    decision: "reject"
    reviewer: "bob@acme.corp"
    comment: "IBAN bénéficiaire non renseigné dans la base des tiers validés."
```

#### Exemple JSON équivalent (`decisions.json`)

```json
{
  "decisions": [
    {
      "approval_id": "appr_01J8A4F129B8C",
      "decision": "approve",
      "reviewer": "alice@acme.corp",
      "comment": "Plafond de virement et bénéficiaire conformes au protocole."
    },
    {
      "approval_id": "appr_01J8A4G882K19",
      "decision": "reject",
      "reviewer": "bob@acme.corp",
      "comment": "IBAN bénéficiaire non renseigné dans la base des tiers validés."
    }
  ]
}
```

---

## 9. Paramètres de déploiement Helm (`values.yaml` dans `secure-mcp-helm-charts`)

Le chart Kubernetes officiel est maintenu dans le dépôt compagnon **`secure-mcp-helm-charts`** (sous `charts/secure-mcp/values.yaml`, validé par `charts/secure-mcp/values.schema.json`). Il suit des règles strictes de livraison des secrets et de chiffrement :

* **`credentials.source`** : `"auto"` (défaut), `"file"`, `"env"`, `"vault"` ou `"existingSecret"`.
  * **`credentials.files.*`** : contenu lu uniquement au moment du `helm install --set-file credentials.files.<clé>=/chemin/secret` et injecté en `data` base64 (jamais `stringData` en clair dans `values.yaml`).
  * **`credentials.filePaths.*`** : chemins de fichiers montés dans le conteneur (CSI Secret Store, volumes).
  * **`credentials.env.*`** : **uniquement des noms de variables d'environnement** (ex. `"MCP_POSTGRES_PASSWORD"`), jamais un mot de passe brut.
  * **`credentials.vault`** : livraison directe depuis HashiCorp Vault (`authMethod`: `"kubernetes"`, `"token"` ou `"approle"` ; `agentInject: true|false`) avec références de secrets au format `"<chemin>#<champ>"` dans `credentials.vault.secrets.*`.
* **`tls`** : `enabled: true` par défaut (chiffrement de bout en bout HTTPS / `rediss://` / PostgreSQL `verify-full` / MongoDB `requireTLS`), avec génération automatique d'une CA de cluster (`autoGenerate: true`) ou certificats existants (`existingSecret`).
* **Sections applicatives embarquées** : `server` (paramètres `server.py`), `gatewayConfig` (rendu en ConfigMap `gateway_config.json`), `frontendAuthConfig` (rendu en `frontend_auth_config.json`), `agentOnboardingConfig` (rendu en `agent_onboarding_config.json`), `toolsDatabase` (`postgres` / `mongodb` / `redis` / `firestore`), `rateLimitCache` et `observability` (instances Redis/Valkey séparées).
