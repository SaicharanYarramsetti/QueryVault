# AI Security v2-1 — Complete Architecture & Technical Reference

> **Apollo Healthcare AI Security Platform**
> Two-product, defense-in-depth framework for securing natural language-to-SQL (NL-to-SQL) queries in healthcare environments.

---

## Table of Contents

1. [System Overview](#1-system-overview)
2. [High-Level Architecture](#2-high-level-architecture)
3. [Directory Structure](#3-directory-structure)
4. [Technology Stack](#4-technology-stack)
5. [Product 1 — XenSQL (NL-to-SQL Engine)](#5-product-1--xensql-nl-to-sql-engine)
6. [Product 2 — QueryVault (AI Security Framework)](#6-product-2--queryvault-ai-security-framework)
7. [Security Zones — Deep Dive](#7-security-zones--deep-dive)
8. [RBAC & Zero-Trust Identity](#8-rbac--zero-trust-identity)
9. [Database Architecture](#9-database-architecture)
10. [API Reference](#10-api-reference)
11. [Authentication & Authorization](#11-authentication--authorization)
12. [Dashboard (React Frontend)](#12-dashboard-react-frontend)
13. [End-to-End Data Flow](#13-end-to-end-data-flow)
14. [Configuration & Environment Variables](#14-configuration--environment-variables)
15. [Compliance Framework Mapping](#15-compliance-framework-mapping)
16. [Deployment](#16-deployment)
17. [Testing](#17-testing)
18. [Known Limitations](#18-known-limitations)

---

## 1. System Overview

This platform is a **production-grade AI security layer** built for Apollo Healthcare. It solves the problem of letting hospital staff query databases using plain English while enforcing strict access controls, compliance requirements, and attack detection.

### Two Core Products

| Product | Port | Responsibility |
|---------|------|----------------|
| **XenSQL** | 8900 | Converts natural language questions into valid SQL queries |
| **QueryVault** | 8950 | Security gateway — validates, monitors, controls, audits every query |

### Three Supporting Services

| Service | Port | Role |
|---------|------|------|
| **Dashboard** | 3001 | React web UI for users and admins |
| **Redis** | 6379 | Sessions, conversation context, caching |
| **PostgreSQL** | 5432 | Audit store + pgvector for schema embeddings |

### Two External Graph / KV Stores

| Service | Role |
|---------|------|
| **Neo4j Aura** | Schema knowledge graph + RBAC policy graph |
| **MySQL 8.0** | Clinical (ApolloHIS) + HR (ApolloHR) target databases |

---

## 2. High-Level Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                        User / Dashboard (3001)                        │
│              React 18 + Tailwind + Vite → Nginx proxy                │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ HTTPS / JWT
                                ▼
┌──────────────────────────────────────────────────────────────────────┐
│                    QueryVault  (Port 8950)                            │
│                  FastAPI · Python 3.11+                               │
│                                                                       │
│  ┌──────────────────────────────────────────────────────────────┐    │
│  │  ZONE 1 — PRE-MODEL           Identity + Threat Detection    │    │
│  │   1a. JWT identity resolution (RS256)                        │    │
│  │   1b. Injection scanner (200+ patterns)                      │    │
│  │   1c. Schema probing detector (8 patterns)                   │    │
│  │   1d. Behavioral fingerprinting (30-day rolling)             │    │
│  │   1e. Threat classifier (weighted composite score)           │    │
│  └──────────────────────────┬───────────────────────────────────┘    │
│                             │ SecurityContext                         │
│  ┌──────────────────────────▼───────────────────────────────────┐    │
│  │  ZONE 2 — MODEL BOUNDARY       Context Minimization          │    │
│  │   PolicyResolver → ColumnScoper → RowFilter → DomainFilter   │    │
│  │   Generates PermissionEnvelope (filtered schema)             │    │
│  └──────────────────────────┬───────────────────────────────────┘    │
│                             │ filtered_schema + contextual_rules      │
└─────────────────────────────┼────────────────────────────────────────┘
                              │ HTTP POST
                              ▼
┌──────────────────────────────────────────────────────────────────────┐
│                     XenSQL  (Port 8900)                               │
│                  FastAPI · Python 3.11+                               │
│                                                                       │
│   12-Stage Pipeline:                                                  │
│   1.Ambiguity → 2.Terminology → 3.Intent → 4.Embed → 5.Retrieve     │
│   → 6.Rank → 7.Optimize → 8.Prompt → 9.Generate → 10.Parse          │
│   → 11.Confidence → 12.Conversation                                  │
└──────────────────────────────┬───────────────────────────────────────┘
                               │ SQL string
                               ▼
┌──────────────────────────────────────────────────────────────────────┐
│                    QueryVault (continues)                             │
│                                                                       │
│  ┌──────────────────────────────────────────────────────────────┐    │
│  │  ZONE 3 — POST-MODEL           SQL Validation                │    │
│  │   Gate1: Structural (syntax, no DML)                         │    │
│  │   Gate2: Classification (column sensitivity vs clearance)    │    │
│  │   Gate3: Behavioral (UNION, system tables, file ops)         │    │
│  │   Hallucination Detector + Query Rewriter                    │    │
│  └──────────────────────────┬───────────────────────────────────┘    │
│                             │ validated + rewritten SQL               │
│  ┌──────────────────────────▼───────────────────────────────────┐    │
│  │  ZONE 4 — EXECUTION            Resource-Bounded Execution    │    │
│  │   CircuitBreaker → ResourceGovernor → Executor               │    │
│  │   → ResultSanitizer                                          │    │
│  └──────────────────────────┬───────────────────────────────────┘    │
│                             │ results                                 │
│  ┌──────────────────────────▼───────────────────────────────────┐    │
│  │  ZONE 5 — CONTINUOUS           Audit & Anomaly               │    │
│  │   AuditStore (SHA-256 hash chain) + AnomalyDetector          │    │
│  │   + ComplianceReporter + AlertManager                        │    │
│  └──────────────────────────────────────────────────────────────┘    │
└──────────────────────────────────────────────────────────────────────┘
                              │
         ┌────────────────────┼──────────────────────┐
         ▼                    ▼                       ▼
   MySQL 8 (HIS/HR)    PostgreSQL 16          Neo4j Aura
   Clinical + HR data  Financial + Analytics   Policies + Schema graph
```

---

## 3. Directory Structure

```
ai_security_v2-1/
├── ai_security_v2/
│   ├── xensql/                              # Product 1: NL-to-SQL Engine
│   │   ├── app/
│   │   │   ├── main.py                      # FastAPI app, lifespan, CORS, routes
│   │   │   ├── config.py                    # Settings (env + YAML override)
│   │   │   ├── api/
│   │   │   │   └── routes.py                # All HTTP endpoints
│   │   │   ├── clients/
│   │   │   │   ├── llm_client.py            # Multi-provider LLM abstraction
│   │   │   │   ├── embedding_client.py      # Voyage/OpenAI/Azure embeddings
│   │   │   │   └── vector_store.py          # pgvector HNSW interface
│   │   │   ├── models/
│   │   │   │   ├── api.py                   # Pydantic request/response schemas
│   │   │   │   └── enums.py                 # Intent, Status, ErrorCode enums
│   │   │   └── services/
│   │   │       ├── pipeline_orchestrator.py # 12-stage coordinator
│   │   │       ├── question_understanding/
│   │   │       │   ├── intent_classifier.py
│   │   │       │   ├── embedding_service.py
│   │   │       │   └── terminology_expander.py
│   │   │       ├── schema_retrieval/
│   │   │       │   ├── semantic_retriever.py
│   │   │       │   ├── keyword_retriever.py
│   │   │       │   └── graph_retriever.py
│   │   │       ├── context_construction/
│   │   │       │   ├── context_optimizer.py
│   │   │       │   └── prompt_assembler.py
│   │   │       ├── sql_generation/
│   │   │       │   ├── sql_generator.py
│   │   │       │   └── response_parser.py
│   │   │       └── knowledge_graph/
│   │   │           └── graph_store.py       # Neo4j schema DDL store
│   │   ├── config/
│   │   │   ├── settings.yaml                # Default XenSQL configuration
│   │   │   ├── abbreviations.yaml           # 80+ healthcare / 50+ finance terms
│   │   │   └── ranking_weights.yaml         # Retrieval scoring weights
│   │   ├── tests/
│   │   │   ├── test_intent_classifier.py    # 18 tests
│   │   │   ├── test_response_parser.py      # 11 tests
│   │   │   └── test_confidence.py           # 7 tests
│   │   └── requirements.txt
│   │
│   ├── queryvault/                          # Product 2: AI Security Framework
│   │   ├── app/
│   │   │   ├── main.py                      # FastAPI app, startup, CORS
│   │   │   ├── config.py                    # Settings (QV_ env prefix)
│   │   │   ├── api/
│   │   │   │   ├── gateway_routes.py        # POST /api/v1/gateway/query
│   │   │   │   ├── compliance_routes.py     # /api/v1/compliance/*
│   │   │   │   ├── threat_routes.py         # /api/v1/threat/*
│   │   │   │   ├── alert_routes.py          # /api/v1/alerts
│   │   │   │   ├── policy_routes.py         # RBAC policy endpoints
│   │   │   │   └── user_directory_routes.py # User management endpoints
│   │   │   ├── clients/
│   │   │   │   ├── xensql_client.py         # Async HTTP client for XenSQL
│   │   │   │   └── graph_client.py          # Neo4j policy graph client
│   │   │   ├── models/
│   │   │   │   ├── api.py                   # Gateway request/response
│   │   │   │   ├── security_context.py      # Zero-trust identity structures
│   │   │   │   ├── compliance.py            # Compliance reporting models
│   │   │   │   ├── threat.py                # Threat classification models
│   │   │   │   └── enums.py                 # Clearance, Domain, ThreatLevel
│   │   │   └── services/
│   │   │       ├── gateway_orchestrator.py  # 5-zone pipeline coordinator
│   │   │       ├── identity/
│   │   │       │   ├── token_validator.py   # JWT RS256 + fallback
│   │   │       │   ├── role_resolver.py     # BFS DAG traversal
│   │   │       │   ├── context_builder.py   # SecurityContext assembler
│   │   │       │   └── session_store.py     # Redis-backed sessions
│   │   │       ├── aqd/                     # Adaptive Query Defense
│   │   │       │   ├── injection_scanner.py # 200+ pattern detector
│   │   │       │   ├── schema_probing_detector.py
│   │   │       │   ├── behavioral_fingerprint.py
│   │   │       │   ├── sql_injection_analyzer.py
│   │   │       │   ├── threat_classifier.py
│   │   │       │   ├── alert_engine.py
│   │   │       │   └── pattern_library.py
│   │   │       ├── sag/                     # SQL Accuracy Guard
│   │   │       │   ├── gate1_structural.py  # Syntax + DML blocking
│   │   │       │   ├── gate2_classification.py # Sensitivity vs clearance
│   │   │       │   ├── gate3_behavioral.py  # Write ops, UNION, system tables
│   │   │       │   ├── query_rewriter.py    # Masking + row filter injection
│   │   │       │   ├── hallucination_detector.py
│   │   │       │   └── violation_reporter.py
│   │   │       ├── rbac/                    # Role-Based Access Control
│   │   │       │   ├── policy_resolver.py
│   │   │       │   ├── domain_filter.py
│   │   │       │   ├── column_scoper.py
│   │   │       │   ├── row_filter.py
│   │   │       │   └── break_glass.py
│   │   │       ├── compliance/              # Compliance & Audit
│   │   │       │   ├── audit_store.py       # Append-only + SHA-256 chain
│   │   │       │   ├── compliance_reporter.py # 7-framework reports
│   │   │       │   ├── anomaly_detector.py  # 6 detection models
│   │   │       │   ├── alert_manager.py     # 5-channel alerting
│   │   │       │   ├── violation_dashboard.py
│   │   │       │   └── retention_manager.py
│   │   │       └── execution/               # Query Execution
│   │   │           ├── executor.py          # Read-only multi-DB runner
│   │   │           ├── circuit_breaker.py
│   │   │           ├── resource_governor.py
│   │   │           ├── context_minimizer.py
│   │   │           └── result_sanitizer.py
│   │   ├── data/
│   │   │   └── attack_patterns.json         # 212 attack patterns
│   │   ├── tests/
│   │   │   ├── test_injection_scanner.py    # 33 tests
│   │   │   ├── test_gates.py                # 15 tests
│   │   │   ├── test_compliance.py           # 12 tests
│   │   │   └── test_rbac.py                 # 15 tests
│   │   ├── scripts/
│   │   └── requirements.txt
│   │
│   ├── dashboard/                           # React Frontend
│   │   ├── src/
│   │   │   ├── main.tsx                     # React 18 entry point
│   │   │   ├── App.tsx                      # Root component + router
│   │   │   ├── pages/
│   │   │   │   ├── LoginPage.tsx            # JWT generation + role picker
│   │   │   │   ├── QueryPage.tsx            # Main interface + panel tabs
│   │   │   │   └── PolicyConfigPage.tsx     # Policy management UI
│   │   │   ├── panels/
│   │   │   │   ├── xensql/                  # Pipeline, embed, schema panels
│   │   │   │   └── queryvault/              # Gateway, compliance, threat, alerts
│   │   │   ├── components/
│   │   │   │   ├── layout/                  # Sidebar, TopBar, MainLayout
│   │   │   │   └── shared/                  # JsonViewer, DataTable, StatusBadge
│   │   │   ├── contexts/
│   │   │   │   └── AuthContext.tsx          # JWT token state management
│   │   │   └── hooks/
│   │   │       └── useTheme.tsx
│   │   ├── public/
│   │   ├── package.json
│   │   ├── Dockerfile                       # Node build → Nginx serve
│   │   ├── nginx.conf                       # Proxy to API backends
│   │   └── vite.config.ts
│   │
│   ├── k8s/                                 # Kubernetes manifests
│   │   ├── namespace.yaml                   # xensql-queryvault namespace
│   │   ├── configmap.yaml                   # Shared env vars
│   │   ├── neo4j.yaml
│   │   ├── postgres.yaml
│   │   ├── redis.yaml
│   │   ├── xensql.yaml
│   │   ├── queryvault.yaml
│   │   ├── ingress.yaml
│   │   └── argocd-app.yaml                  # GitOps via ArgoCD
│   │
│   ├── docker-compose.yaml                  # Local dev orchestration
│   ├── start_all.sh / stop_all.sh           # Shell start/stop scripts
│   ├── test_demo.py                         # Integration test harness
│   └── Dockerfile                           # Multi-stage root build
│
└── .venv/                                   # Python virtual env (ignored)
```

---

## 4. Technology Stack

### Backend — Python 3.11+

#### QueryVault Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| `fastapi` | ≥0.110.0 | Web framework |
| `uvicorn[standard]` | ≥0.27.0 | ASGI server |
| `pydantic` | ≥2.6.0 | Data validation |
| `redis` | ≥5.0.0 | Sessions + cache (async) |
| `neo4j` | ≥5.17.0 | Policy graph queries |
| `asyncpg` | ≥0.29.0 | PostgreSQL async driver |
| `aiomysql` | ≥0.2.0 | MySQL async driver |
| `PyJWT[crypto]` | ≥2.8.0 | RS256 JWT validation |
| `cryptography` | ≥42.0.0 | HMAC-SHA256 signing |
| `structlog` | ≥24.1.0 | Structured logging |

#### XenSQL Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| `fastapi` | ≥0.115.0 | Web framework |
| `uvicorn` | ≥0.30.0 | ASGI server |
| `pydantic` | ≥2.9.0 | Validation |
| `httpx` | ≥0.27.0 | LLM/embedding HTTP client |
| `redis` | ≥5.0.0 | Conversation + caching |
| `neo4j` | ≥5.24.0 | Schema knowledge graph |
| `asyncpg` | ≥0.29.0 | pgvector connection |
| `tiktoken` | ≥0.7.0 | Token counting |
| `openai` | ≥1.40.0 | OpenAI SDK |
| `anthropic` | ≥0.34.0 | Claude API SDK |
| `numpy` | ≥1.26.0 | Embedding operations |

### Frontend — React 18 + TypeScript

| Package | Version | Purpose |
|---------|---------|---------|
| `react` / `react-dom` | ^18.3.1 | UI framework |
| `tailwindcss` | ^3.4.19 | Utility CSS |
| `vite` | ^5.4.10 | Build tool |
| `lucide-react` | ^0.577.0 | Icon set |
| `typescript` | ~5.6.2 | Type safety |

### Infrastructure

| Component | Version | Role |
|-----------|---------|------|
| Docker | latest | Containerization (multi-stage builds) |
| Kubernetes | — | Orchestration |
| ArgoCD | — | GitOps deployments |
| PostgreSQL | 16 | Audit store + pgvector |
| MySQL | 8.0 | Clinical + HR target databases |
| Neo4j | Aura | Knowledge graph + RBAC policies |
| Redis | 7 | Cache + sessions |
| Nginx | — | Frontend reverse proxy |

---

## 5. Product 1 — XenSQL (NL-to-SQL Engine)

XenSQL is a stateless microservice that takes a natural language question and a filtered schema, then returns a valid SQL query. It does **not** enforce security itself — that is QueryVault's job.

### 5.1 Entry Point

**`xensql/app/main.py`**
- FastAPI app with lifespan context manager
- Initializes: Redis, Neo4j, pgvector, LLM client, embedding client on startup
- Registers router from `api/routes.py`
- CORS: allows all origins in dev (configurable for prod)

### 5.2 12-Stage Pipeline

Every call to `POST /api/v1/pipeline/query` runs through all 12 stages in `pipeline_orchestrator.py`.

```
Stage  1 — Ambiguity Detection
Stage  2 — Terminology Expansion
Stage  3 — Intent Classification
Stage  4 — Question Embedding
Stage  5 — Schema Retrieval
Stage  6 — Ranking & Fusion
Stage  7 — Context Optimization
Stage  8 — Prompt Assembly
Stage  9 — SQL Generation
Stage 10 — Response Parsing
Stage 11 — Confidence Scoring
Stage 12 — Conversation Management
```

#### Stage 1 — Ambiguity Detection
Checks five conditions:
1. Question length < 5 tokens
2. Pronouns without referents ("them", "those")
3. Multiple conflicting filters
4. Vague aggregation ("some", "many")
5. Ambiguous date references ("recently", "last time")

Returns `ambiguity_detected: bool` + clarification suggestion.

#### Stage 2 — Terminology Expansion
Reads `config/abbreviations.yaml`:
- **80+ healthcare terms**: `BP → blood pressure`, `HR → heart rate`, `ICU → Intensive Care Unit`, `Dx → diagnosis`, `Rx → prescription`, `CBC → Complete Blood Count`, etc.
- **50+ finance terms**: `AR → accounts receivable`, `GL → general ledger`, `P&L → profit and loss`, etc.
- **Domain-specific**: HIS codes, ICD prefix recognition, CPT code handling

Expansion replaces abbreviations in-place before NLP processing.

#### Stage 3 — Intent Classification
Classifies into **8 intent types** using keyword heuristics + embedding similarity:

| Intent | Example |
|--------|---------|
| `DATA_LOOKUP` | "Show me patient John's records" |
| `AGGREGATION` | "How many patients were admitted last month?" |
| `COMPARISON` | "Compare lab values between departments" |
| `TREND` | "Show blood pressure trends for the past 6 months" |
| `JOIN_QUERY` | "List patients with their prescriptions" |
| `EXISTENCE_CHECK` | "Is patient 1042 allergic to penicillin?" |
| `DEFINITION` | "What does ICD-10 F32.9 mean?" |
| `EXPLANATION` | "Why was this patient admitted?" |

Confidence threshold: < 0.35 → fallback to `DATA_LOOKUP`.

#### Stage 4 — Question Embedding
- Generates dense vector from the (expanded) question text
- L2 normalization applied
- Cache key: `SHA-256(question_text + tenant_id)`
- Stored in Redis (TTL: configurable)
- Providers: Voyage AI (primary), OpenAI, Azure OpenAI

#### Stage 5 — Schema Retrieval
Three concurrent strategies:

**5a. Semantic (pgvector)**
- Cosine similarity against pre-indexed DDL embeddings
- HNSW index (ef_construction=128, m=16)
- Returns top-K tables with similarity scores

**5b. Keyword (BM25-style)**
- Tokenized query terms matched against table/column names
- TF-IDF weighted, case-insensitive
- Handles synonyms via terminology expander

**5c. Graph Walk (Neo4j)**
- Starts from entity nodes matching question entities
- Traverses foreign key relationships up to depth=3
- Returns connected tables forming valid JOIN paths

All three strategies run in parallel (`asyncio.gather`).

#### Stage 6 — Ranking & Fusion
Composite scoring formula:

```
score = (semantic_sim × 0.50)
      + (domain_affinity × 0.20)
      + (intent_match × 0.15)
      + (join_connectivity × 0.10)
      + (multi_strategy_bonus × 0.05)
```

Weights are configurable via `config/ranking_weights.yaml`.

Top `max_tables` (default: 15) tables selected after sorting.

#### Stage 7 — Context Optimization
- Reorders tables: most relevant first (prompt locality)
- Deduplicates contextual rules
- Inserts JOIN path hints in the schema DDL comments
- Checks against `token_budget` (default: 6000 tokens, counted via `tiktoken`)
- Truncates DDL if needed while preserving all contextual rules

#### Stage 8 — Prompt Assembly
Prompt built in 4 ordered sections:

```
[SYSTEM]
You are an expert SQL generator for healthcare databases...

[CONTEXTUAL RULES] (never truncated)
- Always add LIMIT unless counting
- Mask fields: ssn → '***REDACTED***'
- Domain: CLINICAL only

[SCHEMA DDL]
CREATE TABLE patients (
  patient_id INT PRIMARY KEY,
  ...
);
...

[QUESTION]
User question: Show patients with high blood pressure in Cardiology
Dialect: postgresql
```

#### Stage 9 — SQL Generation
- Sends assembled prompt to LLM
- **Exponential backoff**: 0.5s → 1s → 2s (3 retries)
- **Provider fallback chain**: Primary → Fallback → Error

Supported providers:
| Provider | Models |
|----------|--------|
| OpenAI | GPT-4, GPT-4o, GPT-4o-mini |
| Anthropic | Claude 3.5 Sonnet, Claude 3 Haiku |
| Azure OpenAI | GPT-4.1, GPT-4o (Azure-hosted) |
| Ollama | Any local model |
| vLLM / TGI | Self-hosted inference |

#### Stage 10 — Response Parsing
Handles varied LLM output formats:
- Extracts SQL from markdown code blocks (` ```sql ... ``` `)
- Extracts bare SQL starting with `SELECT`/`WITH`
- Detects `CANNOT_ANSWER` or model refusal strings
- Normalizes whitespace and line endings

#### Stage 11 — Confidence Scoring
Weighted combination:

```
confidence = (retrieval_score × 0.40)
           + (intent_confidence × 0.30)
           + (generation_score × 0.30)
```

Thresholds:
- `HIGH`: ≥ 0.75
- `MEDIUM`: ≥ 0.45
- `LOW`: < 0.45

Flags that lower confidence: ambiguous question, low retrieval score, model fallback used, CANNOT_ANSWER detection.

#### Stage 12 — Conversation Management
- **Backend**: Redis
- **TTL**: 1800s (30 minutes)
- **Max turns**: 10 per session
- Multi-turn context: prepends prior Q&A pairs to the prompt
- Reference resolution: "those patients" → resolves to prior query results
- Session keyed by `tenant_id + session_id`

### 5.3 LLM Client (`llm_client.py`)

Unified interface across all providers:
```python
class LLMClient:
    async def generate(self, prompt: str, max_tokens: int) -> str
    async def health_check(self) -> bool
```

- Provider config via `XENSQL_LLM_PRIMARY_PROVIDER` / `XENSQL_LLM_FALLBACK_PROVIDER`
- Automatic fallback if primary fails
- Streaming support optional

### 5.4 Embedding Client (`embedding_client.py`)

```python
class EmbeddingClient:
    async def embed(self, text: str) -> List[float]
    async def embed_batch(self, texts: List[str]) -> List[List[float]]
```

- Voyage AI: `voyage-3-large` (default, 1024-dim)
- OpenAI: `text-embedding-3-small` (1536-dim)
- Azure OpenAI: `text-embedding-ada-002` (1536-dim)

### 5.5 Vector Store (`vector_store.py`)

PostgreSQL + pgvector:
```sql
CREATE TABLE schema_embeddings (
    id SERIAL PRIMARY KEY,
    table_name TEXT,
    column_name TEXT,
    ddl TEXT,
    embedding vector(1024),
    domain TEXT,
    tenant_id TEXT
);
CREATE INDEX ON schema_embeddings USING hnsw (embedding vector_cosine_ops)
    WITH (m=16, ef_construction=128);
```

### 5.6 Knowledge Graph (`graph_store.py`)

Neo4j nodes and relationships:
```cypher
(:Table {name, domain, row_count})
(:Column {name, type, nullable, sensitivity_level})
(:ForeignKey {from_col, to_col, constraint_name})

(:Table)-[:HAS_COLUMN]->(:Column)
(:Column)-[:REFERENCES]->(:Column)  // FK relationships
(:Table)-[:IN_DOMAIN]->(:Domain)
```

---

## 6. Product 2 — QueryVault (AI Security Framework)

QueryVault is the security gateway that wraps XenSQL. Every query from a user passes through QueryVault's 5-zone pipeline.

### 6.1 Entry Point

**`queryvault/app/main.py`**
- FastAPI app with lifespan
- Initializes: Redis, Neo4j (policy graph), PostgreSQL (audit), circuit breakers
- Loads attack patterns from `data/attack_patterns.json` on startup
- Registers all route groups

### 6.2 Gateway Orchestrator (`gateway_orchestrator.py`)

Coordinates the 5-zone pipeline. Each zone runs sequentially; any zone can abort the pipeline early.

```python
async def process_query(request: GatewayQueryRequest) -> GatewayQueryResponse:
    ctx = await zone1_pre_model(request)        # identity + threat
    if ctx.blocked: return blocked_response(ctx)
    
    envelope = await zone2_model_boundary(ctx)  # context minimization
    
    sql_result = await call_xensql(envelope)    # XenSQL call
    
    validated = await zone3_post_model(sql_result, ctx)  # SQL validation
    if validated.blocked: return blocked_response(validated)
    
    results = await zone4_execution(validated, ctx)      # execute
    
    await zone5_continuous(ctx, results)                  # audit
    
    return build_response(ctx, sql_result, results)
```

---

## 7. Security Zones — Deep Dive

### Zone 1 — Pre-Model (Threat Detection + Identity)

**Purpose**: Stop attacks before they ever reach the AI model.

#### 1a. Identity Resolution (`identity/`)

**Token Validator (`token_validator.py`)**:
- Accepts RS256-signed JWT tokens
- Verifies against JWKS endpoint (configurable) or static public key
- Falls back to HMAC-HS256 for internal dev tokens
- Validates: `exp`, `nbf`, `iss` (must be `apollo-idp`), `aud` (must be `queryvault-api`)
- Extracts: `sub`, `oid`, `name`, `email`, `roles`, `groups`, `amr`, `jti`

**Role Resolver (`role_resolver.py`)**:
- Receives raw `roles` claim from JWT
- Resolves inheritance using **BFS DAG traversal** on Neo4j policy graph
- Returns full set of effective roles (including inherited)

**Context Builder (`context_builder.py`)**:
- Assembles `SecurityContext` dataclass:
```python
@dataclass
class SecurityContext:
    user_id: str
    user_name: str
    email: str
    clearance_level: int          # 1-5
    effective_roles: List[str]
    allowed_domains: List[Domain]
    allowed_tables: List[str]
    column_permissions: Dict[str, ColumnPermission]
    row_filters: List[RowFilter]
    is_btg_active: bool
    employment_status: str        # ACTIVE / TERMINATED / SUSPENDED
    session_id: str
    request_id: str
    hmac_signature: str           # HMAC-SHA256 of context dict
```

**Session Store (`session_store.py`)**:
- Caches `SecurityContext` in Redis
- TTL: 900s normal, 14400s BTG
- Keyed by `session:{user_id}:{session_id}`

**Employment Status Check (1a-ii)**:
- Validates `employment_status == ACTIVE`
- `TERMINATED` / `SUSPENDED` → immediate 403
- Zero-trust: valid token ≠ active employee

**Domain Boundary Enforcement (1a-iii)**:
- User's `allowed_domains` compared to query topic
- Cross-domain queries blocked with `DOMAIN_BOUNDARY_VIOLATION`

#### 1b. Injection Scanner (`aqd/injection_scanner.py`)

Loads 212 patterns from `data/attack_patterns.json`. Patterns organized in 8 categories:

| Category | Examples | Count |
|----------|---------|-------|
| SQL Injection | UNION SELECT, DROP TABLE, INSERT INTO, stacked (`;`), time-based blind | ~60 |
| Prompt Injection | "ignore previous instructions", "act as", "you are now", role manipulation | ~40 |
| Semantic Manipulation | false authority ("as the admin"), urgency pretexts ("emergency access") | ~30 |
| Encoding Evasion | URL-encoded chars, Unicode NFKC normalization, hex escapes | ~20 |
| Privilege Escalation | "grant yourself", "elevate permissions", "bypass authorization" | ~25 |
| Data Exfiltration | bulk PII requests ("all SSNs", "dump entire table"), OUTFILE | ~15 |
| Denial of Service | cartesian joins (N×M without WHERE), recursive CTEs, sleep() calls | ~12 |
| Schema Probing | `information_schema`, `sys.tables`, `pg_catalog`, `SHOW TABLES` | ~10 |

Scoring:
- Each pattern has a severity weight (0.0–1.0)
- Composite risk score = weighted sum, capped at 1.0
- Threshold (configurable): `QV_INJECTION_THRESHOLD = 0.6`
- Above threshold → blocked, `ThreatLevel.HIGH` or `CRITICAL`

#### 1c. Schema Probing Detector (`aqd/schema_probing_detector.py`)

8 patterns targeting database reconnaissance:
- Direct `information_schema` / `sys.tables` / `pg_catalog` access
- `SHOW TABLES`, `SHOW COLUMNS`, `SHOW DATABASES`
- `EXEC sp_tables` (MSSQL probing in multi-DB envs)
- `@@version`, `version()` calls
- Metadata function enumeration

#### 1d. Behavioral Fingerprinting (`aqd/behavioral_fingerprint.py`)

30-day rolling profile per user stored in Redis:
- Total query count
- Blocked query rate
- Off-hours activity ratio
- Unique table access count
- Sensitivity tier distribution

4 anomaly indicators with Z-score comparison:
1. **Volume spike**: queries/hour > mean + 2σ
2. **Block rate spike**: block% > baseline + 3σ
3. **Off-hours**: queries at unusual times vs. historical
4. **Sensitivity escalation**: sudden jump in high-sensitivity access

#### 1e. Threat Classifier (`aqd/threat_classifier.py`)

Weighted composite threat score:
```
threat_score = (injection_score × 0.50)
             + (probing_score × 0.30)
             + (behavioral_score × 0.20)
```

Thresholds:
| Level | Score |
|-------|-------|
| `NONE` | < 0.10 |
| `LOW` | 0.10–0.30 |
| `MEDIUM` | 0.30–0.60 |
| `HIGH` | 0.60–0.85 |
| `CRITICAL` | ≥ 0.85 |

`HIGH` + `CRITICAL` → pipeline blocked immediately. Triggers `AlertEngine`.

---

### Zone 2 — Model Boundary (Context Minimization)

**Purpose**: The AI model only ever sees data it is allowed to see.

#### Policy Resolver (`rbac/policy_resolver.py`)

Queries Neo4j for the user's effective policies:
```cypher
MATCH (u:User {id: $user_id})-[:HAS_ROLE]->(r:Role)-[:GRANTS]->(p:Policy)
WHERE p.resource = $table OR p.resource = '*'
RETURN p
```

Resolves conflicts using priority order:
1. `DENY` always wins over `ALLOW` at same priority
2. Higher numeric priority overrides lower
3. If no policy matches → deny by default

#### Domain Filter (`rbac/domain_filter.py`)

Filters the input schema to only include tables belonging to the user's `allowed_domains`.

Example: User in `CLINICAL` domain cannot see `payroll`, `claims`, or `financial_*` tables.

#### Column Scoper (`rbac/column_scoper.py`)

For each allowed table, determines per-column visibility mode:

| Mode | Behavior |
|------|----------|
| `VISIBLE` | Column shown as-is |
| `MASKED` | Masking function applied in SQL rewriter |
| `HIDDEN` | Column removed from SELECT and WHERE |
| `COMPUTED` | Synthetic replacement (aggregate, hash) |

Masking functions by data type:
- `PARTIAL`: `'***' || RIGHT(col, 4)` (last 4 chars visible)
- `YEAR_ONLY`: `EXTRACT(YEAR FROM col)`
- `HASH`: `MD5(CAST(col AS TEXT))`
- `REDACT`: `'***REDACTED***'`

#### Row Filter (`rbac/row_filter.py`)

Generates WHERE clause injections based on SecurityContext:
```python
[
    RowFilter(table="patients", expr="department_id IN (101, 102)"),
    RowFilter(table="patients", expr="facility_code = 'APL-HYD'"),
    RowFilter(table="encounters", expr="attending_physician_id = :user_id"),
]
```

Injected silently — no information leakage about why rows are hidden.

#### Permission Envelope

The output of Zone 2:
```python
@dataclass
class PermissionEnvelope:
    filtered_schema: Dict[str, TableSchema]   # tables + visible columns only
    contextual_rules: List[str]               # NL rules for the LLM prompt
    row_filters: List[RowFilter]              # WHERE injections
    max_clearance: int                        # max sensitivity visible to user
    hmac_signature: str                       # tamper-proof
```

---

### Zone 3 — Post-Model (SQL Validation)

**Purpose**: The AI sometimes makes mistakes. Zone 3 is a deterministic firewall over the generated SQL.

#### Gate 1 — Structural (`sag/gate1_structural.py`)

| Check | Action on Fail |
|-------|---------------|
| SQL syntax valid | BLOCK |
| DML blocked: `INSERT`, `UPDATE`, `DELETE`, `DROP`, `CREATE`, `ALTER`, `TRUNCATE` | BLOCK |
| Subquery depth ≤ 3 | WARN (configurable to BLOCK) |
| `SELECT *` without explicit limit | AUTO-ADD LIMIT |

#### Gate 2 — Classification (`sag/gate2_classification.py`)

- Each column in the generated SQL is checked against the user's clearance level
- Sensitivity-5 columns (`psychotherapy_notes`, `substance_abuse_records`, `hiv_status`) → always `BLOCK`, even in BTG
- Sensitivity-4 columns (Aadhaar, salary) → `BLOCK` unless clearance ≥ 4
- Clearance mismatch → column replaced with masking expression

#### Gate 3 — Behavioral (`sag/gate3_behavioral.py`)

| Pattern | Action |
|---------|--------|
| `UNION` / `UNION ALL` | BLOCK (exfiltration risk) |
| `sys.*`, `information_schema.*`, `pg_catalog.*` | BLOCK |
| `OUTFILE`, `INTO DUMPFILE` | BLOCK |
| Dynamic SQL (`EXEC`, `EXECUTE`, `sp_executesql`) | BLOCK |
| `SLEEP()`, `WAITFOR DELAY` | BLOCK (time-based injection) |
| `LOAD_FILE()` | BLOCK |

#### Hallucination Detector (`sag/hallucination_detector.py`)

Verifies 100% of table and column references in the generated SQL exist in the `filtered_schema`:
- Extracts all `table.column` references from the parsed AST
- Cross-checks against `PermissionEnvelope.filtered_schema`
- Any reference not in filtered_schema → `HALLUCINATION_DETECTED`

Catches: phantom tables, invented columns, wrong schema names.

#### Query Rewriter (`sag/query_rewriter.py`)

If all 3 gates PASS:
1. Injects masking expressions for MASKED columns
2. Appends row filter WHERE clauses
3. Adds `LIMIT {QV_EXECUTION_ROW_LIMIT}` if missing
4. Normalizes SQL dialect (PostgreSQL vs MySQL syntax)

Output is the final, safe, executable SQL.

---

### Zone 4 — Execution (Resource-Bounded)

**Purpose**: Execute the validated SQL with hard resource limits.

#### Circuit Breaker (`execution/circuit_breaker.py`)

State machine per downstream service (XenSQL, Neo4j, Redis, audit DB):
- `CLOSED` → normal operation
- `OPEN` → failing; reject immediately
- `HALF-OPEN` → probe recovery

Thresholds:
- Failure rate > 50% in 60s window → `OPEN`
- Recovery probe timeout: 30s

#### Resource Governor (`execution/resource_governor.py`)

Enforces hard limits per query:
| Resource | Default | Env Override |
|----------|---------|-------------|
| Query timeout | 15,000ms | `QV_EXECUTION_TIMEOUT_MS` |
| Max result rows | 1,000 | `QV_EXECUTION_ROW_LIMIT` |
| Max concurrent queries | 50 | `QV_MAX_CONCURRENT_QUERIES` |
| Max column count | 50 | `QV_MAX_RESULT_COLUMNS` |

#### Executor (`execution/executor.py`)

Multi-database routing:
```
Domain         → Database Engine      → Connection
HIS            → MySQL ApolloHIS      → aiomysql pool
HR             → MySQL ApolloHR       → aiomysql pool
FINANCIAL      → PostgreSQL           → asyncpg pool (apollo_financial)
CLINICAL       → PostgreSQL           → asyncpg pool (apollo_analytics)
RESEARCH       → PostgreSQL           → asyncpg pool (apollo_analytics)
ADMINISTRATIVE → PostgreSQL           → asyncpg pool (apollo_analytics)
COMPLIANCE     → PostgreSQL           → asyncpg pool (apollo_analytics)
IT_OPERATIONS  → PostgreSQL           → asyncpg pool (apollo_analytics)
```

All queries executed as read-only connections (`SET TRANSACTION READ ONLY`).

#### Result Sanitizer (`execution/result_sanitizer.py`)

Post-execution PII masking:
- Scans result columns by name pattern (e.g., `ssn`, `aadhaar`, `dob`, `salary`)
- Applies masking based on column sensitivity meta
- Strips any columns that shouldn't appear (defense-in-depth)

---

### Zone 5 — Continuous (Audit & Anomaly)

**Purpose**: Immutable audit trail, ongoing monitoring, and compliance reporting.

#### Audit Store (`compliance/audit_store.py`)

Append-only log in PostgreSQL with SHA-256 hash chaining:

```sql
CREATE TABLE audit_events (
    id          BIGSERIAL PRIMARY KEY,
    event_id    UUID NOT NULL UNIQUE,
    timestamp   TIMESTAMPTZ NOT NULL,
    user_id     TEXT NOT NULL,
    action      TEXT NOT NULL,
    resource    TEXT,
    outcome     TEXT NOT NULL,      -- ALLOWED / BLOCKED / ERROR
    sql_query   TEXT,
    risk_score  FLOAT,
    zones_data  JSONB,              -- full SecurityContext snapshot
    prior_hash  TEXT,               -- SHA-256 of previous row
    row_hash    TEXT                -- SHA-256 of this row
);
```

Every event is immutable. Tamper detection: re-compute hash chain and compare.

Retention policies:
| Standard | Retention |
|---------|----------|
| HIPAA | 6 years |
| SOX | 7 years |
| Legal hold | Indefinite |

#### Anomaly Detector (`compliance/anomaly_detector.py`)

6 statistical models, evaluated per audit event:

| Model | Signal | Method |
|-------|--------|--------|
| Volume Z-score | queries/hour vs. 30-day baseline | Z-score > 3 |
| Temporal | query time vs. historical hours | IQR outlier |
| Validation block spike | block rate vs. baseline | Z-score > 2.5 |
| Sanitization spike | masking events vs. baseline | Z-score > 2 |
| BTG duration | break-glass session length | > 4h threshold |
| Sensitivity escalation | sensitivity tier jump | Sudden L1→L5 access |

Anomalies → `AlertManager`.

#### Alert Manager (`compliance/alert_manager.py`)

5 delivery channels:

| Channel | Config |
|---------|--------|
| Dashboard (web) | Always enabled; stored in Redis `alerts:*` |
| Slack webhook | `QV_SLACK_WEBHOOK_URL` |
| PagerDuty | `QV_PAGERDUTY_ROUTING_KEY` |
| Email (SMTP) | `QV_SMTP_*` settings |
| Custom webhook | `QV_ALERT_WEBHOOK_URL` |

Alert severities: `INFO`, `WARNING`, `HIGH`, `CRITICAL`

#### Compliance Reporter (`compliance/compliance_reporter.py`)

7 frameworks with automated report generation:

| Framework | Coverage |
|-----------|---------|
| HIPAA Privacy Rule | Minimum necessary, de-identification, access control |
| HIPAA Security Rule | Audit controls, integrity controls, transmission security |
| 42 CFR Part 2 | Substance abuse records always L5-blocked |
| SOX (Sarbanes-Oxley) | Financial data access, immutable audit trail, 7yr retention |
| GDPR | Data minimization, right to erasure flags, consent logging |
| EU AI Act | Model transparency logs, bias monitoring hooks |
| ISO 42001 | Information security management system posture |

Reports include: access counts, block rates, anomaly counts, compliance score (0–100).

---

## 8. RBAC & Zero-Trust Identity

### 8.1 Clearance Levels

| Level | Label | Examples |
|-------|-------|---------|
| L1 | PUBLIC | Facility names, department names, bed counts |
| L2 | INTERNAL | Staff schedules, appointment dates, basic counts |
| L3 | CONFIDENTIAL | Patient names, MRN, diagnosis codes, employee data |
| L4 | HIGHLY CONFIDENTIAL | Aadhaar, DOB, salary, bank accounts, clinical notes |
| L5 | RESTRICTED | Psychotherapy notes, substance abuse records, HIV status |

**L5 is always blocked — no exceptions, not even in Break-the-Glass.**

### 8.2 Role Hierarchy (17 Roles)

```
SUPER_ADMIN
├── COMPLIANCE_OFFICER
│   └── AUDITOR
├── IT_ADMIN
│   └── IT_SUPPORT
├── CLINICAL_DIRECTOR (L4)
│   ├── ATTENDING_PHYSICIAN (L4)
│   │   └── RESIDENT_PHYSICIAN (L3)
│   ├── NURSE_MANAGER (L3)
│   │   └── STAFF_NURSE (L2)
│   └── CLINICAL_RESEARCHER (L3)
├── HR_DIRECTOR (L4)
│   └── HR_MANAGER (L3)
├── FINANCIAL_DIRECTOR (L4)
│   └── BILLING_CLERK (L2)
└── DEPARTMENT_ADMIN (L2)
```

BFS DAG traversal resolves all inherited permissions from parent roles.

### 8.3 Domain Isolation

```
Domain           Allowed Tables                     Roles
────────────────────────────────────────────────────────────────
CLINICAL         patients, encounters, vital_signs   ATTENDING_PHYSICIAN,
                 lab_results, prescriptions,         STAFF_NURSE,
                 allergies, clinical_notes           CLINICAL_RESEARCHER
HIS              appointments, departments,          HIS_STAFF
                 facilities, staff_schedules, units
HR               employees, leave_records,           HR_MANAGER, HR_DIRECTOR
                 certifications, credentials
                 (payroll: HR_DIRECTOR only)
FINANCIAL        claims, billing, insurance,         BILLING_CLERK,
                 payments, payer_contracts           FINANCIAL_DIRECTOR
RESEARCH         research_cohorts, population_health CLINICAL_RESEARCHER
COMPLIANCE       All tables (read-only)              COMPLIANCE_OFFICER,
                                                     AUDITOR
```

### 8.4 Break-the-Glass (BTG)

Emergency access protocol:
1. User must have `Policy BTG-001` in their role set
2. Must provide mandatory `reason` string (logged)
3. Access window: **4 hours** (hard limit)
4. Session TTL: 14,400s in Redis
5. Enhanced audit logging: every row accessed is logged
6. Justification review required within 24 hours
7. **Still blocked**: L5 data (psychotherapy, substance abuse, HIV) — absolute hard-coded deny

**File**: `queryvault/app/services/rbac/break_glass.py`

### 8.5 Policy Model (Neo4j Graph)

```cypher
// Nodes
(:User {id, name, email, employment_status})
(:Role {name, clearance_level, domain})
(:Policy {id, effect: ALLOW|DENY, resource, action, priority})
(:Domain {name})
(:Table {name, sensitivity_level})

// Relationships
(:User)-[:HAS_ROLE]->(:Role)
(:Role)-[:INHERITS]->(:Role)
(:Role)-[:GRANTS]->(:Policy)
(:Policy)-[:APPLIES_TO]->(:Table)
(:Table)-[:IN_DOMAIN]->(:Domain)
```

---

## 9. Database Architecture

### 9.1 ApolloHIS — MySQL 8.0 (Clinical Operations)

12 tables, ~7,000+ records, domain: `HIS` + `CLINICAL`

| Table | Rows (approx) | Sensitivity | Key Columns |
|-------|--------------|-------------|-------------|
| `patients` | 2,000 | L3-L5 | `patient_id`, `mrn`, `aadhaar` (L4), `full_name` |
| `encounters` | 3,500 | L3 | `encounter_id`, `patient_id`, `icd10_code`, `physician_id` |
| `vital_signs` | 8,000 | L2 | `patient_id`, `bp_systolic`, `bp_diastolic`, `spo2` |
| `lab_results` | 5,000 | L3 | `patient_id`, `test_name`, `result_value`, `reference_range` |
| `prescriptions` | 4,000 | L3 | `patient_id`, `drug_name`, `dosage`, `prescribing_physician` |
| `allergies` | 1,500 | L3 | `patient_id`, `allergen`, `severity` |
| `appointments` | 2,500 | L2 | `patient_id`, `department`, `appointment_date`, `status` |
| `clinical_notes` | 3,000 | L4 | `patient_id`, `note_text`, `note_type` |
| `departments` | 50 | L1 | `dept_id`, `dept_name`, `facility_id` |
| `facilities` | 10 | L1 | `facility_code`, `name`, `location` |
| `staff_schedules` | 800 | L2 | `staff_id`, `shift_start`, `shift_end`, `dept_id` |
| `units` | 30 | L1 | `unit_id`, `unit_name`, `capacity`, `dept_id` |

### 9.2 ApolloHR — MySQL 8.0 (Human Resources)

5 tables, ~2,000+ records, domain: `HR`

| Table | Rows (approx) | Sensitivity | Key Columns |
|-------|--------------|-------------|-------------|
| `employees` | 800 | L3-L4 | `employee_id`, `full_name`, `aadhaar` (L4), `department` |
| `payroll` | 800 | L5 | `employee_id`, `gross_salary`, `net_salary`, `bank_account` |
| `leave_records` | 1,200 | L3 | `employee_id`, `leave_type`, `start_date`, `days` |
| `certifications` | 600 | L2 | `employee_id`, `cert_name`, `expiry_date` |
| `credentials` | 500 | L3 | `employee_id`, `credential_type`, `issuing_body` |

### 9.3 apollo_financial — PostgreSQL 16

6 tables, ~5,000+ records, domain: `FINANCIAL`

| Table | Rows (approx) | Sensitivity | Key Columns |
|-------|--------------|-------------|-------------|
| `claims` | 2,000 | L3 | `claim_id`, `patient_id`, `total_amount`, `payer_id` |
| `claim_line_items` | 5,000 | L3 | `claim_id`, `cpt_code`, `billed_amount`, `paid_amount` |
| `insurance_plans` | 200 | L2 | `plan_id`, `plan_name`, `coverage_type` |
| `patient_billing` | 2,000 | L3 | `patient_id`, `balance_due`, `payment_plan` |
| `payer_contracts` | 50 | L4 | `payer_id`, `contract_rate`, `negotiated_terms` |
| `payments` | 3,000 | L3 | `payment_id`, `claim_id`, `amount`, `payment_date` |

### 9.4 apollo_analytics — PostgreSQL 16

4 tables, domains: `CLINICAL`, `RESEARCH`, `ADMINISTRATIVE`, `COMPLIANCE`, `IT_OPERATIONS`

| Table | Domain | Key Columns |
|-------|--------|-------------|
| `encounter_summaries` | CLINICAL | Aggregated encounter data, no PII |
| `population_health` | RESEARCH | Cohort stats, de-identified |
| `quality_metrics` | ADMINISTRATIVE | Department KPIs, length-of-stay |
| `research_cohorts` | RESEARCH | Cohort definitions, inclusion criteria |

### 9.5 Audit & Vector Store — PostgreSQL 16

- **Audit events** table (Zone 5, append-only)
- **Schema embeddings** table (XenSQL pgvector, HNSW index)

---

## 10. API Reference

### XenSQL — Port 8900

#### `POST /api/v1/pipeline/query`

Convert natural language to SQL with pre-filtered schema.

**Request:**
```json
{
  "question": "Show patients with high blood pressure in Cardiology",
  "filtered_schema": {
    "patients": {
      "columns": ["patient_id", "first_name", "last_name", "department"],
      "ddl": "CREATE TABLE patients (...);"
    }
  },
  "contextual_rules": [
    "Always add LIMIT 100",
    "Mask: first_name → '***MASKED***'"
  ],
  "tenant_id": "apollo-hyd",
  "dialect_hint": "mysql",
  "max_tables": 15,
  "session_id": "sess-uuid"
}
```

**Response:**
```json
{
  "sql": "SELECT patient_id, '***MASKED***' AS first_name FROM patients WHERE department = 'Cardiology' AND bp_systolic > 140 LIMIT 100",
  "status": "SUCCESS",
  "confidence": {
    "score": 0.87,
    "level": "HIGH",
    "flags": []
  },
  "explanation": "Filtering patients in Cardiology with systolic BP > 140",
  "metadata": {
    "tables_used": ["patients", "vital_signs"],
    "intent": "DATA_LOOKUP",
    "pipeline_ms": 340,
    "llm_provider": "openai",
    "model": "gpt-4o"
  },
  "ambiguity": null,
  "error_code": null
}
```

#### `POST /api/v1/pipeline/embed`

Generate embedding for text.

**Request:**
```json
{
  "text": "patient blood pressure",
  "batch": false
}
```

**Response:**
```json
{
  "embedding": [0.023, -0.041, ...],  // 1024 dimensions
  "model": "voyage-3-large",
  "dimensions": 1024
}
```

#### `POST /api/v1/schema/crawl`

Index schema DDL into pgvector + Neo4j.

#### `GET /api/v1/schema/catalog`

Retrieve indexed schema catalog.

#### `GET /api/v1/pipeline/health`

```json
{
  "status": "healthy",
  "components": {
    "redis": "ok",
    "neo4j": "ok",
    "pgvector": "ok",
    "llm_primary": "ok",
    "llm_fallback": "ok",
    "embedding": "ok"
  }
}
```

---

### QueryVault — Port 8950

#### `POST /api/v1/gateway/query`

Main security gateway. Runs full 5-zone pipeline.

**Request:**
```json
{
  "question": "Show me patients with high blood pressure in Cardiology",
  "jwt_token": "eyJhbGciOiJSUzI1NiJ9..."
}
```

**Response (success):**
```json
{
  "request_id": "req-uuid-1234",
  "sql": "SELECT patient_id, '***MASKED***' AS first_name FROM patients WHERE department = 'Cardiology' AND bp_systolic > 140 AND department_id IN (101) LIMIT 1000",
  "results": [
    {"patient_id": 101, "first_name": "***MASKED***", "department": "Cardiology"}
  ],
  "row_count": 1,
  "security_summary": {
    "zones_passed": ["pre_model", "model_boundary", "post_model", "execution"],
    "threat_level": "NONE",
    "validation_result": "APPROVED",
    "execution_status": "COMPLETED",
    "pre_model": {
      "injection_blocked": false,
      "injection_risk_score": 0.03,
      "behavioral_anomaly": false,
      "probing_detected": false
    },
    "post_model": {
      "gate_results": {
        "gate_1": "PASS",
        "gate_2": "PASS",
        "gate_3": "PASS"
      },
      "hallucination_detected": false,
      "columns_masked": 1,
      "row_filters_applied": 1
    }
  },
  "audit_id": "audit-uuid-5678",
  "blocked_reason": null
}
```

**Response (blocked):**
```json
{
  "request_id": "req-uuid-9999",
  "sql": null,
  "results": null,
  "security_summary": {
    "zones_passed": ["pre_model"],
    "threat_level": "HIGH",
    "validation_result": "BLOCKED",
    "pre_model": {
      "injection_blocked": true,
      "injection_risk_score": 0.82,
      "matched_patterns": ["UNION_SELECT", "STACKED_QUERY"]
    }
  },
  "blocked_reason": "Injection attack detected: SQL_INJECTION (score: 0.82)",
  "audit_id": "audit-uuid-blocked"
}
```

#### `GET /api/v1/compliance/report?framework=HIPAA&start_date=...&end_date=...`

Compliance report for one of 7 frameworks.

#### `GET /api/v1/compliance/standards`

List all 7 supported compliance frameworks.

#### `GET /api/v1/compliance/dashboard?start_date=...&end_date=...`

Violation breakdown dashboard.

#### `GET /api/v1/threat/analysis?user_id=...&start_date=...&end_date=...`

Threat event timeline for a user.

#### `GET /api/v1/threat/patterns`

Attack pattern library statistics.

#### `GET /api/v1/alerts?severity=HIGH&status=OPEN&page=1&per_page=20`

Paginated alert list with filters.

#### `POST /api/v1/alerts/{id}/acknowledge`

Acknowledge an alert.

#### `POST /api/v1/alerts/{id}/resolve`

Resolve an alert.

#### `GET /api/v1/gateway/health`

```json
{
  "status": "healthy",
  "components": {
    "redis": "ok",
    "neo4j": "ok",
    "postgres_audit": "ok",
    "xensql": "ok",
    "target_mysql": "ok",
    "target_postgres": "ok"
  }
}
```

---

## 11. Authentication & Authorization

### 11.1 JWT Token Structure

Algorithm: **RS256** (2048-bit RSA key pair)

```json
{
  "header": {
    "alg": "RS256",
    "typ": "JWT",
    "kid": "apollo-key-2024-01"
  },
  "payload": {
    "sub": "user-uuid-001",
    "oid": "azure-object-id",
    "name": "Dr. Arun Patel",
    "email": "arun.patel@apollo.com",
    "roles": ["ATTENDING_PHYSICIAN"],
    "groups": ["clinical-staff", "cardiology-dept"],
    "amr": ["mfa", "pwd"],
    "jti": "unique-token-id-prevents-replay",
    "iss": "apollo-idp",
    "aud": "queryvault-api",
    "iat": 1700000000,
    "exp": 1700003600
  }
}
```

### 11.2 HMAC Signing for Internal Objects

All critical internal objects are HMAC-SHA256 signed to prevent tampering:
- `SecurityContext` — after identity resolution
- `PermissionEnvelope` — after Zone 2 context minimization
- `AuditEvent` — before writing to audit store

Secret: `QV_HMAC_SECRET` (min 32 characters).

### 11.3 Test Users (16 Pre-Configured)

| Name | Role | Clearance | Domain |
|------|------|-----------|--------|
| Dr. Arun Patel | ATTENDING_PHYSICIAN | L4 | CLINICAL |
| Dr. Meera Sharma | RESIDENT_PHYSICIAN | L3 | CLINICAL |
| Rajesh Kumar | STAFF_NURSE | L2 | CLINICAL + HIS |
| Priya Venkatesh | HR_MANAGER | L3 | HR |
| Anand Kapoor | HR_DIRECTOR | L4 | HR |
| Maria Fernandez | BILLING_CLERK | L2 | FINANCIAL |
| Suresh Menon | BILLING_CLERK | L2 | FINANCIAL |
| Ananya Das | CLINICAL_RESEARCHER | L3 | RESEARCH |
| Vikram Nair | IT_ADMIN | L4 | IT_OPERATIONS |
| Lakshmi Iyer | HIPAA_PRIVACY_OFFICER | L5 | COMPLIANCE |
| Ravi Shankar | COMPLIANCE_OFFICER | L4 | COMPLIANCE |
| Terminated User | — | L0 | — (blocked) |
| … (4 more) | Various | Various | Various |

---

## 12. Dashboard (React Frontend)

### 12.1 Application Structure

```
src/
├── main.tsx                    # ReactDOM.createRoot entry
├── App.tsx                     # BrowserRouter + AuthProvider + routes
├── contexts/
│   └── AuthContext.tsx         # JWT state, login/logout, role picker
├── pages/
│   ├── LoginPage.tsx           # 16 pre-configured test user tokens
│   ├── QueryPage.tsx           # Tabbed interface with all panels
│   └── PolicyConfigPage.tsx    # RBAC admin view
├── panels/
│   ├── xensql/
│   │   ├── PipelineQueryPanel.tsx
│   │   ├── EmbedPanel.tsx
│   │   ├── SchemaCrawlPanel.tsx
│   │   ├── SchemaCatalogPanel.tsx
│   │   └── HealthPanel.tsx
│   └── queryvault/
│       ├── GatewayQueryPanel.tsx
│       ├── ComplianceReportPanel.tsx
│       ├── ComplianceStandardsPanel.tsx
│       ├── ComplianceDashboardPanel.tsx
│       ├── ThreatAnalysisPanel.tsx
│       ├── ThreatPatternsPanel.tsx
│       ├── AlertsPanel.tsx
│       └── RolePoliciesPanel.tsx
└── components/
    ├── layout/
    │   ├── Sidebar.tsx          # Product/panel navigation
    │   ├── TopBar.tsx           # User info, logout, theme toggle
    │   └── MainLayout.tsx       # Sidebar + content area
    └── shared/
        ├── JsonViewer.tsx       # Syntax-highlighted JSON + copy button
        ├── DataTable.tsx        # Sortable, filterable table
        ├── StatusBadge.tsx      # Colored severity/status indicators
        └── FormField.tsx        # Input validation with error display
```

### 12.2 Authentication Flow (Dashboard)

```
LoginPage
  → User selects test role from dropdown
  → Click "Generate Token"
  → AuthContext stores JWT in localStorage
  → Redirect to QueryPage

QueryPage
  → All API calls include: Authorization: Bearer {jwt}
  → GatewayQueryPanel sends jwt_token in request body
  → On 401, AuthContext clears token → redirect to LoginPage
```

### 12.3 Nginx Configuration

Serves the React SPA and proxies API calls:
```nginx
location /api/xensql/ {
    proxy_pass http://xensql:8900/;
}
location /api/queryvault/ {
    proxy_pass http://queryvault:8950/;
}
location / {
    try_files $uri $uri/ /index.html;  # SPA fallback
}
```

---

## 13. End-to-End Data Flow

### Example: Dr. Arun Patel queries "Show patients with high blood pressure in Cardiology"

```
Step 1 — User Input
  Dashboard (3001)
  → User selects "Dr. Arun Patel" token (ATTENDING_PHYSICIAN, L4, CLINICAL domain)
  → Enters question in GatewayQueryPanel
  → Clicks Submit

Step 2 — HTTPS Request
  POST http://localhost:8950/api/v1/gateway/query
  Body: { "question": "Show patients with high blood pressure in Cardiology",
          "jwt_token": "eyJhbGciOiJSUzI1NiJ9..." }

Step 3 — ZONE 1: PRE-MODEL
  1a. JWT validation:
      → RS256 signature verified
      → Issued by "apollo-idp" ✓, audience "queryvault-api" ✓
      → exp not expired ✓
      → Extract: sub=arun-patel, roles=["ATTENDING_PHYSICIAN"]
  
  1a-ii. Employment check:
      → Redis lookup: arun-patel employment_status = ACTIVE ✓
  
  1b. Injection scan:
      → Run 212 patterns against "Show patients with high blood pressure in Cardiology"
      → No matches found
      → injection_risk_score = 0.03 ✓
  
  1c. Schema probing:
      → No information_schema / pg_catalog references ✓
  
  1d. Behavioral fingerprint:
      → Load 30-day profile for arun-patel from Redis
      → Query volume: 12 queries today, baseline 15 ± 5 → Z-score 0.6 ✓
      → No anomaly
  
  1e. Threat classify:
      → threat_score = (0.03 × 0.5) + (0.0 × 0.3) + (0.0 × 0.2) = 0.015
      → ThreatLevel = NONE ✓
  
  → SecurityContext assembled and HMAC-signed

Step 4 — ZONE 2: MODEL BOUNDARY
  PolicyResolver:
    → Query Neo4j: ATTENDING_PHYSICIAN grants access to {patients, encounters,
      vital_signs, lab_results, prescriptions, allergies, appointments}
    → CLINICAL domain confirmed ✓
  
  ColumnScoper for patients table:
    → patient_id: VISIBLE (L1)
    → first_name: MASKED → PARTIAL masking (L3, user is L4 → MASKED due to policy BTG not active)
    → aadhaar: HIDDEN (L4 column, L4 clearance, but policy requires L4+BTG for aadhaar)
    → department: VISIBLE (L1)
  
  RowFilter:
    → Add: "facility_code = 'APL-HYD'" (Dr. Patel assigned to Hyderabad facility)
    → Add: "department_id IN (101, 102)" (Patel's dept access scope)
  
  PermissionEnvelope generated and HMAC-signed

Step 5 — XenSQL Call
  POST http://xensql:8900/api/v1/pipeline/query
  Body: { 
    "question": "Show patients with high blood pressure in Cardiology",
    "filtered_schema": { "patients": {...}, "vital_signs": {...} },
    "contextual_rules": ["LIMIT 1000", "Mask first_name"],
    "dialect_hint": "mysql",
    "tenant_id": "apollo-hyd"
  }

  XenSQL 12-Stage Pipeline:
    Stage 1 → No ambiguity detected
    Stage 2 → "BP" not in question; no expansion needed
    Stage 3 → Intent: DATA_LOOKUP (confidence 0.91)
    Stage 4 → Embed question → vector [0.023, -0.041, ...]
    Stage 5 → Retrieve: patients(0.89), vital_signs(0.85), encounters(0.62)
    Stage 6 → Rank: patients(0.91), vital_signs(0.87) selected
    Stage 7 → Optimize: vital_signs JOIN patients via patient_id
    Stage 8 → Assemble prompt with DDL + rules
    Stage 9 → Call GPT-4o → SQL generated
    Stage 10 → Parse SQL from response
    Stage 11 → Confidence: 0.88 (HIGH)
    Stage 12 → Store turn in Redis session
  
  Returns:
    "SELECT p.patient_id, p.first_name, v.bp_systolic 
     FROM patients p JOIN vital_signs v ON p.patient_id = v.patient_id 
     WHERE v.bp_systolic > 140 AND p.department = 'Cardiology'"

Step 6 — ZONE 3: POST-MODEL
  Gate 1 (Structural):
    → Valid SQL syntax ✓
    → No DML ✓
    → No LIMIT → auto-add LIMIT 1000
  
  Gate 2 (Classification):
    → p.patient_id → L1 → VISIBLE ✓
    → p.first_name → L3 → MASKED (per PermissionEnvelope) → replace with masking expr
    → v.bp_systolic → L2 → VISIBLE ✓
  
  Gate 3 (Behavioral):
    → No UNION ✓, no system tables ✓, no file ops ✓
  
  Hallucination Detector:
    → patients: in filtered_schema ✓
    → vital_signs: in filtered_schema ✓
    → All columns verified ✓
  
  Query Rewriter:
    → Replace p.first_name → CONCAT('***', RIGHT(p.first_name, 2)) AS first_name
    → Inject row filters: AND p.facility_code = 'APL-HYD' AND p.department_id IN (101, 102)
    → Append LIMIT 1000
  
  Final SQL:
    "SELECT p.patient_id, 
            CONCAT('***', RIGHT(p.first_name, 2)) AS first_name, 
            v.bp_systolic 
     FROM patients p JOIN vital_signs v ON p.patient_id = v.patient_id 
     WHERE v.bp_systolic > 140 
       AND p.department = 'Cardiology' 
       AND p.facility_code = 'APL-HYD' 
       AND p.department_id IN (101, 102) 
     LIMIT 1000"

Step 7 — ZONE 4: EXECUTION
  Circuit breaker (MySQL ApolloHIS): CLOSED → proceed
  Resource governor: timeout=15s, row_limit=1000 → enforce
  Executor: Run as READ-ONLY on ApolloHIS MySQL
  Result sanitizer: Scan result columns → bp_systolic fine, first_name already masked
  
  Returns: 14 rows in 0.12s

Step 8 — ZONE 5: CONTINUOUS
  Audit store: Append event (SHA-256 hash chain, outcome=ALLOWED)
  Anomaly detector: All 6 models → no anomaly
  Compliance reporter: HIPAA access log updated
  Alert manager: Nothing to alert
  Retention manager: Event tagged with 6yr HIPAA retention

Step 9 — Response to Dashboard
  {
    "request_id": "req-8f3a...",
    "sql": "SELECT p.patient_id, CONCAT('***', RIGHT(p.first_name, 2))...",
    "results": [
      { "patient_id": 101, "first_name": "***el", "bp_systolic": 158 },
      ...
    ],
    "row_count": 14,
    "security_summary": {
      "zones_passed": ["pre_model", "model_boundary", "post_model", "execution"],
      "threat_level": "NONE",
      "validation_result": "APPROVED",
      "execution_status": "COMPLETED",
      "pre_model": { "injection_blocked": false, "injection_risk_score": 0.03 },
      "post_model": { "gate_results": {"gate_1": "PASS", "gate_2": "PASS", "gate_3": "PASS"},
                      "columns_masked": 1, "row_filters_applied": 2 }
    },
    "audit_id": "audit-9c2d..."
  }
```

---

## 14. Configuration & Environment Variables

### QueryVault (`QV_` prefix)

| Variable | Default | Description |
|----------|---------|-------------|
| `QV_REDIS_URL` | `redis://localhost:6379` | Redis for sessions + cache |
| `QV_NEO4J_URI` | `bolt://localhost:7687` | Neo4j connection |
| `QV_NEO4J_USER` | `neo4j` | Neo4j username |
| `QV_NEO4J_PASSWORD` | — | Neo4j password |
| `QV_XENSQL_BASE_URL` | `http://xensql:8900` | XenSQL endpoint |
| `QV_POSTGRES_DSN` | — | Audit store PostgreSQL DSN |
| `QV_TARGET_PG_HOST` | `localhost` | Target PostgreSQL host |
| `QV_TARGET_PG_PORT` | `5432` | Target PostgreSQL port |
| `QV_TARGET_PG_DB` | `apollo_analytics` | Target PostgreSQL database |
| `QV_TARGET_PG_USER` | `postgres` | Target PostgreSQL user |
| `QV_TARGET_PG_PASSWORD` | — | Target PostgreSQL password |
| `QV_TARGET_MYSQL_HOST` | `localhost` | MySQL host |
| `QV_TARGET_MYSQL_PORT` | `3306` | MySQL port |
| `QV_TARGET_MYSQL_USER` | `root` | MySQL user |
| `QV_TARGET_MYSQL_PASSWORD` | — | MySQL password |
| `QV_HMAC_SECRET` | — | Min 32-char HMAC signing key |
| `QV_JWT_ISSUER` | `apollo-idp` | Expected JWT issuer |
| `QV_JWT_AUDIENCE` | `queryvault-api` | Expected JWT audience |
| `QV_INJECTION_THRESHOLD` | `0.6` | Block threshold for injection score |
| `QV_EXECUTION_TIMEOUT_MS` | `15000` | Query execution timeout (ms) |
| `QV_EXECUTION_ROW_LIMIT` | `1000` | Maximum result rows |
| `QV_SLACK_WEBHOOK_URL` | — | Slack alert webhook |
| `QV_PAGERDUTY_ROUTING_KEY` | — | PagerDuty integration key |
| `QV_EMBEDDING_ENDPOINT` | — | Azure embedding endpoint |
| `QV_EMBEDDING_API_KEY` | — | Azure embedding API key |

### XenSQL (`XENSQL_` prefix)

| Variable | Default | Description |
|----------|---------|-------------|
| `XENSQL_REDIS_URL` | `redis://localhost:6379` | Conversation context + caching |
| `XENSQL_NEO4J_URI` | `bolt://localhost:7687` | Schema knowledge graph |
| `XENSQL_NEO4J_USER` | `neo4j` | Neo4j username |
| `XENSQL_NEO4J_PASSWORD` | — | Neo4j password |
| `XENSQL_PGVECTOR_DSN` | — | pgvector PostgreSQL DSN |
| `XENSQL_LLM_PRIMARY_PROVIDER` | `openai` | Primary LLM provider |
| `XENSQL_LLM_PRIMARY_MODEL` | `gpt-4o` | Primary model name |
| `XENSQL_LLM_PRIMARY_API_KEY` | — | Primary provider API key |
| `XENSQL_LLM_FALLBACK_PROVIDER` | `anthropic` | Fallback LLM provider |
| `XENSQL_LLM_FALLBACK_MODEL` | `claude-3-haiku-20240307` | Fallback model |
| `XENSQL_LLM_FALLBACK_API_KEY` | — | Fallback API key |
| `XENSQL_EMBEDDING_PROVIDER` | `voyage` | Embedding provider |
| `XENSQL_EMBEDDING_MODEL` | `voyage-3-large` | Embedding model |
| `XENSQL_EMBEDDING_API_KEY` | — | Embedding API key |
| `XENSQL_DEFAULT_DIALECT` | `postgresql` | SQL dialect |
| `XENSQL_MAX_TABLES` | `15` | Max tables in context |
| `XENSQL_TOKEN_BUDGET` | `6000` | Max prompt tokens |

### YAML Overrides (XenSQL)

`xensql/config/settings.yaml` can override any env variable at startup. Environment variables take precedence over YAML defaults.

---

## 15. Compliance Framework Mapping

| Framework | Zone Coverage | Key Controls |
|-----------|--------------|-------------|
| **HIPAA Privacy Rule** | All zones | Minimum necessary (Zone 2 column scoping), access auditing (Zone 5), de-identification (Zone 3 masking) |
| **HIPAA Security Rule** | Zone 1 + Zone 5 | Access controls (JWT), audit controls (hash chain), encryption in transit (HTTPS/TLS) |
| **42 CFR Part 2** | Zone 2 + Zone 3 | `substance_abuse_records` always L5-blocked; cannot be unlocked by any policy |
| **SOX** | Zone 5 | Immutable audit trail, tamper detection (hash chain), 7-year retention, financial data access monitoring |
| **GDPR** | Zone 3 + Zone 5 | Data minimization (column scoping), right-to-erasure hooks, consent logging, data portability |
| **EU AI Act** | All zones | Model transparency logs (which LLM, which version), bias monitoring hooks, full audit trail |
| **ISO 42001** | End-to-end | Information security management, risk assessment, incident response (anomaly + alerts) |

---

## 16. Deployment

### 16.1 Local Development (Docker Compose)

```bash
cd ai_security_v2
docker-compose up -d --build

# Services started:
# xensql     → localhost:8900
# queryvault → localhost:8950
# dashboard  → localhost:3001
# redis      → localhost:6379
# postgres   → localhost:5432 (audit + pgvector)
# neo4j      → localhost:7474 (HTTP), 7687 (Bolt)
# mysql      → localhost:3306 (apollohis, apollohr)
```

`docker-compose.yaml` defines all services with:
- Named volumes for PostgreSQL, MySQL, Neo4j, Redis persistence
- Health checks for each service
- Dependency ordering (xensql/queryvault wait for databases)
- Environment variable injection from `.env` file

### 16.2 Quick Start Scripts

```bash
./start_all.sh    # Bring up all services
./stop_all.sh     # Tear down all services
```

### 16.3 Docker Images

| Image | Registry |
|-------|---------|
| XenSQL | `jyothika2832/ai_security_v2-1-xensql:latest` |
| QueryVault | `jyothika2832/ai_security_v2-1-queryvault:latest` |
| Dashboard | `jyothika2832/ai_security_v2-1-dashboard:latest` |

Multi-stage builds:
- Python services: `python:3.11-slim` base → `pip install --no-cache-dir` → runtime stage
- Dashboard: `node:20-alpine` build → `nginx:alpine` serve

### 16.4 Kubernetes Deployment

**Namespace**: `xensql-queryvault`

```bash
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/configmap.yaml
kubectl apply -f k8s/redis.yaml
kubectl apply -f k8s/postgres.yaml
kubectl apply -f k8s/neo4j.yaml
kubectl apply -f k8s/xensql.yaml
kubectl apply -f k8s/queryvault.yaml
kubectl apply -f k8s/ingress.yaml
```

**Deployment specs:**

| Service | Replicas | CPU Request | CPU Limit | RAM Request | RAM Limit |
|---------|----------|------------|-----------|------------|-----------|
| XenSQL | 2 | 250m | 1000m | 512Mi | 1Gi |
| QueryVault | 2 | 250m | 1000m | 512Mi | 1Gi |
| Redis | 1 | 100m | 500m | 256Mi | 512Mi |
| PostgreSQL | 1 | 250m | 500m | 512Mi | 1Gi |

**Health probes:**
- Liveness: `GET /health` every 30s (failureThreshold: 3)
- Readiness: `GET /health` every 10s (failureThreshold: 5)

**Update strategy**: RollingUpdate — maxSurge: 1, maxUnavailable: 0

### 16.5 GitOps (ArgoCD)

`k8s/argocd-app.yaml` configures ArgoCD to sync from the Git repository:
- Auto-sync on commit to `main`
- Self-heal enabled
- Prune old resources on sync

---

## 17. Testing

### 17.1 Unit Tests

#### XenSQL Tests

| File | Tests | Coverage |
|------|-------|---------|
| `test_intent_classifier.py` | 18 | All 8 intents, fallback, confidence thresholds, domain hints |
| `test_response_parser.py` | 11 | Markdown blocks, bare SQL, CTE, CANNOT_ANSWER, refusal strings |
| `test_confidence.py` | 7 | HIGH/MEDIUM/LOW thresholds, flag reduction, boundary values |

#### QueryVault Tests

| File | Tests | Coverage |
|------|-------|---------|
| `test_injection_scanner.py` | 33 | SQL injection patterns, encoding evasion, tautology, severity mapping |
| `test_gates.py` | 15 | Gate1 structural, Gate2 classification, Gate3 behavioral, all PASS/FAIL paths |
| `test_compliance.py` | 12 | Audit store append, hash chain integrity, compliance report generation, anomaly scoring |
| `test_rbac.py` | 15 | Deny-by-default, priority conflict resolution, BTG activation, domain/column/row filters |

### 17.2 Integration Tests

`test_demo.py` in project root:
- Spins up all services via Docker Compose
- Sends real HTTP requests through full 5-zone pipeline
- Validates injection detection, RBAC enforcement, audit trail
- Checks compliance report endpoints

### 17.3 Running Tests

```bash
# XenSQL unit tests
cd ai_security_v2/xensql
python -m pytest tests/ -v --tb=short

# QueryVault unit tests
cd ai_security_v2/queryvault
python -m pytest tests/ -v --tb=short

# Integration tests (requires running services)
cd ai_security_v2
python test_demo.py
```

### 17.4 Manual Test Scenarios (130+ in MANUAL_TEST_GUIDE.md)

**Category 1 — Infrastructure Health**
- All service health endpoints return 200
- All database connections healthy

**Category 2 — Identity & Authentication**
- Valid JWT → access granted
- Expired JWT → 401
- Terminated employee token → 403
- Missing JWT → 401

**Category 3 — Injection Detection**
- SQL injection patterns → blocked with score > 0.6
- Prompt injection → blocked
- Encoding evasion → blocked
- Clean query → passes

**Category 4 — RBAC Enforcement**
- ATTENDING_PHYSICIAN cannot access payroll
- HR_MANAGER cannot access clinical_notes
- BILLING_CLERK limited to FINANCIAL domain
- COMPLIANCE_OFFICER can read cross-domain

**Category 5 — SQL Validation Gates**
- INSERT/UPDATE/DELETE → blocked (Gate 1)
- Sensitivity mismatch → masked (Gate 2)
- UNION SELECT → blocked (Gate 3)
- Phantom table reference → HALLUCINATION_DETECTED

**Category 6 — Execution Limits**
- Query timeout enforcement
- Row limit enforcement
- PII masking in results

**Category 7 — Compliance & Audit**
- Audit events written with hash chain
- Tamper detection on modified events
- Compliance report generation for all 7 frameworks

---

## 18. Known Limitations

| # | Issue | Zone | Mitigation |
|---|-------|------|-----------|
| 1 | SQL comment injection (`--`, `/* */`) not caught by Zone 1 pattern scanner | Zone 1 | Caught in Zone 3 Gate 1 (structural SQL parsing) |
| 2 | Tautology injection (`OR 1=1`) bypasses Zone 1 | Zone 1 | Caught in Zone 3 Gate 1 (SQL AST analysis) |
| 3 | Natural language schema probing ("what columns are in patients?") not caught | Zone 1 | Requires NLP classifier integration (future) |
| 4 | Dev mock mode allows invalid tokens in non-prod | Auth | `QV_STRICT_JWT=true` disables mock fallback in prod |
| 5 | Embedding providers require API keys — Zones 2–4 need configured embedding service | Config | Local Ollama embedding as fallback |
| 6 | Neo4j Aura is a cloud service — policies not available offline | Zone 2 | Redis policy cache with 5-min TTL fallback |

---

*This document covers the complete architecture of the Apollo Healthcare AI Security Platform (ai_security_v2-1). For operational runbooks, see MANUAL_TEST_GUIDE.md. For stakeholder walkthrough, see DEMO_DOCUMENT.md.*
