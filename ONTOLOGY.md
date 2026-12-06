# Ontology of Data Vault Converter

This document is a formal-ish map of the software: **what things exist** in
the system (classes), **how they relate** (relations), **what rules always
hold** (axioms), and **what the words mean** (glossary). It is useful for
contributors, for anyone auditing the security model, and for anyone
building a compatible tool that reads the same records.

> Scope note: this is the ontology of the *software itself* — its concepts
> and data. It is not a domain ontology of the data you store in it. The
> app deliberately infers no meaning from your records (see §7).

---

## 1. Top-level concept map

```mermaid
flowchart LR
    U([User]) -->|enters| S[Secrets]
    U -->|pastes| RI[Raw Input]
    RI -->|Converter| J[JSON Record]
    J -->|AES-256 encrypt with Record Password| ER[Encrypted Record]
    ER -->|stored in| C[(Collection)]
    C -->|member of| DB[(MongoDB Database)]
    ER -.->|local copy| BK[Encrypted Local Backup]
    J -->|may reference| IM[Image]
    IM -->|embedded Base64| J
    IM -->|or uploaded to| CL[(Cloudinary)]
    C -->|unlocked into| SES[Session]
    SES -->|decrypted records| AE[Analysis Engine]
    AE --> F[Field Profile]
    AE --> R[Relationship Cluster]
    AE --> T[Trend Projection]
    AE --> SC[Schema Check]
    S -->|guards| SES
```

---

## 2. Classes (the things that exist)

### 2.1 Secrets — three independent secrets, by design

| Class | Protects | Stored as | Module | Recoverable? |
|---|---|---|---|---|
| **AppPIN** | Opening the application | Salted PBKDF2 verifier (`~/.data_vault/app_pin.verifier`) | `pin_lock.py` | No — reset removes the lock only |
| **MasterPassword** | The MongoDB URI **and** Cloudinary credentials | Verifier + AES-256-CBC ciphertext (`~/.data_vault/mongo_uri.enc`) | `secure_config.py` | No |
| **RecordPassword** | One or more encrypted records (and optionally their images) | Never stored | `data_vault_converter.py` | No — lose it, lose the data |

### 2.2 Data

| Class | Description | Key attributes |
|---|---|---|
| **RawInput** | Messy pasted text / CSV / key-value text | free text |
| **JSONRecord** | A cleaned, structured object (plaintext, in memory only) | arbitrary keys; optional image fields |
| **EncryptedRecord** | The only form that is ever persisted | `_id`, `created_at`, `updated_at`, `encrypted_payload`, `schema_version`, `note` |
| **EncryptedPayload** | Crypto envelope inside a record | `algorithm="AES-256-CBC"`, `kdf="PBKDF2-HMAC-SHA256"`, `iterations=200000`, `salt`, `iv`, `ciphertext` (all Base64) |
| **Collection** | A named MongoDB bucket of records | `name` (snake_case), `label` (display), `category` or *custom* |
| **Category** | One of 31 curated collection labels | e.g. `financial_data`, `crm_customer_data`, `students_data` |
| **Image** | Optional picture attached to a record | `imageName`, `imageType`, `imageSizeBytes`, plus storage fields below |
| **LocalBackup** | Append-only encrypted JSON-lines file | `data_backup.enc.json` — ciphertext only |

**Image storage fields** (exactly one storage mode per record):

| Mode | Fields written into the JSON record |
|---|---|
| `embed` | `imageData` (Base64) |
| `cloudinary` | `imageStorage="cloudinary"`, `imageCloudUrl`, `imageCloudPublicId`, `imageCloudResourceType` (`image` or `raw`), `imageEncrypted` (bool) |

### 2.3 Runtime state

| Class | Description | Lifetime |
|---|---|---|
| **VaultSession** (Browse & Edit) | One collection, one record password, decrypted-content cache | Until Lock or idle timeout |
| **AnalysisSession** | *Many* unlocked collections, each with its own password and decrypted records | Until Lock Analysis or idle timeout |
| **UnlockState** | `verified` / `unverified` (empty collection at unlock time) | Per collection per session |

### 2.4 Analysis outputs

| Class | Produced by | Meaning |
|---|---|---|
| **FieldPath** | `flatten_record` | Dotted/bracketed path, e.g. `address.city`, `history[0].amount` |
| **FieldType** | `classify_field` | `numeric` · `date` · `categorical` · `text` — decided from *values*, never names |
| **FieldProfile** | `aggregate_records` | count, missing, min/max/mean/median/stdev, earliest/latest, top values |
| **Correlation** | `pearson_correlation` | Pearson *r* between two numeric fields (undefined ≠ 0) |
| **OutlierSet** | `find_outliers_iqr` | Values outside Q1−1.5·IQR … Q3+1.5·IQR |
| **TrendProjection** | `linear_projection` | Least-squares line, **R²**, 3 extrapolated points — *not* a forecast |
| **RelationshipCluster** | `build_record_relationship_graph` | Connected component of records sharing an **exact** value |
| **SchemaCheck** | `check_collection_schema` | Informational comparison to a starter schema (3 categories only) |

### 2.5 Software components

```mermaid
flowchart TB
    APP[data_vault_converter.py<br/>UI + orchestration]
    SC[secure_config.py<br/>encrypted URI + Cloudinary creds]
    PL[pin_lock.py<br/>PIN gate + lockout]
    CS[cloud_storage.py<br/>Cloudinary transport only]
    AE[analysis_engine.py<br/>pure-Python stats, no I/O]
    EC[env_config.py<br/>non-secret .env settings]
    APP --> SC
    APP --> PL
    APP --> CS
    APP --> AE
    APP --> EC
    SC -. same master password .-> CS
```

| Component | Responsibility | Deliberately does **not** |
|---|---|---|
| `data_vault_converter.py` | Tkinter UI, parsing, encrypt/decrypt, Mongo I/O, search, orchestration | — |
| `secure_config.py` | Encrypt/verify master password, store URI + Cloudinary credentials | Touch records |
| `pin_lock.py` | Verify PIN, throttle attempts | Protect any payload |
| `cloud_storage.py` | Upload/download/delete bytes at Cloudinary | Encrypt, or know where credentials come from |
| `analysis_engine.py` | Classify fields, stats, correlation, outliers, trend, clustering, schema check | Import tkinter/Mongo/crypto, write anything |
| `env_config.py` | Load validated, non-secret settings from `.env` | Read secrets |

---

## 3. Relations

| Subject | Relation | Object |
|---|---|---|
| EncryptedRecord | `isEncryptedWith` | RecordPassword (via PBKDF2 salt) |
| EncryptedRecord | `belongsTo` | Collection |
| Collection | `isLabelledBy` | Category (or *Custom*) |
| JSONRecord | `mayReference` | Image |
| Image | `isStoredAs` | `embed` \| `cloudinary` |
| Image (cloudinary, `imageEncrypted=true`) | `isEncryptedWith` | RecordPassword (session password or prompted) |
| Cloudinary credentials | `areEncryptedWith` | MasterPassword |
| MongoDB URI | `isEncryptedWith` | MasterPassword |
| MasterPassword | `isCheckedBy` | Verifier (separate salt, never a decrypt oracle) |
| VaultSession | `unlocks` | exactly one Collection |
| AnalysisSession | `unlocks` | one or more Collections, each independently verified |
| AnalysisEngine | `consumes` | decrypted JSONRecords (read-only) |
| RelationshipCluster | `isFormedBy` | shared exact value across FieldPaths |
| TrendProjection | `isQualifiedBy` | R² |

---

## 4. Axioms (rules that always hold)

1. **No plaintext at rest.** Decrypted JSON is never written to disk; only
   `EncryptedRecord`s and the encrypted local backup persist.
2. **Secrets are separate.** AppPIN, MasterPassword and RecordPassword are
   independent; compromising or resetting one does not reveal another.
3. **No secret in source or `.env`.** URI and Cloudinary keys exist only
   encrypted under the MasterPassword. `.env` carries non-secret settings only.
4. **Verify, don't assume (zero trust).** A password is accepted only after
   it decrypts a real record. An empty collection unlocks as *unverified*,
   and the first real decrypt either confirms it or re-locks the vault.
5. **Per-collection verification.** A password that works for collection A
   says nothing about B. "Unlock all with one password" re-verifies each.
6. **Re-verify before destruction.** Delete re-checks the session password
   against the specific record being deleted.
7. **Corrupted ≠ wrong password.** Damaged config/verifier files are reported
   as `CORRUPTED`, distinct from an incorrect password (strict Base64).
8. **Session state is wipeable.** Lock (manual or idle) clears passwords,
   decrypted caches, Cloudinary image bytes, search results, and any open
   full-screen windows.
9. **Image storage is exclusive.** A record has either `imageData` or
   Cloudinary fields, never both.
10. **Cloud responses are untrusted.** An upload result missing `url`,
    `public_id` or `resource_type`, or without an `https://` URL, is rejected
    and the record is left unchanged.
11. **Value-driven analysis.** Field classification and relationship edges
    depend on values, never on field names.
12. **Honest statistics.** Projections always show R²; undefined correlation
    is "not computable", never 0.0; no ML is used or implied.
13. **A `.env` cannot weaken security.** Minimum password length can only be
    raised above 10; idle timeout is clamped to 30–3600 s.

---

## 5. Processes (lifecycle of a record)

```mermaid
sequenceDiagram
    actor U as User
    participant C as Convert tab
    participant X as Crypto (AES-256/PBKDF2)
    participant M as MongoDB
    participant B as Local encrypted backup
    participant V as Browse & Edit
    participant A as Analysis tab

    U->>C: paste text (+ optional image)
    C->>C: parse → JSONRecord (or validate-only if "Already JSON")
    U->>C: Save to MongoDB + Record Password
    C->>X: encrypt(JSON, password)
    X-->>C: EncryptedPayload
    C->>B: append ciphertext
    C->>M: insert EncryptedRecord into chosen Collection
    U->>V: unlock Collection with Record Password
    V->>M: read EncryptedRecords
    V->>X: decrypt (verify on real record)
    V-->>U: view / search / edit / update-in-place / delete
    U->>A: unlock several Collections
    A->>X: decrypt each independently
    A-->>U: profiles, correlations, outliers, trends, clusters, schema check
```

Lifecycle states of a record: `Raw → Parsed → Encrypted → Stored →
(Unlocked → Viewed/Edited → Re-encrypted) → Deleted`.

---

## 6. The 31 collection categories

ERP & Supply Chain · CRM & Customer · Financial Data · Financial
Transactions · HR & Personnel · GPS & Tracking · Satellite & Aerial
Imagery · IoT Telemetry · Text & Documents · Media · Communication Logs ·
System Logs · Manufacturing Metrics · News & Social Media · Weather &
Environmental · Public Records · Military/Defense Intelligence · Healthcare
(PHI) · Cybersecurity Threat · Students · People · Government Employee ·
Intelligence Employee · Border · University · Military Infrastructure ·
Contract · Teachers · Criminal · Shop · General / Uncategorized — plus
**Custom…** (validated against MongoDB naming rules).

A category is a **label for organising your own records**. It does not make
the app compliant with HIPAA, FERPA, classification rules or similar
regimes. Only `financial_data`, `financial_transactions` and
`hr_personnel_data` carry a starter schema; every other category is checked
for structure only.

---

## 7. Explicit non-goals (out of the ontology on purpose)

- No face detection, biometrics, or any analysis of image content.
- No AI/LLM narration of relationships between people or entities.
- No fuzzy matching or similarity scoring — relationship edges require an
  **exact** shared value.
- No forecasting model — only straight-line extrapolation with R².
- No secret recovery paths ("forgot password") for any of the three secrets.
- No automatic deletion of Cloudinary assets when a record is deleted.

---

## 8. Glossary

| Term | Meaning |
|---|---|
| **Vault** | The Browse & Edit session over one unlocked collection |
| **Collection** | A MongoDB collection used as a category bucket |
| **Unverified unlock** | Unlock of an empty collection; password not yet proven |
| **Update in place** | `update_one` on the same `_id` — one lineage, no delete+insert |
| **Cluster** | Set of records transitively linked by shared exact values |
| **Too-common value** | Value in >50 % of records (when ≥20 records) — excluded from clustering |
| **IQR fence** | Q1 − 1.5·IQR and Q3 + 1.5·IQR bounds for outliers |
| **R²** | Share of variance the fitted line explains (0 = none, 1 = perfect) |
| **Idle lock** | Automatic wipe after `DV_IDLE_LOCK_SECONDS` without input |
