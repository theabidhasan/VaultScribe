# 🔐 Data Vault Converter

**Paste messy text, CSV or images → get clean JSON → store it AES-256 encrypted in your own MongoDB → browse, search, edit and analyse it — all from a desktop app, with no plaintext ever written to disk.**

A Tkinter desktop tool (Python 3.9+) for people who want structured, private, searchable records without handing their data to a third-party SaaS.

| | |
|---|---|
| **Platform** | Windows · macOS · Linux (needs a display) |
| **Language** | Python 3.9+, Tkinter |
| **Storage** | Your own MongoDB (Atlas or self-hosted) |
| **Encryption** | AES-256-CBC · PBKDF2-HMAC-SHA256 · 200 000 iterations |
| **Optional** | Cloudinary image storage (with client-side encryption) |

📖 See also: [**ONTOLOGY.md**](ONTOLOGY.md) — the formal map of every concept, relation and rule in this software.

---

## Why use it? (What you get)

| Benefit | How |
|---|---|
| **Turn mess into structure** | Paste notes, `key: value` text, CSV or JSON; get tidy JSON in one click. Already-clean JSON? Tick *"Already JSON"* to validate only, byte-for-byte. |
| **Your data stays yours** | Records are encrypted on your machine *before* they reach MongoDB. Your database host sees only ciphertext. |
| **Nothing sensitive in code or Git** | MongoDB URI and Cloudinary keys are stored encrypted under a master password — never in source, never in `.env`. |
| **Organised by category** | 31 built-in collections (Financial, CRM, HR, IoT, Students, Shop, …) plus custom names — one vault, many tidy buckets. |
| **Real search over decrypted content** | Plain text, `key:value`, keys-only / values-only, case-sensitive, regex (with a hard timeout so a bad pattern can't freeze the app). |
| **Insight without leaving the vault** | Analysis tab: field profiling, charts, correlations, outliers, trend lines with R², and exact-value record clusters — across several collections at once. |
| **Images, your way** | Embed as Base64, or upload to Cloudinary — optionally AES-encrypted first so Cloudinary only stores unreadable bytes. |
| **Safe by default** | PIN lock, idle auto-lock, lockout throttling, re-verification before delete, crash log, global error guard. |
| **No lock-in** | Plain MongoDB documents + documented crypto envelope ([ONTOLOGY.md](ONTOLOGY.md)). Readable by any tool that knows your password. |

### Good fits
- Personal or small-team record keeping (contacts, contracts, shop/customer data, project notes)
- Developers who want an encrypted JSON store on a free MongoDB Atlas tier
- Quick cleanup + profiling of pasted datasets before they go anywhere else
- Learning project for applied cryptography + Tkinter + MongoDB

### Not a fit
- Regulated data (HIPAA, FERPA, classified, law-enforcement records). A category *label* does not make storage compliant. See [Security notes](#security-notes-read-this).
- Multi-user / server deployments — this is a single-user desktop app.

---

## Quick start

```bash
git clone https://github.com/<your-username>/data-vault-converter.git
cd data-vault-converter

python -m venv .venv
# Windows:  .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate

pip install -r requirements.txt

cp .env.example .env        # optional — non-secret settings only
python data_vault_converter.py
```

**Linux:** if you see `No module named 'tkinter'` → `sudo apt install python3-tk`.
**Headless / SSH / WSL without a display:** the GUI cannot open; run on a desktop session (WSLg or an X server works).

You also need a MongoDB connection string. A free [MongoDB Atlas](https://www.mongodb.com/atlas) cluster is enough (`mongodb+srv://user:pass@cluster.mongodb.net`). Remember to allow your IP in Atlas *Network Access*.

---

## How to use it — step by step

### 1 · First launch
1. **PIN prompt (optional):** set a 4–12 character app PIN, or skip. Change or remove it later via **⚙ App Lock Settings**.
2. **MongoDB connection:** the first time you save to MongoDB or open **Browse & Edit**, paste your connection string and choose a **master password** (≥ 10 chars). It's encrypted to `~/.data_vault/mongo_uri.enc`. Afterwards you only enter the master password.

### 2 · Convert tab — create records
1. Paste text into the left box (or leave it empty to paste straight from the clipboard).
2. Click **🧠 Paste & Process Text** → clean JSON appears on the right.
   - Already valid JSON? Tick **⚡ Input is already clean JSON** to validate without any rewriting.
3. *(Optional)* **🔗 Combine Text + Image** to attach a picture (max 10 MB).
4. Pick **Save to collection** (e.g. *Shop Data*, or **✏ Custom…**).
5. Click **🔐 Save to MongoDB**, enter a **record password** (≥ 10 chars). Use the same one each time to unlock many records at once.
   Other buttons: **💾 Save to File**, **📋 Copy JSON**, **📂 Save Image to File**.

> A single ciphertext-only copy is also appended to `data_backup.enc.json`. It is gitignored.

### 3 · Browse & Edit — manage records
1. Choose the collection, enter its record password, **🔓 Unlock**.
2. Click a record to decrypt and edit it. Use **💾 Update in Place** to save (same `_id`), **🖼 Add / Replace Image**, **🗑 Delete Record** (re-verifies your password first).
3. Use the **🔎 Advanced Search** bar:
   - `john` → substring across everything
   - `city:dhaka` → match one field
   - Scope: all / keys only / values only · Case-sensitive · Regex
4. **🔎 View Text in Full Screen** for long records and large image previews.

### 4 · Analysis tab — understand your data
1. Tick the collections you want; enter each password and click **Unlock** — or use **Unlock ALL checked** when they share a password (each is still verified independently).
2. **📊 Run Analysis** to get:
   - Field types and stats (min / max / mean / median / stdev, date ranges, top values)
   - Bar charts for every categorical field (full distribution for > 10 values)
   - Pearson correlations, IQR outliers
   - Trend + projection chart with **R²** (straight-line extrapolation, *not* a forecast)
   - Record **clusters** that share an exact value in any field
   - Informational schema check (Financial Data, Financial Transactions, HR & Personnel)
3. **🔎 Search unlocked collections** (or **⛶ Full Screen Search**) searches all unlocked collections at once and shows the matched entry's details.
4. **🔒 Lock Analysis** wipes every password and decrypted record from memory.

### 5 · Optional — Cloudinary images
1. **☁ Cloudinary Settings** → enter cloud name, API key, API secret, then your master password. (MongoDB must be set up first.)
2. Under *Image storage* choose **☁ Cloudinary (URL only)**; tick **🔒 Encrypt before upload** so Cloudinary only ever stores ciphertext.
3. Records then hold only a URL + metadata, keeping MongoDB documents small.

---

## Configuration (`.env`)

`.env` is optional and holds **non-secret** settings only:

| Variable | Default | Meaning |
|---|---|---|
| `DV_MONGO_DB_NAME` | `data_db` | Database name |
| `DV_DEFAULT_COLLECTION` | `json_records` | Collection for *General / Uncategorized* |
| `DV_IDLE_LOCK_SECONDS` | `300` | Auto-lock timeout (30–3600) |
| `DV_MIN_PASSWORD_LEN` | `10` | Minimum password length (can be raised, never lowered below 10) |
| `DV_ENV_FILE` | — | Load settings from another path |

Real environment variables override the file. Invalid values fall back to defaults with a printed warning.

### Secrets — what goes where

| Secret | Where it lives | In `.env`? |
|---|---|---|
| MongoDB URI | Encrypted under master password (`~/.data_vault/mongo_uri.enc`) | ❌ never |
| Cloudinary keys | Same encrypted file, same master password | ❌ never |
| App PIN | Salted PBKDF2 verifier (`~/.data_vault/app_pin.verifier`) | ❌ never |
| Record passwords | Not stored anywhere | ❌ never |

If a key like `MONGO_URI` or `*_PASSWORD` appears in `.env`, it is **ignored** and a warning is printed.

---

## Project layout

```
data-vault-converter/
├── data_vault_converter.py   # the app (UI + orchestration) — run this
├── secure_config.py          # encrypted MongoDB URI + Cloudinary credentials
├── pin_lock.py               # app-launch PIN gate with lockout
├── cloud_storage.py          # Cloudinary transport (no crypto, no credential logic)
├── analysis_engine.py        # pure-Python stats / clustering — no tkinter, Mongo or crypto
├── env_config.py             # validated, non-secret .env loader (stdlib only)
├── requirements.txt
├── .env.example              # copy to .env
├── .gitignore
├── ONTOLOGY.md               # concepts, relations, axioms, lifecycle
└── README.md
```

All `.py` files must stay in the same folder.

---

## Security notes (read this)

- Protects against casual exposure: source control, screen-shares, shoulder-surfing, a stolen backup, a compromised database host.
- Does **not** protect against malware or an attacker with code execution on your account while the vault is unlocked and secrets are in memory — no local-only design can.
- There is **no recovery** for a forgotten master password or record password. That is what "actually encrypted" means.
- Decrypted content lives in memory only and is wiped on lock. Auto-lock after 5 minutes idle (configurable).
- Built-in category names such as *Healthcare (PHI)*, *Students*, *Criminal*, *Border*, *Military/Defense Intelligence* are organisational labels only. Storing regulated data requires a system and process that meets those regulations — this app is not that.
- For higher assurance, move secrets to the OS keychain (`keyring`) or a secrets manager.

### Zero-trust behaviours
- Unlocking an **empty** collection is *unverified* until the first real decrypt confirms the password (otherwise the vault re-locks).
- Delete **re-verifies** the password against the exact record being deleted.
- **Corrupted** config/PIN files are reported separately from **wrong password**.
- Cloudinary upload responses are **validated** before touching a record.
- Regex searches run in a killable subprocess with a 2 s per-record timeout.

### Reliability
- Global error guard → friendly dialog instead of a silent freeze; crash log at `~/.data_vault/crash_log.txt`.
- Self-rescheduling idle-lock watchdog.
- Clipboard failures show a clear error instead of crashing.

---

## Limitations

- Deleting a record does **not** delete its Cloudinary asset (clean up in your Cloudinary dashboard).
- Images are capped at 10 MB in both storage modes.
- Relationship clusters need an **exact** shared value; no fuzzy matching.
- Projections are straight-line only; read them with their R².
- The app does **no** face detection or biometric analysis, and no AI narration of relationships between people — by design.

---

## Contributing

Issues and PRs are welcome. Please:
1. Keep secrets out of commits (`.gitignore` already covers `.env`, `~/.data_vault`, and backups).
2. Keep `analysis_engine.py` free of tkinter/Mongo/crypto imports so it stays unit-testable.
3. Preserve the encrypted record format (see [ONTOLOGY.md](ONTOLOGY.md) §2.2) so existing vaults stay readable.

## Before publishing to GitHub — checklist

- [ ] Run `git status` and confirm `.env` is **not** listed.
- [ ] Search your history for any real MongoDB URI or API key before the first push.
- [ ] Add a `LICENSE` file of your choice.
- [ ] Replace `<your-username>` in the clone URL above.
