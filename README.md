# Keychain

A small self-hosted password manager (FastAPI + SQLite), built for a **private network** such as Tailscale.

- Argon2id master-password hashing, AES-256-GCM item encryption, per-item keys.
- **Not zero-knowledge:** the server holds an encryption key (used for sharing items) and sees the master key while you are signed in. Do not expose it to the public internet.
- Data lives in one folder: the SQLite database **and** `server_encryption.key`. Back them up together.
- Runs on port 8085. Health check: `GET /health`.

Packaged as an umbrelOS app: <https://github.com/Rivendell-Ledger/keychain-umbrel-store>.
Image: `ghcr.io/rivendell-ledger/kingdom-keychain` (linux/amd64, linux/arm64), built by the workflow in this repo.

Licensed under the [MIT License](LICENSE). No warranty: review the code before trusting it with real secrets.
