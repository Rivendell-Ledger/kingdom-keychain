# Keychain

A small self-hosted password manager for a household or small group, built to run on a **private network** (for example Tailscale). It is a single FastAPI service with an SQLite database and a web UI.

## What it is

- **Server-side encryption.** You send your master password to the server over your connection (use HTTPS). The server checks it against an Argon2id hash and derives your key from it.
- **Encryption at rest.** Each item is encrypted with AES-256-GCM under its own random key. Item keys are wrapped with a key derived from your master password (Argon2id: 128 MiB, 4 iterations, 4 lanes).
- **Sessions.** While you are signed in (30 minutes of inactivity), your derived key is held in server memory.
- **Sharing.** To let one user share an item with another, the server keeps each user's derived key in the database, encrypted with a server key stored in `server_encryption.key`.
- **Item types:** logins, secure notes, credit cards, SSH keys and TOTP (2FA) codes, plus import and export.

## What it is not

- **Not zero-knowledge.** The server sees your master password and your data in plaintext while you are signed in.
- **Anyone who holds the data folder** (the database *and* `server_encryption.key`) **can decrypt every user's vault without any master password.** Protect that folder like the vault itself.
- No login rate limit, no login two-factor, no browser autofill extension, no mobile app. It has not had an independent security audit.
- Do not expose it to the public internet.

## Data

All state lives in one folder (`/app/data` in the container): `kingdom_keychain.db` and `server_encryption.key`. They must be backed up and restored **together**. If the master password is lost there is no recovery.

## Run it

- Port **8085**, health check `GET /health`.
- Image: `ghcr.io/rivendell-ledger/kingdom-keychain` (linux/amd64 and linux/arm64), built by the workflow in this repo.
- As an umbrelOS app: <https://github.com/Rivendell-Ledger/keychain-umbrel-store>.

```
docker run -d -p 8085:8085 -v keychain-data:/app/data ghcr.io/rivendell-ledger/kingdom-keychain:4.3.1
```

## License

[MIT](LICENSE). No warranty: review the code before trusting it with real secrets.
