# QShare

A web-based secure file sharing prototype that uses **post-quantum cryptography**.
Files are encrypted in the browser, so the server only ever stores ciphertext.

> **Prototype for educational purposes. Not audited and not for protecting real sensitive data.**

## How it works

1. Each user's browser generates an **ML-KEM-768** keypair. The private key stays on the device.
2. To send a file, the sender's browser generates a random file key and encrypts the file with **ChaCha20-Poly1305**.
3. The browser runs ML-KEM against the recipient's public key, derives a key-encryption key with **HKDF-SHA256**, and wraps the file key.
4. The encrypted file, wrapped key and ML-KEM ciphertext are uploaded. The server cannot decrypt any of it.
5. The recipient downloads the package, decrypts locally, and the authentication tag rejects any modification.

## Tech stack

- Frontend: Next.js, React, TypeScript, Tailwind
- Backend: Python, Flask, SQLite
- Crypto: `@noble/post-quantum`, `@noble/ciphers`, `@noble/hashes`

## Project structure

```
backend/   Flask API (app.py)
frontend/  Next.js app (pages: /, /tests, /lab; crypto in lib/crypto.ts)
scripts/   Standalone crypto proof (test-crypto.ts)
```

## Run it locally (Windows PowerShell)

Backend:
```
cd backend
python -m venv venv
venv\Scripts\Activate.ps1
pip install flask flask-cors
python app.py
```

Frontend (in a second terminal):
```
cd frontend
npm install
npm run dev
```

Open http://localhost:3000. Use two browser windows (one incognito) to act as two users.

Extra pages: `/tests` (security and performance tests) and `/lab` (live algorithm tests).

## Known limitations

- Public keys are not authenticated (a malicious server could substitute one)
- Private keys are kept in browser `localStorage` without a passphrase
- No sender authentication, key rotation or revocation
- Metadata (sender, recipient, filename, size) is visible to the server
- Whole files are encrypted in memory (no chunking)
- `/debug/tamper` is a demo-only route and must never exist in production
- Flask runs in debug mode over plain HTTP, for local use only

## Author

Isha Joshi, Information Technology