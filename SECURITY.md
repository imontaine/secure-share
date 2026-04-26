# Security Architecture

> **Last updated:** April 2026  
> **Applies to:** [Secure Share](https://bytesbit.app/secure-share) by BytesBit

Secure Share is a **zero-knowledge, client-side encrypted** secret sharing tool. This document explains exactly how it works so you can verify the claims we make.

## Core Principle

**The server never sees your plaintext data.** Encryption and decryption happen entirely in your browser using the [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API). The decryption key is embedded in the URL fragment (`#`), which browsers [never transmit to servers](https://www.rfc-editor.org/rfc/rfc3986#section-3.5).

## Encryption Flow

```
1. You type your secret
       ↓
2. Your browser generates an AES-256-GCM key    ← happens locally
       ↓
3. Your browser encrypts the plaintext           ← happens locally
       ↓
4. Only the ciphertext + IV are sent to the server
       ↓
5. The server returns a UUID
       ↓
6. Your browser builds the link:
   https://bytesbit.app/secure-share#UUID:KEY
                                      ↑
                          URL fragment — never sent to server
```

## What the Server Stores

| Column       | Contains                        | Can be used to decrypt? |
|-------------|--------------------------------|------------------------|
| `id`        | Random UUID (v4)               | No                     |
| `ciphertext`| AES-256-GCM encrypted blob     | No — requires key      |
| `iv`        | 12-byte initialization vector  | No — useless alone     |
| `salt`      | PBKDF2 salt (if passphrase set)| No — useless alone     |
| `expires_at`| TTL timestamp                  | N/A                    |

## What the Server NEVER Receives

- ❌ The plaintext message
- ❌ The encryption key
- ❌ The passphrase (if used)
- ❌ Any metadata about the sender

## Algorithms

| Purpose | Algorithm | Parameters |
|---------|-----------|------------|
| Encryption | AES-256-GCM | 256-bit key, 96-bit IV |
| Key generation | `crypto.subtle.generateKey()` | Exportable, encrypt/decrypt |
| Passphrase derivation | PBKDF2 | 600,000 iterations, SHA-256, 128-bit salt |
| Key encoding | Base64url | URL-safe, no padding |

## Read-Once Deletion

When a recipient opens a link, the server executes an **atomic PostgreSQL operation**:

```sql
DELETE FROM burn_messages
  WHERE id = msg_id AND expires_at > now()
  RETURNING ciphertext, iv;
```

This is a single atomic SQL statement — the message is selected and permanently deleted in one transaction. There is no window where the message exists after being read.

## Passphrase Protection

When a sender adds a passphrase:

1. The browser derives an AES-256 key from the passphrase via PBKDF2 (600K iterations)
2. The random salt is stored alongside the ciphertext on the server
3. The recipient must enter the same passphrase to re-derive the key
4. The passphrase itself is never transmitted or stored

## Threat Model

| Threat | Mitigation | Residual Risk |
|--------|-----------|---------------|
| Database breach | Attacker gets ciphertext only. No key = unreadable. | None — AES-256-GCM has no practical attacks |
| Network interception | HTTPS/TLS enforced. Key in URL fragment never traverses the network. | None with valid TLS |
| Link preview bots | Click-to-reveal gate prevents automated requests from burning messages. | None |
| Brute-force passphrase | PBKDF2 with 600K iterations. Computationally infeasible. | Weak user-chosen passphrases |
| Replay / re-read | Atomic `DELETE...RETURNING` in PostgreSQL. | None |
| Server operator reads data | Impossible — server has ciphertext but never receives the key. | None |
| Compromised JS bundle | Malicious code could exfiltrate data before encryption. | Mitigated by open-source code review |

## Source Code

The security-critical source files are published in this repository:

- [`src/lib/crypto.ts`](src/lib/crypto.ts) — All encryption/decryption logic
- [`src/lib/secure-share-api.ts`](src/lib/secure-share-api.ts) — Server communication layer
- [`supabase/migrations/001_create_burn_messages.sql`](supabase/migrations/001_create_burn_messages.sql) — Database schema and atomic read-and-burn function

## Responsible Disclosure

If you discover a security vulnerability, please email **security@bytesbit.app**. We will respond within 48 hours.
