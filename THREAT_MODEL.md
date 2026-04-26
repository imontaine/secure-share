# Threat Model

> **Secure Share** — Zero-knowledge encrypted secret sharing  
> Last updated: April 2026

This document analyzes potential attack vectors against Secure Share and the mitigations in place.

---

## Architecture Overview

```
┌────────────────────┐     HTTPS      ┌──────────────────────┐
│  Sender's Browser  │ ─────────────→ │   Supabase (Server)   │
│                    │  ciphertext,   │                      │
│  - Generates key   │  iv, salt,     │  - Stores ciphertext  │
│  - Encrypts data   │  expires_at    │  - Returns UUID       │
│  - Builds link     │                │  - Atomic delete on   │
│    with #key       │                │    read               │
└────────────────────┘                └──────────────────────┘
         │                                      │
         │ Link: /secure-share#UUID:KEY         │
         │ (key in fragment, never sent)        │
         ↓                                      ↓
┌────────────────────┐     HTTPS      ┌──────────────────────┐
│ Recipient's Browser│ ←───────────── │   Supabase (Server)   │
│                    │  ciphertext,   │                      │
│  - Extracts key    │  iv, salt      │  - DELETE...RETURNING │
│    from #fragment  │                │  - Message gone       │
│  - Decrypts data   │                │    forever            │
└────────────────────┘                └──────────────────────┘
```

## Threat Analysis

### 1. Database Compromise

| | |
|---|---|
| **Threat** | Attacker gains read access to the `burn_messages` table |
| **Impact** | Attacker obtains ciphertext, IV, salt, and expiration timestamps |
| **Mitigation** | AES-256-GCM encryption. Without the key (which is never stored server-side), the ciphertext is computationally indistinguishable from random data. |
| **Residual risk** | None — AES-256-GCM has no known practical attacks |

### 2. Network Interception (MITM)

| | |
|---|---|
| **Threat** | Attacker intercepts traffic between browser and server |
| **Impact** | Could capture ciphertext in transit |
| **Mitigation** | HTTPS/TLS enforced on all connections. The encryption key lives in the URL fragment (`#`), which browsers never transmit over the network per [RFC 3986 §3.5](https://www.rfc-editor.org/rfc/rfc3986#section-3.5). |
| **Residual risk** | None with valid TLS certificate |

### 3. Link Interception

| | |
|---|---|
| **Threat** | Attacker intercepts the shared link (email, chat) |
| **Impact** | Full compromise — attacker has both UUID and key |
| **Mitigation** | Optional passphrase protection (PBKDF2, 600K iterations). Even with the link, the attacker cannot decrypt without the passphrase. |
| **Residual risk** | If no passphrase is set, link interception = full compromise. Users are advised to use passphrases for high-sensitivity secrets. |

### 4. Link Preview Bots (Slack, Teams, Discord)

| | |
|---|---|
| **Threat** | Chat platforms send automated HEAD/GET requests to generate link previews, potentially consuming the one-time message |
| **Impact** | Message destroyed before the intended recipient sees it |
| **Mitigation** | Click-to-reveal gate. The message is not fetched until the user explicitly clicks "Reveal Secret". Bot prefetch requests do not trigger the atomic delete. |
| **Residual risk** | None |

### 5. Brute-Force Passphrase Attack

| | |
|---|---|
| **Threat** | Attacker with the ciphertext attempts to brute-force the passphrase |
| **Impact** | Could decrypt the message if passphrase is weak |
| **Mitigation** | PBKDF2 with **600,000 iterations** and SHA-256. At ~1,000 attempts/second on consumer hardware, a 6-character random passphrase would take ~36 years to crack. |
| **Residual risk** | Weak user-chosen passphrases (e.g., "password123"). We recommend generating random passphrases. |

### 6. Replay / Double-Read Attack

| | |
|---|---|
| **Threat** | Attacker attempts to read a message multiple times |
| **Impact** | Would allow surveillance of shared secrets |
| **Mitigation** | Atomic `DELETE FROM burn_messages WHERE id = $1 RETURNING ciphertext, iv` — the message is selected and deleted in a single SQL statement within one transaction. There is no window between read and delete. |
| **Residual risk** | None |

### 7. Expired Message Access

| | |
|---|---|
| **Threat** | Attacker attempts to read a message after TTL expiry |
| **Impact** | Access to stale secrets |
| **Mitigation** | `WHERE expires_at > now()` check in the read function. Additionally, a `pg_cron` job runs every 15 minutes to purge expired rows. |
| **Residual risk** | None |

### 8. Server Operator (Insider Threat)

| | |
|---|---|
| **Threat** | A server administrator or hosting provider attempts to read stored secrets |
| **Impact** | Would compromise user trust |
| **Mitigation** | Zero-knowledge architecture. The server processes only ciphertext. The encryption key exists only in the URL fragment, which is never logged, never transmitted, and never stored server-side. Even with full database and server access, an operator cannot decrypt any message. |
| **Residual risk** | None |

### 9. Malicious JavaScript Injection

| | |
|---|---|
| **Threat** | Compromised build pipeline or XSS attack injects malicious code that exfiltrates data before encryption |
| **Impact** | Full compromise of any secrets entered after injection |
| **Mitigation** | Source code published in this repository for audit. HTTPS with HSTS. No inline scripts. Content Security Policy headers. |
| **Residual risk** | Supply chain attacks remain a risk for all web applications. Publishing source code enables community verification. |

### 10. UUID Enumeration

| | |
|---|---|
| **Threat** | Attacker guesses message UUIDs to access ciphertext |
| **Impact** | Could obtain ciphertext (but not key) |
| **Mitigation** | UUIDv4 has 122 bits of randomness (~5.3 × 10³⁶ possible values). Guessing a valid UUID before expiry is computationally infeasible. Even if guessed, the ciphertext is useless without the key. |
| **Residual risk** | None |

---

## Trust Boundaries

```
┌─────────────────────────────────────────────────────────┐
│                   TRUSTED ZONE                          │
│                                                         │
│   Browser (Web Crypto API)                              │
│   ├── Key generation                                    │
│   ├── Encryption (AES-256-GCM)                          │
│   ├── Decryption                                        │
│   └── Key encoding (Base64url)                          │
│                                                         │
├─────────────────────────────────────────────────────────┤
│                  UNTRUSTED ZONE                         │
│                                                         │
│   Server (Supabase/PostgreSQL)                          │
│   ├── Stores ciphertext (cannot read)                   │
│   ├── Stores IV (useless alone)                         │
│   ├── Stores salt (useless alone)                       │
│   └── Deletes on read (atomic)                          │
│                                                         │
│   Network (HTTPS/TLS)                                   │
│   └── Transports ciphertext only (key in # fragment)    │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

## Conclusion

The security model of Secure Share is designed so that **even total server compromise** does not expose user secrets. The only attack vector that bypasses all mitigations is **link interception without passphrase protection** — which is inherent to any link-based sharing system and is mitigated by the optional passphrase feature.
