# PROTOCOLS.md — Deception Protocol Design Reference
# Author: 4f4d

This document explains the design rationale, activation conditions, and
internal mechanics of each MIRAGE deception protocol.

---

## Overview

Traditional honeypots are passive — they log and alert. MIRAGE protocols are
active — they engage the attacker, consume their time, misdirect their efforts,
and generate richer threat intelligence in the process.

Each protocol targets a different attacker goal:

| Protocol   | Attacker goal it counters          | Mechanism                      |
|------------|------------------------------------|--------------------------------|
| Dormammu   | Shell access and lateral movement  | Infinite loop trap, time drain |
| Mirage     | Service exploitation               | Fake services with fake data   |
| Hydra      | Network reconnaissance + pivoting  | Ghost internal network         |
| Canary     | Credential harvest                 | Tokens that fire on use        |

---

## Dormammu Protocol

### Design intent

Named after the Marvel villain who traps Doctor Strange in a time loop.
An attacker who gets SSH access believes they are on a real server. They are
in a completely fake environment that offers no real value but costs them time.

### Why time dilation?

Attackers using automated post-exploitation frameworks (Metasploit, Empire,
custom scripts) expect fast responses. Gradually slowing responses has several
effects:

1. Automated tools may time out, causing the attacker to think the server is
   under load and investigate manually — generating more log data.
2. Manual attackers become uncertain whether commands are working.
3. The honeypot wastes attacker CPU/bandwidth during a slow session.
4. A live demo of the slowdown is visually compelling for judges.

### Why does rm silently succeed?

If rm returned an error, the attacker would know something is wrong. Silently
ignoring the command is more convincing — the attacker thinks the file was
deleted, then is confused when it appears again on the next ls.

### Canary drops in Dormammu

When login.success triggers Dormammu, three canary tokens are immediately
placed in the virtual filesystem at realistic paths. The attacker will find
them when exploring — that's the intent. If they ever use those credentials
outside the honeypot, we get attribution.

The tokens are seeded from the session_id so they are:
- Unique per session (two attackers get different fake AWS keys)
- Deterministic (the same session always produces the same tokens, for testing)

---

## Mirage Protocol

### Design intent

Named for an optical illusion — services that look real but lead nowhere.

OpenCanary handles the protocol-level handshakes (MySQL auth, Redis RESP, HTTP).
The Mirage protocol extensions add realistic fake data and per-service logging.

### Why fake a MySQL server?

Many attackers who find an open 3306 will connect and run:
```
SHOW DATABASES;
USE production_db;
SHOW TABLES;
SELECT * FROM users LIMIT 10;
```

A real MySQL would require credentials. Our fake MySQL accepts any password,
returns plausible schema data, and logs every query. The attacker thinks they
have database access and starts extracting what appears to be real user data.

### Fake HTTP admin panel (wp-admin)

WordPress is the most widely deployed CMS. Attackers routinely probe for
`/wp-admin`. Our fake panel:
1. Returns a real-looking login page (serves actual WordPress HTML structure)
2. Logs every username/password combination entered
3. After 2 failed attempts, "succeeds" and shows a fake dashboard
4. The fake dashboard has no real functionality but keeps the attacker engaged

This pattern — fail twice then succeed — mimics the behaviour of a real system
where the attacker correctly guesses the password on the third try, making
them more confident they're on a real target.

---

## Hydra Protocol

### Design intent

Named for the many-headed mythological serpent — every head the attacker
cuts off grows back as two more. Every IP they scan reveals more fake targets.

### Activation threshold

Hydra is not activated on first contact. It activates when:
- An attacker has been in a Dormammu session for more than 5 minutes, OR
- Their threat score exceeds 7.0 (indicating sophisticated attacker)

This avoids wasting complexity on script kiddies who will leave quickly.

### Ghost network consistency

The fake 10.0.1.0/24 network is static and deterministic. If an attacker
runs nmap twice, they see the same hosts. This is essential for credibility —
a real network does not change between scans.

The ghost hosts are chosen to resemble a real mid-size engineering organisation:
gateway, primary and replica databases, cache, CI/CD (Jenkins), source control
(GitLab), Kubernetes cluster, monitoring, mail, VPN, and backup. This is a
believable internal network for a 50–200 person company.

### Why not respond to actual connection attempts?

Hydra only intercepts commands inside the Dormammu shell — it generates fake
text output. It does not actually listen on 10.0.1.x IPs. This keeps the
implementation simple and avoids accidentally creating real network services
that could be misused.

---

## Canary Protocol

### Design intent

A "canary in a coal mine" — placed specifically to detect danger. If the
canary dies (token is used), you know the attacker left the honeypot with
your fake credentials.

### Token types and why each was chosen

**AWS credentials** — The most commonly stolen and tested credential type.
Attackers routinely test found AWS keys against the AWS API. Any test attempt
would hit AWS's auth endpoints which we can monitor.

**Database password** — Found in `.env` and `config.php` files, which attackers
specifically look for. Even if they don't use it immediately, harvested DB
passwords often appear in credential dumps months later.

**SSH private key** — Attackers who find a private key in `/root/.ssh/` will
attempt to use it to access other servers. A canary SSH key embedded with a
recognisable pattern lets us identify reuse.

### Token ID embedding

The token ID is embedded within the credential value itself:
```
aws_access_key_id = AKIAHONEYPOT{TOKEN_ID_HEX}FAKE
```

This means: even if we only see the credential being used somewhere, we can
extract the session ID from the key value and trace back to the specific
attacker session that stole it.

### Real-world integration (production)

For a production deployment, integrate with canarytokens.org:
- They host webhook-backed AWS key tokens
- Any authentication attempt with those keys fires a callback to your endpoint
- No polling required — instant notification

For the hackathon demo, we simulate this by having the test attacker
"use" a found credential and watching the alert fire.
