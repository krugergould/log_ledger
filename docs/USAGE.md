# Usage reference

All CLI commands print machine-readable JSON to stdout on success. Failures print one message to stderr and exit
non-zero. Unknown flags are errors. `clearstamp <command> --help` prints help for any command.

Run the CLI as `node bin/clearstamp.js` or, once installed, `clearstamp`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success (for `verify` / `verify-proof`: valid) |
| 1 | Error or bad usage (unreadable file, bad flag, server error, wrong passphrase) |
| 2 | Verification ran and the chain is **invalid**, or a proof is invalid or (with `--checkpoint`) **not anchored** |

## Environment variables

| Variable | Used by | Purpose |
| --- | --- | --- |
| `KRUGER_PASSPHRASE` | `keygen`, `append` | Keystore passphrase. If unset and stdin is a TTY, a no-echo prompt is used. Otherwise the command fails. |
| `KRUGER_ADMIN_TOKEN` | `serve`, `seal` | Admin token, 16+ characters. Read only from the environment, never from a flag, never printed. |
| `KRUGER_ALLOWED_ACTORS` | `serve` | Comma-separated 64-char lowercase hex actor ids; an alternative to (and merged with) `--allow`. |

Secrets are never accepted on the command line, to keep them out of shell history and process listings.

## Output files

Every command that writes a file (`keygen --out`, `append --out`, `proof --out`, `checkpoint --out`) creates it
exclusively and never follows a symlink. It refuses to overwrite an existing file unless you pass `--force`, and even
with `--force` it refuses a symlink or a non-regular file. Keystores are created with mode 0600, other outputs with 0644.

## Commands

### keygen

```
clearstamp keygen --out <keystore path> [--force]
```

Creates an Ed25519 key pair and writes the private key to an encrypted keystore (scrypt + AES-256-GCM, mode 0600).
Refuses to overwrite an existing file unless `--force`. Passphrase minimum 8 characters (asked twice on a TTY).
Prints `{"actor":"<64 hex chars>"}`: the public key, which is your actor id.

### append

```
clearstamp append --keystore <path> --type <string> --data <json|@file> [--ledger <id>]
              [--encrypt-key-file <path>] [--key-id <id>] [--out <file> [--force] | --server <url>]
```

Builds an entry `{id (random UUID), ledger, actor, ts (now), type, payload}`, signs it, and either writes it to `--out`,
POSTs it to `<server>/entries`, or (with neither) includes it in the stdout JSON. `--out` and `--server` are
mutually exclusive.

- `--ledger <64-hex id>` is the ledger id (the genesis block hash), signed into the entry so it is valid on one ledger
  only. With `--server` and no `--ledger` the CLI fetches it from `GET /checkpoint` (`ledger`); that trusts the server to
  say which ledger you are writing to, so pin `--ledger` when that matters. With `--out` (or stdout) and no `--ledger`
  the command fails with a clear error. Get the id from `clearstamp checkpoint`.
- `--data` is inline JSON, or `@path` to read JSON from a file.
- `--encrypt-key-file` encrypts the payload with AES-256-GCM (`encryptEntryPayload`). The file holds exactly 32 raw
  bytes or 64 hex characters; any other length is refused. The ciphertext is bound by AAD to `{ledger, id, actor, type,
  keyId}`. `--key-id` labels the key in the envelope (not secret, and visible to everyone). Rotate keys by changing the
  id, and never encrypt more than about 2^32 messages under one key (random 96-bit IVs). Without encryption the payload
  is `{"enc":false,"data":...}`.

Output: `{"id","ledger","actor","entryHash","encrypted", ...}` plus `out`, `server` (the server's response, including any
`anomaly` flags) or `entry`.

### serve

```
clearstamp serve --data-dir <dir> --port <n> [--host 127.0.0.1] (--allow <actorHex>... | --open-registration)
             [--auto-seal-ms <n>] [--pin <checkpoint.json>] [--trust-proxy] [--max-body-bytes <n>]
             [--rate-ip <n>] [--rate-actor <n>] [--rate-global <n>] [--skew-ms <n>] [--max-store-bytes <n>]
```

Runs the HTTP server (see the API below). Requires `KRUGER_ADMIN_TOKEN`.

- `--host` defaults to `127.0.0.1`. Use `0.0.0.0` only inside a container or behind a TLS proxy.
- `--port 0` picks a free port; the startup line reports the real one.
- `--allow` (repeatable) restricts accepted entries to those actors; values must be 64-char lowercase hex and an
  acceptable Ed25519 key (small-order keys are refused). `KRUGER_ALLOWED_ACTORS` (comma-separated) is merged in.
- **Secure by default:** the server refuses to start with no allowed actors unless you pass `--open-registration`, which
  prints a warning because anyone can then append and fill the disk (and flood the anomaly detector).
- `--auto-seal-ms` seals pending entries into a block on that interval.
- `--pin` refuses to start if the stored chain does not contain that checkpoint.
- `--trust-proxy` takes the client address from the forwarded header. Use it only behind a proxy you control that
  overwrites that header; without it, clients behind a proxy share the proxy's per-IP limit, and with it but without
  such a proxy, clients can spoof their address.
- `--max-body-bytes` request body cap (default 65536). `--rate-ip`, `--rate-actor`, `--rate-global` set the per-window
  request budgets per IP, per actor and for the whole server. `--skew-ms` is the allowed entry timestamp skew.
  `--max-store-bytes` makes writes fail with 507 once the data directory reaches that size.
- Refuses to start if the stored chain fails validation (fails closed: see SECURITY.md for recovery).

Prints one startup line, for example
`{"event":"listening","host":"127.0.0.1","port":8080,"url":"http://127.0.0.1:8080","dataDir":"./data","allowedActors":1,"openRegistration":false,"trustProxy":false,"autoSealMs":null,"pinned":false}`.
`SIGINT` and `SIGTERM` close the service cleanly and exit 0.

Data directory contents: `blocks.jsonl` (one sealed block per line, append-only, genesis first), `pending.wal`
(unsealed entries), `pending.rejected` (quarantined entries), `anomaly.json`, `lock`.

### seal

```
clearstamp seal --server <url>
```

Seals pending entries into a new block (admin). Prints `{"sealed":true,"index","hash","merkleRoot","entryCount"}` or
`{"sealed":false,"reason":"no pending entries"}`.

### verify

```
clearstamp verify --data-dir <dir> [--checkpoint <file>]
```

Offline. Loads `blocks.jsonl`, runs `Ledger.validate`, and with `--checkpoint` also `Ledger.verifyAgainstCheckpoint`
(which detects truncation and rewrites; a checkpoint carrying a different `ledger` id is rejected with
`CHECKPOINT_LEDGER`). Pinning a recent checkpoint and validating the chain is how older blocks are covered. Prints
`{"valid","blocks","head","checkpointChecked","errors":[{blockIndex,code,message}]}`.
Exit 0 valid, 2 invalid. Only sealed blocks are verified. Stop the server or copy the directory first for a
consistent view.

### proof

```
clearstamp proof --server <url> --id <entry id> [--out <file> [--force]]
```

Fetches the inclusion proof for a sealed entry:

```json
{ "entryHash": "<hex>", "sig": "<base64url>", "leafIndex": 0, "treeSize": 2,
  "proof": [{ "hash": "<hex>", "position": "right" }], "merkleRoot": "<hex>",
  "header": { "index": 1, "ts": "...", "prevHash": "<hex>", "entryCount": 2 }, "blockHash": "<hex>" }
```

`sig` is included because the Merkle leaf commits to `{entryHash, sig}`. A 404 means the entry is unknown or not yet sealed.

### verify-proof

```
clearstamp verify-proof --proof <file> [--checkpoint <file>]
```

Offline.

- **Without `--checkpoint`:** checks only internal consistency (the entry is committed to the proof's own block header).
  It prints `"anchored": false` with a note, and exits 0 if consistent. Anyone can fabricate a consistent proof, so this
  does not show the entry is in *your* ledger.
- **With `--checkpoint`:** calls `Ledger.verifyProofAgainstCheckpoint`. Exit 0 **only if the proof is valid and anchored**,
  meaning its block is exactly the checkpointed block (same index, same hash). Exit 2 otherwise, and the output says
  which: `valid: false` (malformed or inconsistent, for example a forged `merkleRoot`), or `valid: true, anchored: false`
  (a proof for another block).
- To cover an older block, pin a recent checkpoint and run `clearstamp verify --checkpoint` on the chain, or obtain a
  checkpoint of that block.

Prints `{"valid","anchored","blockIndex","blockHash","errors","note"?}`. The proof shows inclusion of an *entry hash*;
compare it with the hash of the entry you hold (`entryHash` in `append` output) to bind it to specific content.

### checkpoint

```
clearstamp checkpoint (--server <url> | --data-dir <dir>) [--out <file> [--force]]
```

Prints `{index, hash, ts, ledger}` for the head block, from a running server or computed offline from `blocks.jsonl`
(the chain must validate). `ledger` is the ledger id (genesis block hash), the value `append --ledger` needs. `--out`
also saves it. Publish this somewhere you do not control (see SECURITY.md).

### decrypt

```
clearstamp decrypt --entry <file> --key-file <path>
```

Offline. Requires a full signed entry (a bare payload envelope cannot be decrypted, because the ciphertext is bound to
its entry). It **requires a valid entry signature** and refuses otherwise, then decrypts the AES-256-GCM payload with the
AAD `{ledger, id, actor, type, keyId}` and prints the plaintext JSON. A wrong key, modified ciphertext, or a ciphertext
copied into a different entry (different id, actor, type or ledger) fails with `decryption failed`.

## Entry format

```json
{
  "id": "uuid",
  "ledger": "<64 hex: the ledger id = genesis block hash>",
  "actor": "<64 hex Ed25519 public key>",
  "ts": "2026-06-01T12:00:00.000Z",
  "type": "login",
  "payload": { "enc": false, "data": {} },
  "sig": "<unpadded base64url Ed25519 signature over entryHash>"
}
```

Exactly these fields; unknown fields are rejected. Encrypted payload:
`{"enc":true,"alg":"aes-256-gcm","keyId":"k1","iv":"...","tag":"...","ct":"..."}` (canonical base64url), authenticated
with AAD `{ledger, id, actor, type, keyId}`.
`entryHash = sha256Hex(canonical(entry without sig))`, where canonical JSON has sorted keys and no whitespace. The
Merkle leaf is `sha256Hex(canonical({entryHash, sig}))`. Obtain the `ledger` id from `GET /checkpoint`.

## HTTP API

JSON in, JSON out. Errors are `{"error":{"code","message"}}`. Admin endpoints need `Authorization: Bearer <token>`.
Responses carry `X-Content-Type-Options: nosniff` and a restrictive CSP.

| Method and path | Auth | Description |
| --- | --- | --- |
| `POST /entries` | none | Submit a signed entry (`Content-Type: application/json`). |
| `POST /seal` | admin | Seal pending entries into a block. |
| `GET /blocks?from=0&limit=20` | none | Page of block summaries (`limit` max 100). |
| `GET /blocks/:index` | none | One full block with its entries. |
| `GET /entries/:id/proof` | none | Inclusion proof for a sealed entry. |
| `GET /verify` | none | Validate the full in-memory chain. |
| `GET /checkpoint` | none | Head `{index, hash, ts, ledger}`; `ledger` is the id to sign into entries. |
| `GET /anomalies?limit=100` | admin | Recent anomaly records (`limit` max 1000). |
| `GET /health` | none | `{"status":"ok"}`, or 503 `{"status":"degraded"}` after a storage failure. |

### POST /entries

`201 {"id","entryHash"}`, plus `"anomaly":{"score","flags"}` if the detector flagged it. The entry is durable in the
write-ahead log before this response; it is covered by a block and proofs only after sealing.

| Status | Code | Meaning |
| --- | --- | --- |
| 400 | `invalid_json`, `invalid_entry`, `invalid_signature`, `invalid_timestamp`, `timestamp_skew` | Malformed or rejected entry (including a missing or wrong `ledger` id, unknown fields, limit violations) |
| 403 | `actor_not_allowed` | Actor not on the allowlist |
| 409 | `duplicate_id` | Entry id already used |
| 413 | `payload_too_large` | Body over the cap (default 65536 bytes, `--max-body-bytes`) |
| 415 | `unsupported_media_type` | Wrong content type |
| 429 | `rate_limited` | A per-IP, per-actor or global budget was exceeded in the window; see `Retry-After`. Behind a proxy all clients share the proxy's IP unless `--trust-proxy` |
| 503 | `storage_failure` | Persistence failed; writes are disabled until restart |
| 507 | storage full | The data directory reached `--max-store-bytes`; writes are refused until space is freed |

### POST /seal

`200 {"index","hash","merkleRoot","entryCount"}`, or `204` with no body if nothing is pending. `401` for a wrong token
(repeated failures from one IP are rate limited with `429`).

### GET /entries/:id/proof

`200` with the proof shape shown under `proof` above (`entryHash`, `sig`, `leafIndex`, `treeSize`, `proof`, `merkleRoot`,
`header`, `blockHash`), or `404`. Check it with `Ledger.verifyProofAgainstCheckpoint`; without a pinned checkpoint of that
block it is not anchored.

```sh
curl -s -X POST http://127.0.0.1:8080/seal -H "Authorization: Bearer $KRUGER_ADMIN_TOKEN"
curl -s http://127.0.0.1:8080/checkpoint
```

## Library API

```js
const { Ledger } = require('./src/ledger');
const { generateKeyPair, signEntry, verifyEntry, encryptEntryPayload, decryptEntryPayload,
        saveKeystore, loadKeystore } = require('./src/crypto');
```

- `new Ledger({ blocks?, clock?, skewMs?, genesisTs? })`, `ledger.id`, `append(entry)`, `seal(now?)`, `checkpoint()`,
  `proof(id)`
- `Ledger.validate(blocks)`, `Ledger.verifyAgainstCheckpoint(blocks, checkpoint)`, `Ledger.verifyProof(proof)`
  (internal consistency only) and `Ledger.verifyProofAgainstCheckpoint(proof, checkpoint)` -> `{ valid, anchored, errors }`
- `encryptEntryPayload(entry, key32, keyId)` / `decryptEntryPayload(entry, key32)` (AAD-bound; use these rather than
  `encryptPayload`/`decryptPayload` for ledger entries), `isAcceptableActor(hex)`
- `openService({ dataDir, config })` from `src/service.js` wires ledger, file store, detector and HTTP server.
  `config`: `adminToken`, `allowedActors`, `maxBodyBytes`, `rateLimit {windowMs, perIp, perActor, global, verify}`,
  `trustProxy`, `skewMs`, `maxStoreBytes`, `autoSealMs`, `pinnedCheckpoint`.

A runnable walkthrough is in `examples/quickstart.js`.
