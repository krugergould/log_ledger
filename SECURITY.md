# Security

## What the ledger guarantees

Given a checkpoint (block index and head hash) obtained from a source you trust, `clearstamp verify --checkpoint`
detects the attacks below, and `clearstamp verify-proof --checkpoint` anchors a single inclusion proof to the checkpointed
block. Read the next section before relying on proofs.

| Attack | How it is detected |
| --- | --- |
| Editing an entry or its payload | Entry signature fails, entry hash no longer matches the block Merkle root |
| Editing an entry and re-signing it with a stolen key | The block hash changes, so the next block's `prevHash` and every later hash break, and the pinned checkpoint no longer matches |
| Deleting, inserting or reordering blocks or entries | Index, `prevHash`, Merkle root or block hash mismatch |
| Forged entries | Ed25519 signature verification against the `actor` public key fails |
| Replayed entries | Duplicate entry `id` is rejected on append and flagged by validation; timestamp must be within the skew window |
| Cross-ledger replay (an entry signed for ledger A submitted to ledger B) | Every signed entry contains the `ledger` id, so the signature verifies on one ledger only (see "Ledger identity") |
| Moving an encrypted payload to another entry | The ciphertext is authenticated with AAD `{ledger, id, actor, type, keyId}`; decryption fails in a different entry |
| Chain truncation (dropping the newest blocks) | Only with a pinned checkpoint: the chain is shorter than the checkpoint index (`CHECKPOINT_TRUNCATED`) |
| Rewriting history from some point on | Only with a pinned checkpoint at or after that point (`CHECKPOINT_MISMATCH`) |

### What a proof shows (and what it does not)

- `Ledger.verifyProof` / `clearstamp verify-proof` **without** a checkpoint proves only internal consistency: the entry is
  committed to the Merkle root in the proof's own block header. Anyone can fabricate such a proof for a block that never
  existed, so it carries no trust by itself (the CLI prints `"anchored": false`).
- A proof is **anchored** only by a checkpoint of that exact block (same index and hash):
  `verifyProofAgainstCheckpoint` / `clearstamp verify-proof --checkpoint` returns exit 0 only when the proof is valid and
  anchored, and exit 2 otherwise.
- To cover older blocks, pin a recent checkpoint and validate the chain (`clearstamp verify --checkpoint`): the hash chain
  binds every older block to that checkpoint, so a proof whose block hash appears in the validated chain is anchored.

### Ledger identity

The ledger id is the hash of the genesis block. It is signed into every entry, which stops cross-ledger replay. You must
obtain it from the server (`GET /checkpoint` returns `ledger`) or another trusted source and pin it; a client that
accepts whatever id a malicious server hands it can be steered into signing for the wrong ledger. The id has no secret
entropy: it is derived from the genesis block, which covers a timestamp, so two ledgers created with the same genesis
timestamp share an id and can replay entries to each other. Give each ledger a distinct genesis timestamp.

### Fails closed, and recovering from a corrupt chain

On startup the server validates the entire stored chain (and the pinned checkpoint, if given) and refuses to run if
anything is wrong. "Fails closed" means exactly that: it does not repair or skip anything. A corrupt `blocks.jsonl` needs
manual repair or a restore from backup. Pending entries are written to a write-ahead log and fsynced before they are
acknowledged.

#### Recovering from a corrupt chain

1. Stop the server and keep a copy of the whole data directory as evidence. Do not edit the original.
2. Run `clearstamp verify --data-dir <copy>` to see which block and error code is the first failure.
3. Restore `blocks.jsonl` from the most recent backup. Check it with `clearstamp verify --data-dir <restored> --checkpoint <your latest published checkpoint>`.
   A restore older than your checkpoint fails with `CHECKPOINT_TRUNCATED`; use a newer backup.
4. Only if no good backup exists and the damage is limited to a torn final line (crash during write), an operator may
   truncate `blocks.jsonl` after the last good block. That loses every later block, and any pinned checkpoint at or past
   them will reject the result, so treat it as an incident and record it.
5. Keep `pending.wal` and `pending.rejected`: valid pending entries are replayed on start, and refused ones are
   quarantined, not dropped. Remove a stale `lock` file only after confirming no server process is running.
6. Start the server with `--pin <checkpoint.json>` so it will not run on a history that contradicts your checkpoint.

## What it does not guarantee (threat model)

- **A trusted operator rewriting everything before any checkpoint exists.** The operator holds the files. If
  they rebuild the entire chain from scratch (with valid signatures only if they hold the author keys, or by
  dropping entries that no longer verify) before you pinned any checkpoint, nothing local can expose it.
  Mitigation: publish checkpoints early and often to somewhere the operator does not control.
- **Loss or theft of an author's private key.** A thief can sign valid new entries as that author. Lost keys cannot
  be recovered. Mitigation: encrypted keystores, strong passphrases, per-service keys, an allowlist
  (`--allow`) so only known actors are accepted, and rotation (see below).
- **Compromise of the host.** An attacker who controls the server process can read the admin token, stop or
  delay sealing, withhold entries, and read any key the host holds. They still cannot forge author signatures or
  silently alter sealed history that is anchored in a published checkpoint.
- **Denial of service and availability.** Rate limits, a body-size cap and `--max-store-bytes` exist, but this is not
  hardened against determined floods. Put it behind a reverse proxy. With **no allowlist, anyone can fill the disk** by
  appending entries under fresh keys, which is why `clearstamp serve` refuses to start without `--allow` /
  `KRUGER_ALLOWED_ACTORS` unless you pass `--open-registration` explicitly.
- **Rate limiting behind proxies.** Per-IP limits use the socket address. Behind a reverse proxy all clients share the
  proxy's address and one budget. `--trust-proxy` makes the server use the forwarded client address instead; enable it
  only when a proxy you control overwrites that header and clients cannot reach the server directly, or clients can
  spoof their address and evade per-IP limits. Per-actor and global limits do not depend on the address.
- **Trusted time.** Timestamps are author claims within a skew window, not proof of when something happened.
- **Confidentiality of metadata.** Encrypted payloads hide content from the server and from readers who lack the key,
  but `id`, `ledger`, `actor`, `ts`, `type`, the `keyId`, the payload size and anomaly flags are visible. Only the payload
  data can be encrypted.
- **AES-GCM key usage.** IVs are random 96-bit values, so a single key must not encrypt more than about 2^32 messages
  (a repeated IV under one key breaks GCM). Rotate keys, labelling them with `keyId`, well before that.
- **Unsealed entries.** An entry is committed to the chain only when it is sealed into a block. Until then it is
  durable (in `pending.wal`) but not covered by any checkpoint or proof. Use `--auto-seal-ms` or seal on a schedule.

Cryptographic primitives are vetted ones from `node:crypto` only: SHA-256, Ed25519, AES-256-GCM, scrypt.
Secret comparisons are constant-time. Keys, passphrases and the plaintext of encrypted payloads are never logged.
Anomaly detection is statistical and advisory; it is not a security control and no cryptography is done by it. It can be
evaded by a patient attacker who stays within an actor's baseline (or drifts it slowly), and with no allowlist it can be
disrupted by flooding it with fresh actor ids.

## Key management guidance

- **Author keys:** one key per service or person. Keep keystore files out of version control and backups that are
  more widely readable than the key should be (keystores are created with mode 0600, never through a symlink, and are
  not overwritten without `--force`). Use a long random passphrase from
  a secret manager via `KRUGER_PASSPHRASE`, not a value typed into shell history; the CLI has no flag for it.
- **Rotation:** generate a new keystore, add the new actor id to the server's `--allow` list, switch the author over,
  then remove the old id. Old entries stay valid because they are verified against the public key in the entry.
  Record the rotation itself as a signed entry from the old key.
- **Payload encryption keys:** 32 random bytes (for example `openssl rand -hex 32 > data.key`, mode 0600), held by
  the people who must read payloads, never by the ledger server. Label them with `--key-id` (it is bound into the
  ciphertext's AAD). Do not exceed about 2^32 messages per key. To rotate, start using a new key id; old entries remain readable with the old key, so retire a key only when you accept losing access, or
  re-encrypt into new entries. Destroying a key is the only way to "erase" an encrypted payload.
- **Allowed actors:** supply them with `--allow` or `KRUGER_ALLOWED_ACTORS` (comma-separated 64-char lowercase hex).
  Small-order and non-canonical Ed25519 keys are refused.
- **Admin token:** at least 16 random characters, supplied through `KRUGER_ADMIN_TOKEN` (environment or an
  orchestrator secret). It is never accepted as a flag and never printed. Rotate by restarting with a new value.
  It authorizes sealing and reading anomalies only; it cannot create entries or alter the chain.
- **Transport:** terminate TLS in front of the server. The CLI sends the admin token as a bearer header and warns
  if you use plain http to a non-loopback host.

## Checkpoint anchoring guidance

A checkpoint is `{ index, hash, ts }`. It is only worth something if kept where the operator cannot change it. Options,
from simple to strong:

1. **Signed git tag, daily:** `clearstamp checkpoint --server $URL --out cp.json`, commit it to a repository the operator
   cannot force-push to, and `git tag -s checkpoint-$(date -u +%F) -m "$(cat cp.json)"`. Push the tag.
2. **Public timestamping service** such as OpenTimestamps: stamp the file `cp.json` (or just the `hash`). You get an
   independently verifiable "existed no later than" proof.
3. **Public chain or transparency log:** publish the `hash` in a transaction or log entry.
4. **Out-of-band copies:** email it to auditors, print it in a report, post it to a channel the operator cannot edit.

A checkpoint from `GET /checkpoint` also carries the `ledger` id; `clearstamp verify` rejects a checkpoint of a different ledger.
Verify against the **latest** checkpoint you hold, offline, with `clearstamp verify --data-dir <copy> --checkpoint cp.json`
(or run the server with `--pin cp.json` so it refuses to start on a history that contradicts it). Anchor at least as
often as the amount of history you are unwilling to lose silently. Keep several, older ones as well: any single
checkpoint covers everything up to its block through the hash chain, but an inclusion proof is anchored directly only
for the checkpointed block itself.

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub private vulnerability reporting: go to the
repository's **Security** tab and choose **Report a vulnerability**. Include the affected version, a description,
reproduction steps and impact. You will get an acknowledgement, and fixes are coordinated with you before disclosure.

## Known limitations

- No independent security audit has been performed.
- Single operator, single process per data directory; no replication, no consensus.
- The full chain is held in memory and validated in full on start.
- No TLS in the server itself; per-IP rate limiting uses the socket address (shared behind a proxy unless `--trust-proxy`).
- The anomaly detector is statistical and advisory only; a patient attacker within baseline evades it.
- The ledger id derives from the genesis block (and its timestamp); it has no secret entropy.
- Entries cannot be deleted. Plan for retention and privacy requirements before writing personal data.
- Clock skew checks rely on the server's clock being right.
- The scrypt parameters in a keystore are stored in the keystore file; use a strong passphrase regardless.
