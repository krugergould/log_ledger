# Clearstamp

> Renamed from kruger-chain (and the working name Tallyseal). The npm package is `clearstamp`; the old `kruger` command
> still works as an alias, and evidence packs made under the old name still verify.

A tamper-evident audit ledger. Entries are signed by their author with Ed25519, grouped into blocks whose
Merkle roots are hash-chained with SHA-256, and optionally encrypted with AES-256-GCM. Anyone who holds a
checkpoint (the head block hash) obtained from a source they trust can later detect that history was edited, deleted,
reordered or truncated, and can check that a single entry is included in a block without seeing the rest (an inclusion
proof is only anchored when it is checked against a checkpoint of that exact block, see below). It ships as a library,
a CLI (`clearstamp`) and a small HTTP server. Zero dependencies, Node 20 or newer (CI covers 20 and 22), nothing but `node:crypto`.

## Honest scope

- It is **not a cryptocurrency**. There is no coin, no token, no mining, no consensus network.
- It is a **single-operator** audit ledger. One server owns the chain. Tamper *evidence* comes from signatures,
  hash chaining and checkpoints you publish somewhere the operator does not control. It does not make a dishonest
  operator impossible, it makes them detectable (see [SECURITY.md](SECURITY.md)).
- It is young software and has not had an independent security audit.

## 60-second quickstart

```sh
# 1. create an author key (encrypted keystore); prints the actor id (public key)
export KRUGER_PASSPHRASE='use a long passphrase'      # or omit it and be prompted
node bin/clearstamp.js keygen --out alice.keystore        # -> {"actor":"<actorHex>"}

# 2. run a server. The admin token comes from the environment only (16+ chars). The server refuses to start without
#    an allowlist: name the actors that may append (--allow, repeatable, or KRUGER_ALLOWED_ACTORS=hex1,hex2).
export KRUGER_ADMIN_TOKEN="$(node -e "console.log(require('crypto').randomBytes(24).toString('hex'))")"
node bin/clearstamp.js serve --data-dir ./data --port 8080 --allow <actorHex> &

# 3. append a signed entry. The ledger id (genesis block hash) is fetched from GET /checkpoint and signed into the
#    entry; pass --ledger <id> to pin an id you already trust. The output includes the entry id.
node bin/clearstamp.js append --keystore alice.keystore --type login \
  --data '{"user":"bob"}' --server http://127.0.0.1:8080

# 4. seal pending entries into a block, then fetch an inclusion proof
node bin/clearstamp.js seal --server http://127.0.0.1:8080
node bin/clearstamp.js proof --server http://127.0.0.1:8080 --id <entry id> --out proof.json

# 5. save a checkpoint (publish it somewhere you do not control) and verify offline
node bin/clearstamp.js checkpoint --server http://127.0.0.1:8080 --out checkpoint.json
node bin/clearstamp.js verify-proof --proof proof.json --checkpoint checkpoint.json   # exit 0 only if valid AND anchored
node bin/clearstamp.js verify --data-dir ./data --checkpoint checkpoint.json   # after stopping the server
```

Output files are never overwritten (and symlinks are never followed) unless you pass `--force`.

### What a proof does and does not show

- `verify-proof` **without** `--checkpoint` only shows the entry is committed to the proof's own block header. Anyone can
  fabricate a self-consistent proof, so the output says `"anchored": false`.
- A proof is **anchored** only against a checkpoint of that **exact block** (same index and hash).
- To cover older blocks, pin a recent checkpoint and validate the chain from the data directory
  (`clearstamp verify --checkpoint`): the hash chain then ties every older block to it.

No server needed? Run `node examples/quickstart.js` for the same flow using the library in-process.
Full reference: [docs/USAGE.md](docs/USAGE.md).

## How encryption works

Payloads can be encrypted before they are signed and stored, using **AES-256-GCM** from `node:crypto`.

- **What it protects:** confidentiality and integrity of the payload `data` from the server and from anyone who lacks
  the key. GCM authenticates it, so a modified ciphertext fails to decrypt.
- **What it does not protect:** metadata. `actor`, `type`, `ts`, `id`, `ledger`, `keyId`, the payload **size** and any
  anomaly flags are visible to the server and to every reader. Do not put secrets in `type`.
- **Bound to its entry:** the ciphertext is authenticated with AAD `{ledger, id, actor, type, keyId}`, so it cannot be
  copied into another entry (different id, actor, type or ledger) and still decrypt. The CLI uses this for both
  `append --encrypt-key-file` and `decrypt`.
- **Key usage limit:** nonces are random 96-bit values, so do not encrypt more than about 2^32 (roughly 4 billion)
  messages under one key. Rotate to a new key and a new `--key-id` well before that.
- **Who holds keys:** you do. The server never receives or stores encryption keys; it stores and serves the
  ciphertext exactly as submitted. Encryption happens in the client (`clearstamp append --encrypt-key-file`), and keys are
  only read from a file, never from a command-line argument. Use `--key-id` to label which key was used so you can
  rotate. Authors sign with Ed25519 keys kept in a passphrase-protected keystore (scrypt + AES-256-GCM).
- Because entries are signed over the *ciphertext*, you can verify integrity and inclusion of an encrypted entry
  without being able to read it. Only key holders can run `clearstamp decrypt`, which first requires a valid entry signature.

## Ledger identity and replay

Each signed entry contains the `ledger` id, which is the hash of the ledger's genesis block, so a signature is valid on
one ledger only and cannot be replayed into another. You must obtain the id from the server (`GET /checkpoint` returns
`ledger`; `clearstamp append --server` does this for you) or from a source you trust, and pin it (`--ledger`). The id has no
secret entropy: it is derived from the genesis block, which covers the genesis timestamp, so two ledgers created with the
same genesis timestamp share an id. Give each ledger a distinct genesis timestamp.

## What "AI" is used for

Statistical anomaly detection only, and it is advisory. `src/anomaly.js` keeps online statistics per actor
(inter-arrival time, payload size, burst rate, never-seen actors and entry types, unusual hours) and flags entries that
look unusual. Flags are returned to the submitter and listed at `GET /anomalies` for the admin. They never block or
alter an entry.

- It is **not a security control**. A patient attacker who stays within an actor's baseline, or who shifts the baseline
  slowly, will not be flagged.
- With no allowlist, an attacker can flood the detector with fresh actor ids, which disrupts its per-actor statistics.
  Use an allowlist.
- Flags reveal activity patterns, and they are metadata visible to the admin.

**No encryption, hashing, signing or key handling is performed by AI.** All cryptography uses vetted
`node:crypto` primitives (SHA-256, Ed25519, AES-256-GCM, scrypt). The detector is a small statistical model that
runs locally; it calls no external service and never sees keys or the plaintext of encrypted payloads.

## Architecture

```text
   author (CLI / library)                           operator host
  +-----------------------+                 +------------------------------------+
  | keystore (Ed25519,    |   signed entry  |  server.js  HTTP API (node:http)   |
  |  scrypt+AES-GCM)      | --------------> |   body cap, rate limits, allowlist |
  | optional AES-256-GCM  |  POST /entries  |        |                 |         |
  |  payload encryption   |                 |        v                 v         |
  +-----------------------+                 |  ledger.js          anomaly.js     |
                                            |  verify sig, dup id, (flags only,  |
   anyone with a checkpoint                 |  ts skew, seal       never blocks) |
  +-----------------------+                 |        |                           |
  | clearstamp verify         |   GET /proof    |        v                           |
  | clearstamp verify-proof   | <-------------- |  store.js  blocks.jsonl (append-   |
  | (offline, no server)  |  GET /checkpoint|            only) + pending.wal    |
  +-----------------------+                 +------------------------------------+
        ^                                                   |
        |  head hash published externally (git tag, timestamping service, public chain)
        +---------------------------------------------------+

  block N-1 --hash--> block N: { index, ts, prevHash, merkleRoot, entries[], hash }
  merkleRoot = Merkle tree over sha256(canonical({entryHash, sig})) leaves
```

## Use cases

- **Audit logs:** administrative actions, access to sensitive records, configuration changes.
- **Compliance evidence:** hand an auditor a block range plus a checkpoint they can verify offline.
- **Provenance:** record who produced or approved an artifact and when, with per-entry inclusion proofs.
- **Credential issuance logs:** log issuance and revocation of certificates or API keys (encrypt the details,
  keep serial numbers and timestamps verifiable).

## AI agents

Record each action an AI agent takes (model calls, tool calls and results, policy decisions, human approvals) as signed
entries, keep prompts and outputs off the ledger as keyed commitments, and export an evidence pack an auditor can verify
offline: `clearstamp agent-pack` and `clearstamp verify-pack`. See [docs/AGENTS.md](docs/AGENTS.md) and run
`node examples/agent-demo.js`.

Adapters for the Vercel AI SDK, the OpenAI Agents SDK and MCP clients are in `src/adapters.js` (no extra
dependencies); see the "Framework adapters" section of docs/AGENTS.md.

## Trusted timestamps

A checkpoint you keep yourself shows the chain was not rewritten after you saved it, but not *when* you saved it. An RFC 3161
timestamp adds that: an independent Time-Stamping Authority (TSA) signs a statement that a checkpoint existed at a given time.

```sh
clearstamp checkpoint --data-dir ./data --out checkpoint.json
clearstamp timestamp --checkpoint checkpoint.json --out checkpoint.tsr            # default TSA: https://freetsa.org/tsr
clearstamp verify-timestamp --checkpoint checkpoint.json --tsr checkpoint.tsr --ca tsa-ca.pem   # exit 0 valid, 2 invalid
```

- **What is sent:** only `SHA-256(canonical JSON of {ledger, index, hash})` and a random nonce. Nothing else leaves your host.
  Pick another TSA with `--tsa <url>`.
- **What it proves:** the checkpoint existed no later than `genTime`, according to a TSA whose signature you checked.
  A chain that validates against that checkpoint (`clearstamp verify --checkpoint`) ties every older block to the same time. `verify-timestamp` checks the imprint, the signed attributes, the TSA
  signature (RSA, RSA-PSS, ECDSA or Ed25519), that the certificate is for timestamping and was valid at `genTime`, and,
  with `--ca`, that it chains to the TSA CA certificate you give it.
- **Without `--ca` the chain is not checked.** The output then says `"chainTrusted": false` with a `TS_UNTRUSTED_CHAIN`
  warning, and the command exits 2 unless you pass `--allow-untrusted-chain`, because a token signed by any self-made
  certificate would pass the other checks. Get the TSA's CA certificate from the TSA itself, or cross-check with
  `openssl ts -verify -digest <hex> -in checkpoint.tsr -CAfile tsa-ca.pem`.
- **What it does not prove:** that the entries are true, complete or were written at the time their `ts` says, or anything
  about blocks after the checkpoint. It is only as trustworthy as the TSA and its keys. Revocation (CRL/OCSP) is not checked.
- **EU qualified timestamps** (eIDAS) need a qualified TSA listed on an EU trusted list; a free TSA does not give one.
  A timestamp is evidence, and it does not on its own make anyone compliant with anything.

Library: `require('clearstamp/src/timestamp')` exports `checkpointDigest`, `buildTimestampRequest`, `requestTimestamp`,
`parseTimestampResponse` and `verifyTimestamp`.

## Library

```js
const { Ledger } = require('clearstamp');           // src/ledger.js
const { generateKeyPair, signEntry } = require('clearstamp/src/crypto');
const { AgentRecorder, buildEvidencePack, verifyEvidencePack } = require('clearstamp/src/agent');
```

See [examples/quickstart.js](examples/quickstart.js).

## Limitations

- A single operator can rewrite the whole chain if no checkpoint was published before they did so. Publish
  checkpoints regularly to somewhere independent.
- Tail truncation is only detectable against a pinned checkpoint; `clearstamp verify` alone cannot see it.
- Inclusion proofs are anchored only by a checkpoint of their exact block; see "What a proof does and does not show".
- **Open registration is dangerous.** With no allowlist, anyone with a fresh key can append and fill the disk, and can
  flood the anomaly detector. `clearstamp serve` therefore refuses to start without `--allow` / `KRUGER_ALLOWED_ACTORS`
  unless you pass `--open-registration`. `--max-store-bytes` caps disk use (writes then fail with 507).
- **Fails closed.** On startup the server validates the whole stored chain and refuses to run if `blocks.jsonl` is
  corrupt. That needs manual repair or a restore from backup; see [SECURITY.md](SECURITY.md#recovering-from-a-corrupt-chain).
- Timestamps are claimed by authors and only checked against the server clock within a skew window (default
  5 minutes, `--skew-ms`). They are not trusted time. For trusted time, timestamp checkpoints (see "Trusted timestamps").
- Entries are append-only and permanent. There is no delete, so do not store data you may be required to erase
  (store it encrypted and destroy the key, or keep it off-ledger and store only its hash).
- The server speaks plain HTTP and has no TLS: run it on loopback or behind a TLS reverse proxy.
- **Rate limiting uses the socket address.** Behind a proxy every client shares the proxy's address and one limit,
  unless you pass `--trust-proxy`. Only use `--trust-proxy` when a proxy you control sets the forwarded client address
  and clients cannot reach the server directly; otherwise a client can spoof its address and dodge per-IP limits.
  Per-actor and global limits (`--rate-actor`, `--rate-global`) do not depend on the address.
- One writer process per data directory (it holds a lock). No replication or clustering.
- The whole chain is held in memory; this suits audit-log volumes, not high-throughput data.
- Lost author private keys cannot be recovered. A compromised host can read anything that host can read.
- No independent security audit yet.

## Development

```sh
npm test          # node --test, no dependencies to install
```

Design notes: [docs/DESIGN.md](docs/DESIGN.md). Threat model and reporting: [SECURITY.md](SECURITY.md).
Docker: see the [Dockerfile](Dockerfile); provide `KRUGER_ADMIN_TOKEN` and `KRUGER_ALLOWED_ACTORS` at run time, never at build
time, and pin the base image by digest in production. The image runs under `tini` as PID 1.
License: ISC, see [LICENSE](LICENSE).
