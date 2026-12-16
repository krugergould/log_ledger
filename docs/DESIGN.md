# clearstamp design: tamper-evident audit ledger

Goal: a real, usable append-only audit ledger. Anyone holding a checkpoint (head hash) can detect
any later edit, deletion or reordering of history. Entries are signed by their author, payloads can
be encrypted at rest, and unusual activity is flagged by an anomaly detector.

Non-goals: no coin, no token, no public consensus network. Single operator, optional external anchoring
of the head hash (publish it somewhere you do not control, e.g. a git tag, a transparency page, a public chain).

## Security principles
- Use only vetted primitives from Node's `node:crypto`: SHA-256, Ed25519, AES-256-GCM, scrypt. Never invent crypto.
- "AI" is used only for anomaly detection. It never touches keys, hashing, signing or encryption.
- Zero runtime dependencies. Node >= 20. Tests use `node:test` and `node:assert`.
- Fail closed: if the stored chain does not validate on load, refuse to start.
- Constant-time comparison for secrets. Never log keys, passphrases, or plaintext of encrypted payloads.

## Data model (all hashing over canonical JSON: keys sorted, no whitespace, UTF-8, nesting depth <= 64)
Ledger identity: ledger id = hash of the genesis block (64 hex). Genesis is deterministic given its ts (a fresh ledger takes it
from its clock, or `genesisTs`), so the id of a stored chain is stable. Clients MUST obtain the id from the server
(GET /checkpoint exposes it as `ledger`) BEFORE signing, and must pin it. Residual: the id has no secret entropy, two ledgers
created with the same genesis ts share an id; give each ledger a distinct genesisTs.
Entry (exactly these fields, no others; unknown fields are rejected):
  { id: uuid, ledger: <ledger id, REQUIRED>, actor: <hex Ed25519 public key, 64 chars>, ts: <strict UTC>, type: string,
    payload: { enc: false, data: <json> } | { enc: true, alg: "aes-256-gcm", keyId: string|null, iv, tag, ct } (canonical base64url),
    sig: <canonical unpadded base64url, exactly 64 bytes> }
  entryHash = sha256Hex(canonical(entry without `sig`))   (covers `ledger`, so a signature is valid on one ledger only)
  sig       = Ed25519 over the raw 32 bytes of entryHash
  Timestamps (entry and block): strict `YYYY-MM-DDTHH:mm:ss(.fff)?Z`, must round-trip through Date (2026-02-31 is rejected).
  actor: canonical (y < p) and not one of the 8 small-order points or their non-canonical encodings (SMALL_ORDER_KEYS).
  sig and every base64url field of the envelope are accepted in ONE spelling only (decode, re-encode, compare);
  envelope iv = 12 bytes, tag = 16 bytes, ct non-empty, no extra keys.
  Structural limits (assertEntryLimits, called FIRST in append, in validate, and by the server): depth 32, 10000 values,
  65536 bytes per string/key, 1000 keys per object, 10000 per array. canonicalize itself throws RangeError above depth 64.
Merkle leaf = sha256Hex(canonical({ entryHash, sig }))  -- commits the signature bytes into the block root.
Block: exactly { index, ts, prevHash, merkleRoot, entries: Entry[], hash } (any other key: BLOCK_UNKNOWN_FIELD)
  merkleRoot = Merkle root over the leaves above (domain-separated: leaf = sha256(0x00||h), node = sha256(0x01||l||r);
  odd node is promoted, not duplicated). Empty block root = sha256Hex("").
  hash = sha256Hex(canonical({ index, ts, prevHash, merkleRoot, entryCount }))
  Genesis: index 0, prevHash = 64 zeros, no entries, real computed hash (no placeholder strings).
  seal() refuses a block ts more than skewMs ahead of the clock (SEAL_TS_FUTURE); block ts never goes backwards.
Checkpoint: { index, hash, ts, sig? }  head summary a verifier can pin or publish (server adds `ledger`).
Inclusion proof:
  { entryHash, sig, leafIndex, treeSize, proof: [{hash, position}], merkleRoot,
    header: { index, ts, prevHash, entryCount }, blockHash }
  (`sig` is needed because the leaf commits to it.) verifyProof checks: leafIndex < treeSize, header.entryCount == treeSize, the
  Merkle path with sibling positions DERIVED from (leafIndex, treeSize) and length matching treeSize, and
  blockHash == computeBlockHash({ ...header, merkleRoot }). That binds merkleRoot to blockHash. It proves consistency only;
  a proof is ANCHORED only via verifyProofAgainstCheckpoint, which additionally requires blockHash == checkpoint.hash and
  header.index == checkpoint.index (the checkpoint must be pinned out of band).
Encryption binding: AAD = utf8(canonical({ ledger, id, actor, type, keyId })) (payloadAad), so a ciphertext cannot be moved to
  another entry. Encrypt the payload first, then sign. AES-GCM nonces are random 96-bit: do NOT encrypt more than about 2^32
  messages under one key; rotate keyId before that.
Keystore: scrypt default N=2^17, r=8, p=1 (about 128 MiB, maxmem 256 MiB). Loading refuses r>16, p>4, N>2^20 (or non-power-of-two N)
  before any derivation.

## Module contract
src/canonical.js   canonicalize(value) -> string (RangeError CANONICAL_DEPTH above depth 64) ; sha256Hex(strOrBuf) -> hex
src/limits.js      LIMITS ; assertEntryLimits(entry, limits?) (iterative; RangeError code ENTRY_LIMITS) -- re-exported by ledger.js
src/crypto.js      generateKeyPair() -> { publicKey: hex, privateKey: <KeyObject or PEM> }
                   signEntry(unsignedEntry, privateKey) -> signed Entry ; verifyEntry(entry) -> boolean ; entryHash(entry) ; entryLeaf(entry)
                   isAcceptableActor(hex) ; SMALL_ORDER_KEYS ; isValidEnvelope(env) ; decodeB64uCanonical(str, bytes?)
                   encryptPayload(json, key32Buf, { keyId, aad }) -> payload envelope ; decryptPayload(envelope, key32Buf, { aad }) -> json
                   payloadAad(entry) -> Buffer ; encryptEntryPayload(unsignedEntryWithPlainData, key32, keyId) -> unsigned entry ;
                   decryptEntryPayload(entry, key32) -> json
                   deriveKey / saveKeystore(path, privateKey, passphrase) / loadKeystore(path, passphrase)  (scrypt + AES-256-GCM)
src/merkle.js      merkleRoot(hashes) ; merkleProof(hashes, index) ; verifyMerkleProof(hash, proof, root) (strict, boolean, never throws) ;
                   verifyMerkleProofAt(hash, proof, root, leafIndex, treeSize) ; expectedPositions(leafIndex, treeSize)
src/block.js       createGenesis(ts) ; createBlock({index, ts, prevHash, entries}) ; computeBlockHash ; parseTs(ts) -> ms | NaN ; BLOCK_KEYS
src/ledger.js      class Ledger { constructor({ blocks, clock, skewMs, genesisTs }?) ; get id ; append(entry) (limits, field whitelist, ledger id,
                     sig, strict ts, skew, dup id; errors carry .code) ; seal(now?) -> Block | null ; get blocks ; get head ; checkpoint() ;
                     proof(entryId) -> inclusion proof above ;
                     static validate(blocks) -> { valid, errors[] } ; static verifyAgainstCheckpoint(blocks, cp) ;
                     static verifyProof(p) -> boolean ; static verifyProofAgainstCheckpoint(p, cp) -> { valid, anchored, errors } }
                   validate error codes: EMPTY_CHAIN MALFORMED_BLOCK BLOCK_UNKNOWN_FIELD BLOCK_MISSING_FIELD INDEX TS_INVALID TS_NOT_MONOTONIC
                     GENESIS_SHAPE PREV_HASH HASH_FORMAT HASH_COMPUTE BLOCK_HASH ENTRY_LIMITS ENTRY_UNKNOWN_FIELD MERKLE_ROOT ENTRY_MALFORMED
                     ENTRY_SIGNATURE ENTRY_TYPE ENTRY_LEDGER ENTRY_TS ENTRY_ID DUPLICATE_ID
                   append error codes: ENTRY_LIMITS ENTRY_UNKNOWN_FIELD ENTRY_LEDGER ENTRY_SIGNATURE ENTRY_TS ENTRY_TS_SKEW DUPLICATE_ID
src/store.js       class FileStore(dir): append-only JSONL for sealed blocks + write-ahead log for pending entries, fsync on write,
                     load() revalidates entire chain and throws on any corruption
src/anomaly.js     class AnomalyDetector({ ... }) observe(entry) -> { score, flags[] } ; online statistics only (Welford/EWMA, robust z-scores):
                     inter-arrival time per actor, payload size, burst rate, never-seen actor, off-hours novelty
src/server.js      createServer({ ledger, store, detector, config }) built on node:http. Endpoints:
                     POST /entries   (signed entry; actor allowlist optional; body-size cap; per-IP and per-actor rate limit)
                     POST /seal      (admin token, timing-safe compare)      GET /blocks  GET /blocks/:index
                     GET /entries/:id/proof   GET /verify (full-chain validation)   GET /checkpoint   GET /anomalies (admin)   GET /health
bin/clearstamp.js      CLI: keygen | append | seal | verify | serve | proof | checkpoint
Also: Dockerfile, .github/workflows/ci.yml (node --test), README.md, SECURITY.md (threat model, what is and is not guaranteed).

## Threat model (put in SECURITY.md)
Detects: edits, deletions, reorderings, forged entries (bad signatures), replayed entries (dup id, ts skew), chain truncation
(only if a checkpoint was pinned externally).
Does not prevent: a fully trusted operator rewriting the whole chain before any checkpoint was published; loss of actor private keys;
compromise of the host. Mitigation: publish checkpoints externally, rotate keys, keep keystores encrypted.
