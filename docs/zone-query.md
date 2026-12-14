# Zone query protocol: `/logos/rln/zone-query/1.0.0`

The RLN registry program on LEZ keeps no Merkle tree. It emits `Registered`, `Extended`,
`Slashed` and `Erased` events. The RLN zone (`logos-co/logos-rln-membership-zone`) derives the
registry's depth-20 Poseidon tree from them, posts batches of tree changes on Bedrock and serves
the tree over a local, unauthenticated HTTP JSON API. A **zone service** runs beside the zone
and answers this protocol over libp2p; a **node** asks it for the registry's valid roots, or for
one leaf's Merkle path. The crate `rln_zone_query` implements both sides:

| Piece | Where |
|---|---|
| The messages, with byte-pinned tests | `crates/zone-query/src/wire.rs` |
| The service's answer from a `ZoneSource` (`handle_request`) | `crates/zone-query/src/source.rs` |
| The zone's HTTP API as a `ZoneSource` (`HttpZone`, transport `UreqGet` behind feature `http`) | `crates/zone-query/src/http.rs` |
| The node's question (`query`, feature `client`) | `crates/zone-query/src/client.rs` |
| The libp2p service (`ZoneServer`, feature `server`) | `crates/zone-query/src/server.rs` |

## Transport

One request and one response, each a length-prefixed protobuf frame, on a libp2p stream of
protocol `/logos/rln/zone-query/1.0.0`. A node sends through its own libp2p node's
`protocolRequest` (`{peerId, multiaddrs, proto, requestB64, timeoutMs}` → `{responseB64}`); in
the allocation client module that is `paymaster_lp::call_node`. The service mounts the protocol
with `mountProtocol` and answers through `protocolAcceptStream`, `streamReadLpJson` and
`streamWriteLpJson` (`paymaster_service::ReadOnly`). A service reads at most 512 bytes of
request.

## Discovery

The service advertises over libp2p service discovery with service id
`/logos/rln/zone-query/1.0.0` and the `paymaster_wire::service_data` of one
`(registry, "")` pair per served registry, `registry` being the config account in lowercase
hex. One advertisement lists at most 8 registries. A node asks a preset peer first when it has
one, then looks up the service id with that registry as scope and the empty auth type.

## Messages

Standard protobuf wire format. Every scalar field of a written message is written, zero
included; a reader takes an absent scalar as zero. Unknown fields are skipped. A known field of
the wrong wire type, a 32-byte field of another length, and a response without `status` are
errors. 32-byte values are little-endian, as in the zone's API.

```protobuf
message ZoneQueryRequest {
  uint32 version    = 1;  // 1
  string request_id = 2;  // echoed unchanged
  bytes  registry   = 3;  // 32 bytes: the registry's config account id
  oneof query {
    RootsQuery       roots        = 4;
    MerkleProofQuery merkle_proof = 5;
  }
}

message RootsQuery       { uint32 window_size = 1; }  // the node asks 5
message MerkleProofQuery { uint64 leaf_index  = 1; }

message ZoneQueryResponse {
  uint32 version    = 1;  // 1
  string request_id = 2;  // the request's
  Status status     = 3;
  repeated Root roots = 4;  // ok to roots: newest first
  Proof  proof      = 5;    // ok to merkle_proof
  Head   head       = 6;    // on every ok; on a refusal when known
  optional string message = 7;  // why, on a refusal
}

enum Status {
  STATUS_UNSPECIFIED  = 0;  // never written; read as an error
  OK                  = 1;
  NOT_READY           = 2;
  UNKNOWN_MEMBERSHIP  = 3;
  BAD_REQUEST         = 4;
  UNSUPPORTED_VERSION = 5;
}

message Root {
  bytes  root            = 1;  // 32 bytes
  uint64 to_lez_block_id = 2;  // newest LEZ block a valid batch carrying the root covers
  bool   has_removal     = 3;  // the batch that produced the root removed a leaf
}

message Proof {
  bytes  root                  = 1;  // 32 bytes: the root the path hashes to
  uint64 to_lez_block_id       = 2;
  bytes  rate_commitment       = 3;  // 32 bytes: the leaf, poseidon(id_commitment, rate_limit)
  repeated bytes path_elements = 4;  // 20 × 32 bytes, leaf level first
  bytes  identity_path_index   = 5;  // 20 bytes, leaf level first, each 0 or 1
}

message Head {
  uint64 lez_block_id     = 1;  // the LEZ block the zone applied last
  uint64 lez_timestamp_ms = 2;  // that block's timestamp
  bytes  root             = 3;  // 32 bytes: the zone's tree there, maybe ahead of every valid root
}
```

`identity_path_index[i]` is bit `i` of the leaf index (1 where the path's node is a right
child), so the path names its leaf; the proof carries no separate `leaf_index`.

### Field table

| Message | # | Field | Wire type | Rust |
|---|---|---|---|---|
| ZoneQueryRequest | 1 | version | varint (uint32) | `Request::version` |
| | 2 | request_id | LEN (string) | `Request::request_id` |
| | 3 | registry | LEN (32 bytes) | `Request::registry` |
| | 4 | roots | LEN (RootsQuery) | `Query::Roots` |
| | 5 | merkle_proof | LEN (MerkleProofQuery) | `Query::MerkleProof` |
| RootsQuery | 1 | window_size | varint (uint32) | |
| MerkleProofQuery | 1 | leaf_index | varint (uint64) | |
| ZoneQueryResponse | 1 | version | varint (uint32) | `Response::version` |
| | 2 | request_id | LEN (string) | `Response::request_id` |
| | 3 | status | varint (enum, 1..=5) | `Status` |
| | 4 | roots | LEN (Root), repeated | `Response::roots` |
| | 5 | proof | LEN (Proof) | `Response::proof` |
| | 6 | head | LEN (Head) | `Response::head` |
| | 7 | message | LEN (string), optional | `Response::message` |
| Root | 1 | root | LEN (32 bytes) | |
| | 2 | to_lez_block_id | varint (uint64) | |
| | 3 | has_removal | varint (bool) | |
| Proof | 1 | root | LEN (32 bytes) | |
| | 2 | to_lez_block_id | varint (uint64) | |
| | 3 | rate_commitment | LEN (32 bytes) | |
| | 4 | path_elements | LEN (32 bytes), repeated | |
| | 5 | identity_path_index | LEN (bytes) | |
| Head | 1 | lez_block_id | varint (uint64) | |
| | 2 | lez_timestamp_ms | varint (uint64) | |
| | 3 | root | LEN (32 bytes) | |

## Version

Every message carries `version = 1`. A service reads the request's `version` and `request_id`
before decoding the rest; a request of any other version, an absent one included, is answered
`UNSUPPORTED_VERSION` with its id echoed and the service's own version. A later version keeps
fields 1 to 3 of both messages and the meaning of `UNSUPPORTED_VERSION`.

## Service obligations

- **Registry.** The service answers only the registries it is configured with; any other is
  `BAD_REQUEST`. So is an undecodable request, a request over 512 bytes (with an empty
  `request_id`), `window_size` 0, and a leaf index at or beyond 2^20.
- **Valid roots.** A root is valid when a batch carrying it is `adopted` or `finalized` on
  Bedrock and no correction superseded it. A `pending` batch, published but in no Bedrock
  block, is never served: no validator holds its root yet.
- **The window.** The answer to `roots` is the newest valid roots, newest first, one per run
  of batches carrying the same root, at most `window_size` (at most 64), ending at the newest
  root whose batch removes a leaf. The roots before that one are those a removed member can
  still prove under. This is the RFC's rule: the newest 5 roots of batches `adopted` or
  deeper, cut at the newest batch with a Remove. None valid is `NOT_READY`.
- **Proofs.** The answer to `merkle_proof` is the zone's path of that leaf, 20 levels, whose
  bits spell the leaf and whose root is among the newest 5 valid roots (the window above with
  `window_size` 5). A path at a root that is pending, superseded or older than the window is
  `NOT_READY` until a valid batch carries the leaf.
- **Head.** Every `OK` carries the zone's head. A node compares it with the newest root's
  `to_lez_block_id` for the RFC's ready rule.
- **Statuses.** `UNKNOWN_MEMBERSHIP`: the zone has no membership at the leaf, or its leaf
  was removed (slashed, erased or expired). `NOT_READY`: the zone is unreachable, answers
  something unusable, has applied no LEZ block, is stale, or the leaf is in no valid root
  yet. `message` says which.

## The zone's HTTP API as a source

`HttpZone` reads the zone (`logos-rln-membership-zone` zone v3, `2e77fb2`, `src/http.rs`) at a
base URL:

| Wire | Zone JSON |
|---|---|
| `roots(window)` | `GET /roots/{window + 16}`: the 16 more cover pending runs the window skips |
| (checked) | `depth` must be 20 |
| `Root.root` | `roots[].root` |
| valid, `Root.to_lez_block_id` | `roots[].batches[]` with `channel_status` `adopted` or `finalized` and `superseded` false: the newest such `to_lez_block_id` |
| `Root.has_removal` | a `roots[].batches[].changes[]` of `kind` `remove` |
| `merkle_proof(leaf)` | `GET /merkle_proof/{leaf}`; `leaf_index` must be the leaf asked |
| `Proof` | `proof.{root, to_lez_block_id, rate_commitment, path_elements, identity_path_index}`; `proof.depth` must be 20 |
| `Head` | `head.{lez_block_id, lez_timestamp_ms, root}` |

- `404` with the zone's `{"error": …}` body is `UNKNOWN_MEMBERSHIP`; a `404` without it (a
  wrong base URL) and any other non-200 status are `NOT_READY`.
- `proof: null` with `in_tree: false` is `UNKNOWN_MEMBERSHIP`, the reason `ended` (`slash`,
  `erase`) or `expired` when `ended` is null; with `in_tree: true` (no batch carries the leaf
  yet) it is `NOT_READY`.
- A head older than 15 minutes on the service's clock (`maxHeadAgeMs`, 0 for no bound) or at
  LEZ block 0 is `NOT_READY`.
- A body that misses a key, holds a value of the wrong type, an unknown `channel_status`,
  `ended` or `kind`, a batch whose root is not its entry's, or a `depth` other than 20, is
  `NOT_READY`: a zone of another shape is not served. Zone v3 mirroring the 0.4 program states
  depth 9 and is refused so.

## Node behaviour

`query(node, registry, request, preset_peer, deadline)`:

- A preset peer is asked first. Its checked answer, whatever the status, is the answer.
- Otherwise, or when the preset fails, discovery's candidates are asked in turn: the first
  `OK` is the answer; failing one, the first checked `NOT_READY` or `UNKNOWN_MEMBERSHIP`.
- The answer names the service that gave it, `ServicePeer {peer_id, multiaddrs}`, at the
  multiaddrs it was asked at (the preset's, or those of its discovery record), and whether
  discovery found it. A caller can pass it back as the next query's preset.
- An answer is checked before it counts: the request's `version` and `request_id`; a status
  that fits the question (`UNKNOWN_MEMBERSHIP` never answers `roots`); no body on a refusal;
  on `OK` a head, and for `roots` at most `window_size` distinct non-zero roots with none
  after a root that removes a leaf, for `merkle_proof` a 20-level path of the asked leaf with
  0/1 bits and a non-zero leaf and root. An unreachable peer, an unusable answer,
  `BAD_REQUEST` and `UNSUPPORTED_VERSION` pass to the next candidate.
- The node does not hash the path; whoever generates the RLN proof does.

### Deadline

`deadline` (`paymaster_client::Deadline`, ms on `paymaster_lp`'s clock) bounds the whole
query: no node call starts at or after it, each waits at most the time left, and a
service's `timeoutMs` is at most the time left (and at most 20 s). The query returns by the
deadline when the node keeps the waits it is given.

| Phase | Time it has |
|---|---|
| Node up (`createNode`, `start`) | the time left, at most 30 s each |
| Preset | half the time left when discovery can follow (bootstrap peers given); else all of it |
| Discovery | 3/4 of the time left when it starts; the rest is kept for asking what it finds |
| `discoRegisterInterest` | discovery's time left, at most 30 s |
| Join | up to 3 s, `connectedPeers` every 250 ms (each at most 10 s), cut at discovery's end |
| Lookups | at once, then 0.5 s and 1 s after the one before ends; none 5 s or more after the first or when its wait would reach discovery's end; each waits discovery's time left |
| Each found service | half the time left when another candidate follows it; the last, all of it |

A lookup that times out takes discovery's time, so no other follows it; lookups that answer
without a service are repeated as the table says. A look cut short by the deadline before
any lookup answered fails as `LookupFailed` (discovery code `none_advertising`), its error
ending in `not started, the time is up`.

This schedule is `rln_zone_query::client::DISCOVERY` through `paymaster_client::look_by`.
The allocator's discovery (`paymaster_client::lookup`, `discover`, `request`) keeps
`ALLOCATOR_SCHEDULE` and no deadline: a 20 s join wait polled every second, then lookups
after waits of 0, 2, 4 and 8 s, each with a 30 s timeout, none 70 s or more after the first.

## Changes from the October proof of concept

The PoC (`liblogos_rln_module` 0.15.0) mirrored the zone's HTTP bodies of the time. This
version:

- adds `version`, renumbering the request and response fields;
- answers with a `status` instead of an HTTP code in an `error` message;
- serves only valid roots, cut at the newest removal, each as `root`, `to_lez_block_id` and
  `has_removal`; batch details (`status`, `l1_slot`, `tx_hash`, `msg_id`, `change_count`)
  stay with the zone;
- serves a proof only at a valid root, without the `at` choice, and without `leaf_index`,
  which the path's bits spell;
- carries the zone's `head` on every answer.

## Open items

- `/merkle_proof` names the zone's newest applied batch, which may be pending, so a fresh
  registration is `NOT_READY` until that batch is adopted.
- One zone process serves one tree; a service of several registries runs one zone per
  registry and is configured with each.
- The 15-minute staleness bound is a default, not a measured parameter.
