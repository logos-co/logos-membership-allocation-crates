//! The node's side: one question to a zone service, through the libp2p node
//! `paymaster_lp::call_node` reaches (the allocation client module's own), held to a
//! deadline. The preset peer is asked first; then the services that discovery finds
//! advertising the registry.

use std::sync::atomic::{AtomicU64, Ordering};

use paymaster_client::{bring_node_up_by, look_by, Discovery, Schedule, NO_BOOTSTRAP_PEER};
use paymaster_lp::{self as lp, b64, b64_decode};
use serde_json::{json, Value};

use crate::wire::{Query, Request, Response, Status};
use crate::{MAX_HISTORY_ROOTS, MAX_SLASHED_SECRETS, PROTOCOL_ID, PROTOCOL_VERSION};

pub use paymaster_client::{Deadline, TIME_UP};

const REQUEST_TIMEOUT_MS: i32 = 20_000;
const REQUEST_CALL_TIMEOUT_MS: i32 = 30_000;
const PROVIDER: &str = "zone service";

/// Discovery under a query's deadline of a few seconds: the node's join is waited for up to
/// 3 s, asked every 250 ms; lookups start at once, then 0.5 s and 1 s after the one before
/// ends, none 5 s or more after the first. The deadline cuts every wait and every lookup.
pub const DISCOVERY: Schedule = Schedule {
    join_wait_ms: 3_000,
    join_poll_ms: 250,
    lookup_waits_ms: &[0, 500, 1_000],
    lookup_budget_ms: 5_000,
    lookup_timeout_ms: 30_000,
};

/// A service that another could follow (discovery after a preset, the next candidate after
/// a discovered one) is given this share of the time left to answer.
pub const ASK_SHARE: (u64, u64) = (1, 2);

/// Discovery is given this share of the time left when it starts; the rest is kept for
/// asking the services it finds.
pub const DISCOVERY_SHARE: (u64, u64) = (3, 4);

/// A zone service: its peer id and the multiaddrs it is dialled at.
#[derive(Clone, Debug, PartialEq)]
pub struct ServicePeer {
    pub peer_id: String,
    pub multiaddrs: Vec<String>,
}

/// The node a query goes through. Given bootstrap peers it is brought up on them; with none,
/// discovery is unavailable and only a preset peer is asked.
#[derive(Clone, Copy, Debug)]
pub struct Node<'a> {
    pub bootstrap_peers: &'a [String],
}

#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    /// Checked against the question: `Ok`, `NotReady`, or `UnknownMembership` to a proof query.
    pub response: Response,
    /// The service that answered, at the multiaddrs it was asked at: the preset's, or those
    /// of its discovery record.
    pub service: ServicePeer,
    pub discovered: bool,
}

/// `QueryError::discovery` when discovery found services and neither they nor the preset
/// answered usably.
pub const NONE_ANSWERED: &str = "none_answered";

#[derive(Debug, PartialEq)]
pub struct QueryError {
    pub error: String,
    /// `paymaster_client::Discovery::code` when discovery found no service to ask;
    /// `NONE_ANSWERED` when it found some and none answered usably; `None` when discovery
    /// could not follow the preset.
    pub discovery: Option<&'static str>,
    /// The services tried that gave no usable answer, in order: the preset, then those
    /// discovery found. A service discovery finds again after it failed as the preset is not
    /// tried twice.
    pub failed_peers: Vec<String>,
}

static NEXT_REQUEST: AtomicU64 = AtomicU64::new(0);

fn next_request_id() -> String {
    format!(
        "zq-{}-{}",
        std::process::id(),
        NEXT_REQUEST.fetch_add(1, Ordering::Relaxed)
    )
}

/// Ask `request` of `registry`'s zone by `deadline`: no node call starts at or after it,
/// each waits at most the time left, and a service is given at most the time left to
/// answer, `ASK_SHARE` of it when another could follow. A preset peer is asked first; its
/// checked answer is the answer. Discovery then runs as `DISCOVERY` says within
/// `DISCOVERY_SHARE` of the time left. Of the services it finds, the first `Ok` is the
/// answer; failing one, the first checked refusal. A service that cannot be reached,
/// answers something unusable, or refuses the request as bad or of another version is
/// passed over.
pub fn query(
    node: &Node<'_>,
    registry: &[u8; 32],
    request: &Query,
    preset_peer: Option<&ServicePeer>,
    deadline: Deadline,
) -> Result<Answer, QueryError> {
    let req = Request {
        version: PROTOCOL_VERSION,
        request_id: next_request_id(),
        registry: *registry,
        query: request.clone(),
    };
    let request_b64 = b64(&req.encode());
    let can_discover = !node.bootstrap_peers.is_empty();
    let mut tried: Vec<String> = Vec::new();
    let mut failed_peers: Vec<String> = Vec::new();
    let mut up: Option<Result<(), String>> = None;
    if let Some(peer) = preset_peer {
        let by = if can_discover {
            deadline.share(ASK_SHARE.0, ASK_SHARE.1)
        } else {
            deadline
        };
        let node_up = bring_node_up_by(node.bootstrap_peers, deadline);
        up = Some(node_up.clone());
        match node_up.and_then(|()| ask(peer, &req, &request_b64, by)) {
            Ok(response) => {
                return Ok(Answer {
                    response,
                    service: peer.clone(),
                    discovered: false,
                })
            }
            Err(e) => {
                tried.push(format!("{}: {e}", peer.peer_id));
                failed_peers.push(peer.peer_id.clone());
            }
        }
    }
    let scope = hex::encode(registry);
    let outcome = if can_discover {
        match up.unwrap_or_else(|| bring_node_up_by(node.bootstrap_peers, deadline)) {
            Ok(()) => {
                let by = deadline.share(DISCOVERY_SHARE.0, DISCOVERY_SHARE.1);
                look_by(PROTOCOL_ID, &scope, "", &DISCOVERY, by).0
            }
            Err(e) => Discovery::Unavailable(e),
        }
    } else {
        Discovery::Unavailable(NO_BOOTSTRAP_PEER.to_owned())
    };
    let found = match outcome {
        Discovery::Found(found) => found,
        outcome => {
            tried.push(missed(&outcome, &scope));
            return Err(QueryError {
                error: tried.join("; "),
                discovery: outcome.code(),
                failed_peers,
            });
        }
    };
    let found: Vec<ServicePeer> = found
        .into_iter()
        .filter(|c| preset_peer.is_none_or(|p| p.peer_id != c.peer_id))
        .map(|c| ServicePeer {
            peer_id: c.peer_id,
            multiaddrs: c.addrs,
        })
        .collect();
    let last = found.len().saturating_sub(1);
    let mut held: Option<Answer> = None;
    for (i, service) in found.into_iter().enumerate() {
        let by = if i < last {
            deadline.share(ASK_SHARE.0, ASK_SHARE.1)
        } else {
            deadline
        };
        match ask(&service, &req, &request_b64, by) {
            Ok(response) if response.status == Status::Ok => {
                return Ok(Answer {
                    response,
                    service,
                    discovered: true,
                })
            }
            Ok(response) => {
                tried.push(format!("{}: {}", service.peer_id, response.status.as_str()));
                if held.is_none() {
                    held = Some(Answer {
                        response,
                        service,
                        discovered: true,
                    });
                }
            }
            Err(e) => {
                tried.push(format!("{}: {e}", service.peer_id));
                failed_peers.push(service.peer_id);
                if deadline.passed() {
                    break;
                }
            }
        }
    }
    held.ok_or_else(|| QueryError {
        error: format!("no {PROVIDER} answered: {}", tried.join("; ")),
        discovery: Some(NONE_ANSWERED),
        failed_peers,
    })
}

fn missed(outcome: &Discovery, scope: &str) -> String {
    match outcome {
        Discovery::NotJoined => "discovery not joined: no connected peer yet".to_owned(),
        outcome => outcome.message(PROVIDER, scope, ""),
    }
}

fn ask(
    service: &ServicePeer,
    req: &Request,
    request_b64: &str,
    deadline: Deadline,
) -> Result<Response, String> {
    let wait = deadline.cap("protocolRequest", REQUEST_CALL_TIMEOUT_MS)?;
    let args = json!({
        "peerId": service.peer_id,
        "multiaddrs": service.multiaddrs,
        "proto": PROTOCOL_ID,
        "requestB64": request_b64,
        "timeoutMs": wait.min(REQUEST_TIMEOUT_MS),
    });
    let reply = lp::call_node("protocolRequest", &json!([args.to_string()]), wait)?;
    let response_b64 = reply
        .get("responseB64")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("protocolRequest: no responseB64 in {reply}"))?;
    let response =
        Response::decode(&b64_decode(response_b64)?).map_err(|e| format!("response: {e}"))?;
    check(req, &response)?;
    Ok(response)
}

/// `response` answers `req`: its version and id, a status that fits the question, and a body
/// that fits the status. An `Ok` roots answer lists at most the asked number of distinct
/// non-zero roots and none past one that removes a leaf; an `Ok` proof answer is a
/// depth-20 path of the asked leaf.
pub fn check(req: &Request, response: &Response) -> Result<(), String> {
    if matches!(
        response.status,
        Status::BadRequest | Status::UnsupportedVersion
    ) {
        return Err(format!(
            "{}: {}",
            response.status.as_str(),
            response.message.as_deref().unwrap_or("no reason given")
        ));
    }
    if response.version != req.version {
        return Err(format!(
            "answered in version {}, asked in {}",
            response.version, req.version
        ));
    }
    if response.request_id != req.request_id {
        return Err("the response's request_id is not the request's".into());
    }
    match (&req.query, response.status) {
        (Query::Roots { window_size }, Status::Ok) => check_roots(response, *window_size),
        (Query::MerkleProof { leaf_index }, Status::Ok) => check_proof(response, *leaf_index),
        (
            Query::RootsInRange {
                from_timestamp_ms,
                to_timestamp_ms,
                ..
            },
            Status::Ok,
        ) => check_roots_in_range(response, *from_timestamp_ms, *to_timestamp_ms),
        (Query::Roots { .. }, Status::UnknownMembership) => {
            Err("unknown_membership answers a roots query".into())
        }
        (Query::RootsInRange { .. }, Status::UnknownMembership) => {
            Err("unknown_membership answers a roots_in_range query".into())
        }
        (_, status) => {
            if response.truncated {
                Err(format!("a {} answer is marked truncated", status.as_str()))
            } else if response.roots.is_empty()
                && response.historical_roots.is_empty()
                && response.slashed_secrets.is_empty()
                && response.proof.is_none()
            {
                Ok(())
            } else {
                Err(format!("a {} answer carries a body", status.as_str()))
            }
        }
    }
}

fn check_slashed_secrets(secrets: &[[u8; 32]]) -> Result<(), String> {
    if secrets.len() > MAX_SLASHED_SECRETS {
        return Err(format!(
            "{} slashed secrets answered, at most {MAX_SLASHED_SECRETS} allowed",
            secrets.len()
        ));
    }
    for (i, s) in secrets.iter().enumerate() {
        if *s == [0; 32] {
            return Err(format!("slashed_secrets[{i}] is zero"));
        }
    }
    Ok(())
}

fn check_roots(response: &Response, window_size: u32) -> Result<(), String> {
    if response.proof.is_some() {
        return Err("a roots answer carries a proof".into());
    }
    if !response.historical_roots.is_empty() {
        return Err("a roots answer carries historical roots".into());
    }
    if response.truncated {
        return Err("a roots answer is marked truncated".into());
    }
    if response.head.is_none() {
        return Err("an ok answer without the zone's head".into());
    }
    check_slashed_secrets(&response.slashed_secrets)?;
    let roots = &response.roots;
    if roots.is_empty() {
        return Err("an ok roots answer without a root".into());
    }
    if roots.len() > window_size as usize {
        return Err(format!(
            "{} roots answered, at most {window_size} asked",
            roots.len()
        ));
    }
    for (i, r) in roots.iter().enumerate() {
        if r.root == [0; 32] {
            return Err(format!("roots[{i}] is zero"));
        }
        if roots[..i].iter().any(|o| o.root == r.root) {
            return Err(format!("roots[{i}] is listed twice"));
        }
        if r.has_removal && i + 1 < roots.len() {
            return Err(format!(
                "roots listed past roots[{i}], which removes a leaf"
            ));
        }
    }
    Ok(())
}

fn check_proof(response: &Response, leaf_index: u64) -> Result<(), String> {
    if !response.roots.is_empty()
        || !response.historical_roots.is_empty()
        || !response.slashed_secrets.is_empty()
    {
        return Err("a proof answer carries roots".into());
    }
    if response.truncated {
        return Err("a proof answer is marked truncated".into());
    }
    if response.head.is_none() {
        return Err("an ok answer without the zone's head".into());
    }
    response
        .proof
        .as_ref()
        .ok_or("an ok proof answer without a proof")?
        .check(leaf_index)
}

fn check_roots_in_range(
    response: &Response,
    from_timestamp_ms: u64,
    to_timestamp_ms: u64,
) -> Result<(), String> {
    if response.proof.is_some() {
        return Err("a roots_in_range answer carries a proof".into());
    }
    if !response.roots.is_empty() {
        return Err("a roots_in_range answer carries live roots".into());
    }
    if response.head.is_none() {
        return Err("an ok answer without the zone's head".into());
    }
    check_slashed_secrets(&response.slashed_secrets)?;
    let roots = &response.historical_roots;
    if roots.len() > MAX_HISTORY_ROOTS as usize {
        return Err(format!(
            "{} historical roots answered, at most {MAX_HISTORY_ROOTS} allowed",
            roots.len()
        ));
    }
    for (i, r) in roots.iter().enumerate() {
        if r.root == [0; 32] {
            return Err(format!("historical_roots[{i}] is zero"));
        }
        if r.from_timestamp_ms > r.to_timestamp_ms {
            return Err(format!(
                "historical_roots[{i}] has inverted timestamps ({} > {})",
                r.from_timestamp_ms, r.to_timestamp_ms
            ));
        }
        if r.from_timestamp_ms > to_timestamp_ms {
            return Err(format!(
                "historical_roots[{i}] starts after to_timestamp_ms ({} > {to_timestamp_ms})",
                r.from_timestamp_ms
            ));
        }
        if i > 0 && roots[i - 1].to_lez_block_id <= r.to_lez_block_id {
            return Err(format!(
                "historical_roots[{i}] is not in strictly descending block order ({} after {})",
                r.to_lez_block_id,
                roots[i - 1].to_lez_block_id
            ));
        }
        // Removals inside [from_timestamp_ms, to_timestamp_ms] are permitted to have earlier
        // roots after them; removals strictly before from_timestamp_ms must cut off older roots.
        if r.has_removal && r.from_timestamp_ms < from_timestamp_ms && i + 1 < roots.len() {
            return Err(format!(
                "historical roots listed past historical_roots[{i}], which removes a leaf before from_timestamp_ms"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use paymaster_client::NO_BOOTSTRAP_PEER;
    use paymaster_wire::service_data;

    use super::*;
    use crate::source::tests::{head, path_of_5, zone_root, Fake, REGISTRY};
    use crate::source::Settlement::{Adopted, Finalized, Pending};
    use crate::wire::Root;
    use crate::{handle_request, ZoneSource};

    fn peers() -> Vec<String> {
        vec!["/ip4/10.0.0.2/tcp/1/p2p/Boot".to_string()]
    }

    fn ready_zone() -> Fake {
        Fake::new(vec![
            zone_root(8, Adopted, false),
            zone_root(7, Finalized, false),
        ])
        .proof(5, Ok(path_of_5([8; 32])))
    }

    fn pending_zone() -> Fake {
        Fake::new(vec![zone_root(9, Pending, false)])
    }

    enum Peer {
        Serves(Fake),
        Dial,
        WrongId(Fake),
        Rogue(Box<Response>),
        // Takes the stream and never answers: the request fails when its wait is over.
        Hangs,
    }

    fn advertising(peers: &[&str]) -> Value {
        let data = service_data(&[(hex::encode(REGISTRY).as_str(), "")]).unwrap();
        peers
            .iter()
            .map(|peer| {
                json!({ "peerId": peer, "seqNo": 1, "addrs": [format!("/ip4/127.0.0.1/tcp/{}", peer.len())],
                        "services": [{ "id": PROTOCOL_ID, "data": b64(data.as_bytes()) }] })
            })
            .collect()
    }

    // The wait of the fake node's call in progress, taken whole.
    fn wait_it_out() -> i32 {
        let wait = *lp::fake::timeouts().last().unwrap();
        lp::fake::advance_ms(u64::try_from(wait).unwrap());
        wait
    }

    // A node whose discovery finds `found` and whose peers behave as `behaviour` says.
    fn network(found: &[&str], behaviour: Vec<(&'static str, Peer)>) {
        lp::fake::install(fake_node(found, behaviour));
    }

    fn fake_node(found: &[&str], behaviour: Vec<(&'static str, Peer)>) -> lp::fake::Handler {
        let records = advertising(found);
        Box::new(move |_, method, args| match method {
            "createNode" | "start" | "discoRegisterInterest" => Ok(json!(true)),
            "connectedPeers" => Ok(json!(["P0"])),
            "discoLookup" => Ok(records.clone()),
            "protocolRequest" => {
                let a: Value = serde_json::from_str(args[0].as_str().unwrap()).unwrap();
                assert_eq!(a["proto"], PROTOCOL_ID);
                let frame = b64_decode(a["requestB64"].as_str().unwrap()).unwrap();
                let peer = a["peerId"].as_str().unwrap();
                let answer = match behaviour.iter().find(|(p, _)| *p == peer) {
                    None | Some((_, Peer::Dial)) => {
                        return Err("protocolRequest: dial failed".into())
                    }
                    Some((_, Peer::Hangs)) => {
                        wait_it_out();
                        return Err("protocolRequest: read failed: timeout".into());
                    }
                    Some((_, Peer::Serves(zone))) => {
                        handle_request(&frame, zone as &dyn ZoneSource)
                    }
                    Some((_, Peer::WrongId(zone))) => {
                        let mut r = Response::decode(&handle_request(&frame, zone)).unwrap();
                        r.request_id.push('x');
                        r.encode()
                    }
                    Some((_, Peer::Rogue(r))) => Response {
                        request_id: Request::peek(&frame).1,
                        ..(**r).clone()
                    }
                    .encode(),
                };
                Ok(json!({ "responseB64": b64(&answer) }))
            }
            m => Err(format!("unscripted {m}")),
        })
    }

    // One node call: its method, when it started on the fake clock, the wait it was given,
    // and for a protocol request the timeoutMs it gave the node.
    type Log = Arc<Mutex<Vec<(String, u64, i32, Option<i64>)>>>;

    // `network` with every call logged, the node `joined` or not, and every call of method
    // `hung` taking its whole wait and failing.
    fn timed_network(
        found: &[&str],
        behaviour: Vec<(&'static str, Peer)>,
        hung: &'static str,
        joined: bool,
    ) -> Log {
        let inner = fake_node(found, behaviour);
        let log = Log::default();
        let seen = Arc::clone(&log);
        lp::fake::install(Box::new(move |target, method, args| {
            let wait = *lp::fake::timeouts().last().unwrap();
            let asked = (method == "protocolRequest").then(|| {
                let a: Value = serde_json::from_str(args[0].as_str().unwrap()).unwrap();
                a["timeoutMs"].as_i64().unwrap()
            });
            seen.lock()
                .unwrap()
                .push((method.to_owned(), lp::now_ms(), wait, asked));
            match method {
                m if m == hung => {
                    wait_it_out();
                    Err(format!("{m}: timeout"))
                }
                "connectedPeers" if !joined => Ok(json!([])),
                _ => inner(target, method, args),
            }
        }));
        log
    }

    // The query is over by `deadline`, and each of its calls started before it, waited at
    // most the time left and gave a service no longer to answer.
    fn kept(deadline: Deadline, log: &Log) {
        assert!(
            lp::now_ms() <= deadline.at_ms,
            "over {} ms late",
            lp::now_ms() - deadline.at_ms
        );
        for (method, at, wait, asked) in log.lock().unwrap().iter() {
            assert!(*at < deadline.at_ms, "{method} started at the deadline");
            let left = deadline.at_ms - at;
            assert!(
                u64::try_from(*wait).unwrap() <= left,
                "{method} waits {wait}"
            );
            if let Some(t) = asked {
                assert!(u64::try_from(*t).unwrap() <= left, "{method} asks {t}");
            }
        }
    }

    fn methods(log: &Log) -> Vec<String> {
        log.lock().unwrap().iter().map(|c| c.0.clone()).collect()
    }

    // When each call of `method` started, in ms after the fake clock's start.
    fn started(log: &Log, method: &str) -> Vec<u64> {
        let start = lp::fake::START_S * 1000;
        log.lock()
            .unwrap()
            .iter()
            .filter(|c| c.0 == method)
            .map(|c| c.1 - start)
            .collect()
    }

    fn waits(log: &Log, method: &str) -> Vec<i32> {
        log.lock()
            .unwrap()
            .iter()
            .filter(|c| c.0 == method)
            .map(|c| c.2)
            .collect()
    }

    const BUDGET_MS: u64 = 8_000;

    fn soon() -> Deadline {
        Deadline::after(Duration::from_millis(BUDGET_MS))
    }

    fn asked_peers() -> Vec<String> {
        lp::fake::calls()
            .into_iter()
            .filter(|(m, _)| m == "protocolRequest")
            .map(|(_, a)| {
                let args: Value = serde_json::from_str(a[0].as_str().unwrap()).unwrap();
                args["peerId"].as_str().unwrap().to_string()
            })
            .collect()
    }

    fn preset(peer: &str) -> ServicePeer {
        ServicePeer {
            peer_id: peer.into(),
            multiaddrs: vec!["/ip4/192.0.2.1/tcp/9100".into()],
        }
    }

    const ROOTS: Query = Query::Roots { window_size: 5 };

    #[test]
    fn a_preset_peer_is_asked_first_and_its_answer_ends_the_query() {
        let peers = peers();
        let node = Node {
            bootstrap_peers: &peers,
        };
        network(&["D"], vec![("G", Peer::Serves(ready_zone()))]);
        let a = query(&node, &REGISTRY, &ROOTS, Some(&preset("G")), soon()).unwrap();
        assert_eq!((&a.service, a.discovered), (&preset("G"), false));
        assert_eq!(a.response.status, Status::Ok);
        assert_eq!(a.response.head, Some(head()));
        assert_eq!(
            a.response
                .roots
                .iter()
                .map(|r| r.root[0])
                .collect::<Vec<_>>(),
            [8, 7]
        );
        assert_eq!(
            lp::fake::methods(),
            ["createNode", "start", "protocolRequest"]
        );
        let args: Value =
            serde_json::from_str(lp::fake::calls()[2].1[0].as_str().unwrap()).unwrap();
        assert_eq!(args["multiaddrs"], json!(["/ip4/192.0.2.1/tcp/9100"]));
        let sent =
            Request::decode(&b64_decode(args["requestB64"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(
            (sent.version, sent.registry, sent.query),
            (PROTOCOL_VERSION, REGISTRY, ROOTS)
        );

        // A refusal that fits the question is an answer too.
        network(&["D"], vec![("G", Peer::Serves(pending_zone()))]);
        let a = query(&node, &REGISTRY, &ROOTS, Some(&preset("G")), soon()).unwrap();
        assert_eq!(a.response.status, Status::NotReady);
        assert_eq!(asked_peers(), ["G"]);

        // Without bootstrap peers the node comes up bare and only the preset is asked.
        network(&[], vec![("G", Peer::Serves(ready_zone()))]);
        let bare = Node {
            bootstrap_peers: &[],
        };
        let a = query(
            &bare,
            &REGISTRY,
            &Query::MerkleProof { leaf_index: 5 },
            Some(&preset("G")),
            soon(),
        )
        .unwrap();
        assert_eq!(a.response.proof, Some(path_of_5([8; 32])));
        let config: Value =
            serde_json::from_str(lp::fake::calls()[0].1[0].as_str().unwrap()).unwrap();
        assert_eq!(config, json!({ "bootstrapNodes": [] }));
        lp::fake::clear();
    }

    #[test]
    fn discovery_follows_a_failed_preset_and_skips_unusable_answers() {
        let peers = peers();
        let node = Node {
            bootstrap_peers: &peers,
        };
        network(
            &["G", "A", "B"],
            vec![
                ("G", Peer::Dial),
                ("A", Peer::WrongId(ready_zone())),
                ("B", Peer::Serves(ready_zone())),
            ],
        );
        let a = query(&node, &REGISTRY, &ROOTS, Some(&preset("G")), soon()).unwrap();
        assert_eq!((a.service.peer_id.as_str(), a.discovered), ("B", true));
        // The addresses of B's discovery record.
        assert_eq!(a.service.multiaddrs, ["/ip4/127.0.0.1/tcp/1"]);
        assert_eq!(asked_peers(), ["G", "A", "B"]);
        let disco: Vec<_> = lp::fake::calls()
            .into_iter()
            .filter(|(m, _)| m.starts_with("disco"))
            .collect();
        assert_eq!(
            disco[0],
            ("discoRegisterInterest".to_string(), json!([PROTOCOL_ID]))
        );

        // The first discovered Ok wins over an earlier not_ready; failing one, the not_ready.
        network(
            &["A", "B"],
            vec![
                ("A", Peer::Serves(pending_zone())),
                ("B", Peer::Serves(ready_zone())),
            ],
        );
        let a = query(&node, &REGISTRY, &ROOTS, None, soon()).unwrap();
        assert_eq!(
            (a.service.peer_id.as_str(), a.response.status),
            ("B", Status::Ok)
        );
        network(
            &["A", "B"],
            vec![("A", Peer::Serves(pending_zone())), ("B", Peer::Dial)],
        );
        let a = query(&node, &REGISTRY, &ROOTS, None, soon()).unwrap();
        assert_eq!(
            (a.service.peer_id.as_str(), a.response.status),
            ("A", Status::NotReady)
        );

        network(&["A"], vec![("A", Peer::Dial)]);
        let e = query(&node, &REGISTRY, &ROOTS, Some(&preset("G")), soon()).unwrap_err();
        assert_eq!(
            e.error,
            "no zone service answered: G: protocolRequest: dial failed; A: protocolRequest: dial failed"
        );
        assert_eq!(
            (e.discovery, e.failed_peers),
            (Some(NONE_ANSWERED), vec!["G".to_string(), "A".to_string()])
        );
        lp::fake::clear();
    }

    #[test]
    fn a_service_that_fails_as_the_preset_or_as_found_is_named_alike() {
        let peers = peers();
        let node = Node {
            bootstrap_peers: &peers,
        };
        // Asked as the preset, then found again by discovery and not asked twice.
        network(&["G"], vec![("G", Peer::Dial)]);
        let e = query(&node, &REGISTRY, &ROOTS, Some(&preset("G")), soon()).unwrap_err();
        assert_eq!(asked_peers(), ["G"]);
        assert_eq!(
            (e.discovery, e.failed_peers),
            (Some(NONE_ANSWERED), vec!["G".to_string()])
        );
        // Found by discovery only.
        network(&["G"], vec![("G", Peer::Dial)]);
        let e = query(&node, &REGISTRY, &ROOTS, None, soon()).unwrap_err();
        assert_eq!(
            (e.discovery, e.failed_peers),
            (Some(NONE_ANSWERED), vec!["G".to_string()])
        );
        lp::fake::clear();
    }

    #[test]
    fn without_a_service_to_ask_the_query_says_why() {
        network(&[], vec![]);
        let e = query(
            &Node {
                bootstrap_peers: &[],
            },
            &REGISTRY,
            &ROOTS,
            None,
            soon(),
        )
        .unwrap_err();
        assert_eq!(
            e,
            QueryError {
                error: format!("discovery unavailable: {NO_BOOTSTRAP_PEER}"),
                discovery: Some("unavailable"),
                failed_peers: vec![],
            }
        );
        let peers = peers();
        network(&[], vec![]);
        let e = query(
            &Node {
                bootstrap_peers: &peers,
            },
            &REGISTRY,
            &ROOTS,
            None,
            soon(),
        )
        .unwrap_err();
        assert_eq!(e.discovery, Some("none_advertising"));
        lp::fake::clear();
    }

    #[test]
    fn a_rogue_answer_is_passed_over() {
        let peers = peers();
        let node = Node {
            bootstrap_peers: &peers,
        };
        let mut other_leaf = path_of_5([8; 32]);
        other_leaf.identity_path_index[1] = 1;
        let rogue = Response {
            version: PROTOCOL_VERSION,
            request_id: String::new(),
            status: Status::Ok,
            roots: Vec::new(),
            historical_roots: Vec::new(),
            truncated: false,
            slashed_secrets: Vec::new(),
            proof: Some(other_leaf),
            head: Some(head()),
            message: None,
        };
        network(
            &["R", "B"],
            vec![
                ("R", Peer::Rogue(Box::new(rogue))),
                ("B", Peer::Serves(ready_zone())),
            ],
        );
        let a = query(
            &node,
            &REGISTRY,
            &Query::MerkleProof { leaf_index: 5 },
            None,
            soon(),
        )
        .unwrap();
        assert_eq!(a.service.peer_id, "B");
        assert_eq!(asked_peers(), ["R", "B"]);
        lp::fake::clear();
    }

    #[test]
    fn the_deadline_holds_while_the_node_comes_up_and_discovery_looks() {
        let peers = peers();
        let node = Node {
            bootstrap_peers: &peers,
        };
        let served = || vec![("B", Peer::Serves(ready_zone()))];
        let scope = hex::encode(REGISTRY);
        let at = |ms: u64| lp::fake::START_S * 1000 + ms;

        let log = timed_network(&["B"], served(), "createNode", true);
        let d = soon();
        let e = query(&node, &REGISTRY, &ROOTS, Some(&preset("G")), d).unwrap_err();
        kept(d, &log);
        assert_eq!(
            e,
            QueryError {
                error: "G: createNode: timeout; discovery unavailable: createNode: timeout".into(),
                discovery: Some("unavailable"),
                failed_peers: vec!["G".to_string()],
            }
        );
        assert_eq!(methods(&log), ["createNode"]);

        // A start that times out leaves no time: nothing is asked or looked up.
        let log = timed_network(&["B"], served(), "start", true);
        let d = soon();
        let e = query(&node, &REGISTRY, &ROOTS, Some(&preset("G")), d).unwrap_err();
        kept(d, &log);
        assert_eq!(methods(&log), ["createNode", "start"]);
        assert_eq!(
            e.error,
            format!(
                "G: protocolRequest: {TIME_UP}; no zone service found for {scope}/: every lookup failed: discoRegisterInterest: {TIME_UP}"
            )
        );
        assert_eq!(e.discovery, Some("none_advertising"));

        // Discovery has 3/4 of the time left: 6 s of 8.
        for hung in ["discoRegisterInterest", "connectedPeers"] {
            let log = timed_network(&["B"], served(), hung, true);
            let d = soon();
            let e = query(&node, &REGISTRY, &ROOTS, None, d).unwrap_err();
            kept(d, &log);
            assert_eq!(e.discovery, Some("unavailable"));
            assert_eq!(waits(&log, hung), [6_000]);
            assert_eq!(lp::now_ms(), at(6_000));
        }

        // The join is waited for 3 s, asked every 250 ms.
        let log = timed_network(&["B"], served(), "", false);
        let d = soon();
        let e = query(&node, &REGISTRY, &ROOTS, None, d).unwrap_err();
        kept(d, &log);
        assert_eq!(
            e,
            QueryError {
                error: "discovery not joined: no connected peer yet".into(),
                discovery: Some("not_joined"),
                failed_peers: vec![],
            }
        );
        assert_eq!(
            started(&log, "connectedPeers"),
            (0..=12).map(|i| i * 250).collect::<Vec<_>>()
        );
        assert_eq!(lp::now_ms(), at(3_000));

        // A lookup that times out takes discovery's time; none follows it.
        let log = timed_network(&["B"], served(), "discoLookup", true);
        let d = soon();
        let e = query(&node, &REGISTRY, &ROOTS, None, d).unwrap_err();
        kept(d, &log);
        assert_eq!(e.discovery, Some("none_advertising"));
        assert!(e
            .error
            .ends_with("every lookup failed: discoLookup: timeout"));
        assert_eq!(waits(&log, "discoLookup"), [6_000]);
        assert_eq!(lp::now_ms(), at(6_000));

        // Lookups that find nobody run at once, then 0.5 s and 1 s after the one before.
        let log = timed_network(&[], vec![], "", true);
        let d = soon();
        let e = query(&node, &REGISTRY, &ROOTS, None, d).unwrap_err();
        kept(d, &log);
        assert_eq!(e.discovery, Some("none_advertising"));
        assert_eq!(started(&log, "discoLookup"), [0, 500, 1_500]);
        lp::fake::clear();
    }

    #[test]
    fn the_deadline_holds_while_services_are_asked() {
        let peers = peers();
        let node = Node {
            bootstrap_peers: &peers,
        };

        // A preset that never answers has half the time; discovery and B have the rest.
        let log = timed_network(
            &["B"],
            vec![("G", Peer::Hangs), ("B", Peer::Serves(ready_zone()))],
            "",
            true,
        );
        let d = soon();
        let a = query(&node, &REGISTRY, &ROOTS, Some(&preset("G")), d).unwrap();
        kept(d, &log);
        assert_eq!((a.service.peer_id.as_str(), a.discovered), ("B", true));
        assert_eq!(waits(&log, "protocolRequest"), [4_000, 4_000]);
        assert_eq!(waits(&log, "discoLookup"), [3_000]);

        // So does a found service that another could follow.
        let log = timed_network(
            &["A", "B"],
            vec![("A", Peer::Hangs), ("B", Peer::Serves(ready_zone()))],
            "",
            true,
        );
        let d = soon();
        let a = query(&node, &REGISTRY, &ROOTS, None, d).unwrap();
        kept(d, &log);
        assert_eq!(a.service.peer_id, "B");
        assert_eq!(waits(&log, "protocolRequest"), [4_000, 4_000]);

        let log = timed_network(
            &["A", "B"],
            vec![("A", Peer::Hangs), ("B", Peer::Hangs)],
            "",
            true,
        );
        let d = soon();
        let e = query(&node, &REGISTRY, &ROOTS, None, d).unwrap_err();
        kept(d, &log);
        assert_eq!(lp::now_ms(), d.at_ms);
        assert_eq!(
            e.error,
            "no zone service answered: A: protocolRequest: read failed: timeout; B: protocolRequest: read failed: timeout"
        );

        // Without discovery to follow, a preset has all the time; the node is told the same.
        let log = timed_network(&[], vec![("G", Peer::Hangs)], "", true);
        let d = soon();
        let bare = Node {
            bootstrap_peers: &[],
        };
        query(&bare, &REGISTRY, &ROOTS, Some(&preset("G")), d).unwrap_err();
        kept(d, &log);
        assert_eq!(waits(&log, "protocolRequest"), [8_000]);
        assert_eq!(log.lock().unwrap()[2].3, Some(8_000));
        lp::fake::clear();
    }

    fn req(query: Query) -> Request {
        Request {
            version: PROTOCOL_VERSION,
            request_id: "c".into(),
            registry: REGISTRY,
            query,
        }
    }

    fn ok(roots: Vec<Root>, proof: Option<crate::Proof>) -> Response {
        Response {
            version: PROTOCOL_VERSION,
            request_id: "c".into(),
            status: Status::Ok,
            roots,
            historical_roots: Vec::new(),
            truncated: false,
            slashed_secrets: Vec::new(),
            proof,
            head: Some(head()),
            message: None,
        }
    }

    fn root(n: u8, has_removal: bool) -> Root {
        Root {
            root: [n; 32],
            to_lez_block_id: u64::from(n),
            has_removal,
        }
    }

    #[test]
    fn an_answer_must_fit_its_question() {
        let roots = req(Query::Roots { window_size: 2 });
        let proof = req(Query::MerkleProof { leaf_index: 5 });
        let fits = |q: &Request, r: Response| check(q, &r);

        assert_eq!(
            fits(&roots, ok(vec![root(2, false), root(1, true)], None)),
            Ok(())
        );
        for (r, why) in [
            (
                ok(vec![root(3, false), root(2, false), root(1, false)], None),
                "3 roots answered, at most 2 asked",
            ),
            (
                ok(vec![root(2, true), root(1, false)], None),
                "roots listed past roots[0], which removes a leaf",
            ),
            (
                ok(vec![root(2, false), root(2, false)], None),
                "roots[1] is listed twice",
            ),
            (ok(vec![root(0, false)], None), "roots[0] is zero"),
            (ok(vec![], None), "an ok roots answer without a root"),
            (
                ok(vec![root(2, false)], Some(path_of_5([2; 32]))),
                "a roots answer carries a proof",
            ),
            (
                Response {
                    head: None,
                    ..ok(vec![root(2, false)], None)
                },
                "an ok answer without the zone's head",
            ),
            (
                Response {
                    request_id: "d".into(),
                    ..ok(vec![root(2, false)], None)
                },
                "the response's request_id is not the request's",
            ),
            (
                Response {
                    version: 2,
                    ..ok(vec![root(2, false)], None)
                },
                "answered in version 2, asked in 1",
            ),
            (
                Response {
                    status: Status::UnknownMembership,
                    ..ok(vec![], None)
                },
                "unknown_membership answers a roots query",
            ),
            (
                Response {
                    status: Status::NotReady,
                    ..ok(vec![root(2, false)], None)
                },
                "a not_ready answer carries a body",
            ),
            (
                Response {
                    status: Status::UnsupportedVersion,
                    message: Some("version 1 asked, this service speaks version 2".into()),
                    version: 2,
                    ..ok(vec![], None)
                },
                "unsupported_version: version 1 asked, this service speaks version 2",
            ),
            (
                Response {
                    status: Status::BadRequest,
                    ..ok(vec![], None)
                },
                "bad_request: no reason given",
            ),
        ] {
            assert_eq!(fits(&roots, r).unwrap_err(), why);
        }

        assert_eq!(fits(&proof, ok(vec![], Some(path_of_5([8; 32])))), Ok(()));
        let unknown = Response {
            status: Status::UnknownMembership,
            ..ok(vec![], None)
        };
        assert_eq!(fits(&proof, unknown), Ok(()));
        let mut short = path_of_5([8; 32]);
        short.identity_path_index.truncate(19);
        for (r, why) in [
            (
                ok(vec![], Some(path_of_5([8; 32]))),
                "the path is of leaf 5, not of leaf 13",
            ),
            (ok(vec![], None), "an ok proof answer without a proof"),
            (
                ok(vec![root(8, false)], Some(path_of_5([8; 32]))),
                "a proof answer carries roots",
            ),
        ] {
            assert_eq!(
                fits(&req(Query::MerkleProof { leaf_index: 13 }), r).unwrap_err(),
                why
            );
        }
        assert_eq!(
            fits(&proof, ok(vec![], Some(short))).unwrap_err(),
            "19 path index bits, a depth-20 path has 20"
        );

        let hist_req = req(Query::RootsInRange {
            from_timestamp_ms: 5_000,
            to_timestamp_ms: 10_000,
            leading_window: 5,
        });
        let hroot = |n: u8, from_ts: u64, to_ts: u64, has_removal: bool| crate::HistoricalRoot {
            root: [n; 32],
            to_lez_block_id: u64::from(n),
            from_timestamp_ms: from_ts,
            to_timestamp_ms: to_ts,
            has_removal,
            finalized: true,
        };
        let hist_ok = |historical_roots: Vec<crate::HistoricalRoot>| Response {
            historical_roots,
            ..ok(vec![], None)
        };
        // Removal INSIDE [5000, 10000] may have earlier roots after it; removal BEFORE 5000
        // may be the last root, but may NOT have earlier roots after it.
        assert_eq!(
            fits(
                &hist_req,
                hist_ok(vec![
                    hroot(3, 6_000, 10_000, true),
                    hroot(2, 4_000, 6_000, true),
                ])
            ),
            Ok(())
        );
        assert_eq!(
            fits(
                &hist_req,
                hist_ok(vec![
                    hroot(3, 6_000, 10_000, false),
                    hroot(2, 4_000, 6_000, true),
                    hroot(1, 2_000, 4_000, false),
                ])
            )
            .unwrap_err(),
            "historical roots listed past historical_roots[1], which removes a leaf before from_timestamp_ms"
        );
        assert_eq!(
            fits(&hist_req, hist_ok(vec![hroot(0, 5_000, 6_000, false)])).unwrap_err(),
            "historical_roots[0] is zero"
        );
        assert_eq!(
            fits(&hist_req, hist_ok(vec![hroot(2, 7_000, 6_000, false)])).unwrap_err(),
            "historical_roots[0] has inverted timestamps (7000 > 6000)"
        );
        assert_eq!(
            fits(
                &hist_req,
                Response {
                    slashed_secrets: vec![[0x77; 32]],
                    ..hist_ok(vec![hroot(2, 5_000, 6_000, false)])
                }
            ),
            Ok(())
        );
        assert_eq!(
            fits(
                &hist_req,
                Response {
                    slashed_secrets: vec![[0; 32]],
                    ..hist_ok(vec![hroot(2, 5_000, 6_000, false)])
                }
            )
            .unwrap_err(),
            "slashed_secrets[0] is zero"
        );
        assert_eq!(
            fits(
                &hist_req,
                Response {
                    slashed_secrets: vec![[0x77; 32]; MAX_SLASHED_SECRETS + 1],
                    ..hist_ok(vec![hroot(2, 5_000, 6_000, false)])
                }
            )
            .unwrap_err(),
            format!(
                "{} slashed secrets answered, at most {MAX_SLASHED_SECRETS} allowed",
                MAX_SLASHED_SECRETS + 1
            )
        );
        // Out-of-order (oldest-first) and duplicate to_lez_block_id historical roots are rejected.
        assert_eq!(
            fits(
                &hist_req,
                hist_ok(vec![
                    hroot(1, 5_000, 6_000, false),
                    hroot(2, 6_000, 10_000, false),
                ])
            )
            .unwrap_err(),
            "historical_roots[1] is not in strictly descending block order (2 after 1)"
        );
        let mut dup_block = hroot(3, 5_000, 6_000, false);
        dup_block.to_lez_block_id = 2;
        assert_eq!(
            fits(
                &hist_req,
                hist_ok(vec![hroot(2, 6_000, 10_000, false), dup_block])
            )
            .unwrap_err(),
            "historical_roots[1] is not in strictly descending block order (2 after 2)"
        );
        // Root starting strictly after to_timestamp_ms is rejected; equal to to_timestamp_ms is ok.
        assert_eq!(
            fits(&hist_req, hist_ok(vec![hroot(4, 10_001, 12_000, false)])).unwrap_err(),
            "historical_roots[0] starts after to_timestamp_ms (10001 > 10000)"
        );
        assert_eq!(
            fits(
                &hist_req,
                Response {
                    truncated: true,
                    ..hist_ok(vec![hroot(4, 10_000, 12_000, false)])
                }
            ),
            Ok(())
        );
        // Unexpected truncated=true is rejected on Roots, MerkleProof, and refusal responses.
        assert_eq!(
            fits(
                &roots,
                Response {
                    truncated: true,
                    ..ok(vec![root(2, false)], None)
                }
            )
            .unwrap_err(),
            "a roots answer is marked truncated"
        );
        assert_eq!(
            fits(
                &proof,
                Response {
                    truncated: true,
                    ..ok(vec![], Some(path_of_5([8; 32])))
                }
            )
            .unwrap_err(),
            "a proof answer is marked truncated"
        );
        assert_eq!(
            fits(
                &roots,
                Response {
                    status: Status::NotReady,
                    truncated: true,
                    ..ok(vec![], None)
                }
            )
            .unwrap_err(),
            "a not_ready answer is marked truncated"
        );
        assert_eq!(
            fits(
                &hist_req,
                Response {
                    status: Status::NotReady,
                    truncated: true,
                    ..ok(vec![], None)
                }
            )
            .unwrap_err(),
            "a not_ready answer is marked truncated"
        );
        assert_eq!(
            fits(
                &proof,
                Response {
                    status: Status::UnknownMembership,
                    truncated: true,
                    ..ok(vec![], None)
                }
            )
            .unwrap_err(),
            "a unknown_membership answer is marked truncated"
        );
    }
}
