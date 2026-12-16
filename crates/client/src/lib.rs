use std::time::Duration;

use auth_vector::ProduceRequestRef;
use paymaster_lp::{self as lp, b64, b64_decode, now_ms, sleep_ms};
use paymaster_wire::envelope::{Certainty, SponsorRequest, SponsorResponse, Status};
use paymaster_wire::service_data_lists;
use serde_json::{json, Value};

const REQUEST_TIMEOUT_MS: i64 = 350_000;
const REQUEST_CALL_TIMEOUT_MS: i32 = 370_000;
const PRODUCE_TIMEOUT_MS: i32 = 120_000;

const DISCO_TIMEOUT_MS: i32 = 30_000;
const NODE_TIMEOUT_MS: i32 = 30_000;
const PEERS_TIMEOUT_MS: i32 = 10_000;

pub const JOIN_WAIT_S: u64 = 20;

/// How a look for providers spends its time: it waits up to `join_wait_ms` for an outbound
/// peer, asking every `join_poll_ms`; then it looks up after each of `lookup_waits_ms` in
/// turn (each wait counted from the end of the lookup before), none starting
/// `lookup_budget_ms` or more after the first, each waiting at most `lookup_timeout_ms`.
#[derive(Clone, Copy, Debug)]
pub struct Schedule {
    pub join_wait_ms: u64,
    pub join_poll_ms: u64,
    pub lookup_waits_ms: &'static [u64],
    pub lookup_budget_ms: u64,
    pub lookup_timeout_ms: i32,
}

/// The allocator's schedule, the one `lookup`, `discover` and `request` keep. With the
/// join wait and one more lookup timeout on top of its budget, a look ends inside the 130 s
/// rln_module waits on discover.
pub const ALLOCATOR_SCHEDULE: Schedule = Schedule {
    join_wait_ms: JOIN_WAIT_S * 1000,
    join_poll_ms: 1_000,
    lookup_waits_ms: &[0, 2_000, 4_000, 8_000],
    lookup_budget_ms: 70_000,
    lookup_timeout_ms: DISCO_TIMEOUT_MS,
};

pub const NO_BOOTSTRAP_PEER: &str = "no bootstrap peer to look for a provider through";

/// The instant, in ms on `paymaster_lp`'s clock, by which a piece of work must be over: no
/// node call of it starts at or after it, and each waits at most the time left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadline {
    pub at_ms: u64,
}

impl Deadline {
    pub fn after(wait: Duration) -> Self {
        let wait = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
        Deadline {
            at_ms: now_ms().saturating_add(wait),
        }
    }

    pub fn left_ms(self) -> u64 {
        self.at_ms.saturating_sub(now_ms())
    }

    pub fn passed(self) -> bool {
        self.left_ms() == 0
    }

    /// The deadline `numerator / denominator` of the time left from now, at most this one.
    pub fn share(self, numerator: u64, denominator: u64) -> Self {
        let now = now_ms();
        let left = u128::from(self.at_ms.saturating_sub(now));
        let part = left * u128::from(numerator.min(denominator)) / u128::from(denominator.max(1));
        Deadline {
            at_ms: now + u64::try_from(part).unwrap_or(0),
        }
    }

    /// `timeout_ms` cut to the time left; an error naming `method` once the time is up.
    pub fn cap(self, method: &str, timeout_ms: i32) -> Result<i32, String> {
        match self.left_ms() {
            0 => Err(format!("{method}: {TIME_UP}")),
            left => Ok(timeout_ms.min(i32::try_from(left).unwrap_or(i32::MAX))),
        }
    }
}

/// What a node call refused by its deadline fails with, after the method's name.
pub const TIME_UP: &str = "not started, the time is up";

fn cap(method: &str, timeout_ms: i32, deadline: Option<Deadline>) -> Result<i32, String> {
    match deadline {
        Some(d) => d.cap(method, timeout_ms),
        None => Ok(timeout_ms),
    }
}

fn call_node_by(
    method: &str,
    args: &Value,
    timeout_ms: i32,
    deadline: Option<Deadline>,
) -> Result<Value, String> {
    lp::call_node(method, args, cap(method, timeout_ms, deadline)?)
}

pub trait ClientAction {
    const CODEC: &'static str;
    const PROVIDER: &'static str = "provider";

    fn grant(&self, result: &[u8], peer_id: &str) -> Result<Value, String>;
}

// An outbound peer count, 0 when none came within the schedule's join wait or before the
// deadline.
fn wait_joined(schedule: &Schedule, deadline: Option<Deadline>) -> Result<usize, String> {
    let mut until = now_ms() + schedule.join_wait_ms;
    if let Some(d) = deadline {
        until = until.min(d.at_ms);
    }
    loop {
        let n = match deadline {
            None => lp::node_outbound_peers()?,
            Some(d) => match d.cap("connectedPeers", PEERS_TIMEOUT_MS) {
                Ok(wait) => lp::node_outbound_peers_within(wait)?,
                Err(_) => return Ok(0),
            },
        };
        let now = now_ms();
        if n > 0 || now >= until {
            return Ok(n);
        }
        sleep_ms(match deadline {
            Some(_) => schedule.join_poll_ms.min(until - now),
            None => schedule.join_poll_ms,
        });
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Candidate {
    pub peer_id: String,
    pub addrs: Vec<String>,
}

impl Candidate {
    pub fn json(&self) -> Value {
        json!({ "peerId": self.peer_id, "addrs": self.addrs })
    }

    /// The inverse of `json`: a non-empty `peerId` and a non-empty `addrs` array of
    /// non-empty strings.
    pub fn from_json(v: &Value) -> Option<Candidate> {
        let peer_id = v.get("peerId")?.as_str()?.trim();
        let addrs = v
            .get("addrs")?
            .as_array()?
            .iter()
            .map(|a| a.as_str().map(str::trim).filter(|a| !a.is_empty()))
            .collect::<Option<Vec<_>>>()?;
        if peer_id.is_empty() || addrs.is_empty() {
            return None;
        }
        Some(Candidate {
            peer_id: peer_id.to_owned(),
            addrs: addrs.into_iter().map(str::to_owned).collect(),
        })
    }
}

pub fn candidates_in(
    reply: &Value,
    service_id: &str,
    scope: &str,
    auth_type: &str,
) -> Vec<Candidate> {
    let mut out = Vec::new();
    for rec in reply.as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let Some(peer_id) = rec.get("peerId").and_then(Value::as_str) else {
            continue;
        };
        let listed = rec
            .get("services")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .filter(|svc| svc.get("id").and_then(Value::as_str) == Some(service_id))
            .filter_map(|svc| svc.get("data").and_then(Value::as_str))
            .filter_map(|d| b64_decode(d).ok())
            .any(|data| service_data_lists(&data, scope, auth_type));
        if !listed {
            continue;
        }
        let addrs: Vec<String> = rec
            .get("addrs")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        if addrs.is_empty() || out.iter().any(|c: &Candidate| c.peer_id == peer_id) {
            continue;
        }
        out.push(Candidate {
            peer_id: peer_id.to_string(),
            addrs,
        });
    }
    out
}

#[derive(Debug, PartialEq)]
pub enum Discovery {
    Unavailable(String),
    NotJoined,
    NoneAdvertising,
    /// No lookup answered (each failed, most often by timing out on a slow DHT walk).
    LookupFailed(String),
    Found(Vec<Candidate>),
}

impl Discovery {
    pub fn message(&self, provider: &str, scope: &str, auth_type: &str) -> String {
        match self {
            Discovery::Unavailable(e) => format!("discovery unavailable: {e}"),
            Discovery::NotJoined => format!(
                "discovery not joined: no connected peer after {}s",
                JOIN_WAIT_S
            ),
            Discovery::NoneAdvertising => {
                format!("no {provider} advertises {scope}/{auth_type}")
            }
            Discovery::LookupFailed(e) => {
                format!("no {provider} found for {scope}/{auth_type}: every lookup failed: {e}")
            }
            Discovery::Found(_) => String::new(),
        }
    }
    // The code is what a caller branches on. A failed lookup says no more than "nobody
    // found this time", so it shares none_advertising, the code callers look again on.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Discovery::Unavailable(_) => Some("unavailable"),
            Discovery::NotJoined => Some("not_joined"),
            Discovery::NoneAdvertising | Discovery::LookupFailed(_) => Some("none_advertising"),
            Discovery::Found(_) => None,
        }
    }
}

fn bootstrap_node(multiaddr: &str) -> Result<Value, String> {
    let (addr, peer_id) = multiaddr
        .rsplit_once("/p2p/")
        .filter(|(addr, peer_id)| !addr.is_empty() && !peer_id.is_empty() && !peer_id.contains('/'))
        .ok_or_else(|| format!("bootstrap peer is not a /p2p/ multiaddr: {multiaddr}"))?;
    Ok(json!({ "peerId": peer_id, "addrs": [addr] }))
}

pub fn node_config(bootstrap_peers: &[String]) -> Result<Value, String> {
    let mut nodes: Vec<Value> = Vec::new();
    for peer in bootstrap_peers {
        let node = bootstrap_node(peer)?;
        if !nodes.iter().any(|seen| seen["peerId"] == node["peerId"]) {
            nodes.push(node);
        }
    }
    Ok(json!({ "bootstrapNodes": nodes }))
}

pub fn bring_node_up(bootstrap_peers: &[String]) -> Result<(), String> {
    node_up(bootstrap_peers, None)
}

/// `bring_node_up` held to `deadline`.
pub fn bring_node_up_by(bootstrap_peers: &[String], deadline: Deadline) -> Result<(), String> {
    node_up(bootstrap_peers, Some(deadline))
}

fn node_up(bootstrap_peers: &[String], deadline: Option<Deadline>) -> Result<(), String> {
    let config = node_config(bootstrap_peers)?;
    let create = json!([config.to_string()]);
    match call_node_by("createNode", &create, NODE_TIMEOUT_MS, deadline) {
        Ok(_) => {}
        Err(e) if e.contains("already created") => {}
        Err(e) => return Err(e),
    }
    match call_node_by("start", &json!([]), NODE_TIMEOUT_MS, deadline) {
        Err(e) if !e.to_lowercase().contains("timeout") => Err(e),
        _ => Ok(()),
    }
}

fn node_for_discovery(bootstrap_peers: &[String]) -> Result<(), String> {
    if bootstrap_peers.is_empty() {
        return Err(NO_BOOTSTRAP_PEER.to_owned());
    }
    bring_node_up(bootstrap_peers)
}

pub fn lookup(
    service_id: &str,
    scope: &str,
    auth_type: &str,
    bootstrap_peers: &[String],
) -> (Discovery, usize) {
    if let Err(e) = node_for_discovery(bootstrap_peers) {
        return (Discovery::Unavailable(e), 0);
    }
    look(service_id, scope, auth_type)
}

fn look(service_id: &str, scope: &str, auth_type: &str) -> (Discovery, usize) {
    look_with(service_id, scope, auth_type, &ALLOCATOR_SCHEDULE, None)
}

/// The providers advertising `(scope, auth_type)` under `service_id`, looked for on a node
/// that is up (`bring_node_up_by`) as `schedule` says, held to `deadline`. A look the
/// deadline cut short before any lookup answered is `LookupFailed`, its error ending in
/// `TIME_UP` or the lookup's own timeout.
pub fn look_by(
    service_id: &str,
    scope: &str,
    auth_type: &str,
    schedule: &Schedule,
    deadline: Deadline,
) -> (Discovery, usize) {
    look_with(service_id, scope, auth_type, schedule, Some(deadline))
}

fn look_with(
    service_id: &str,
    scope: &str,
    auth_type: &str,
    schedule: &Schedule,
    deadline: Option<Deadline>,
) -> (Discovery, usize) {
    let register = "discoRegisterInterest";
    let register_wait = match cap(register, DISCO_TIMEOUT_MS, deadline) {
        Ok(wait) => wait,
        Err(e) => return (Discovery::LookupFailed(e), 0),
    };
    if let Err(e) = lp::call_node(register, &json!([service_id]), register_wait) {
        return (Discovery::Unavailable(e), 0);
    }
    if let Err(e) = cap("connectedPeers", PEERS_TIMEOUT_MS, deadline) {
        return (Discovery::LookupFailed(e), 0);
    }
    let peers = match wait_joined(schedule, deadline) {
        Ok(0) => return (Discovery::NotJoined, 0),
        Ok(n) => n,
        Err(e) => return (Discovery::Unavailable(e), 0),
    };
    let first = now_ms();
    let mut failed: Option<String> = None;
    let mut answered = false;
    for &wait in schedule.lookup_waits_ms {
        if wait > 0 {
            if deadline.is_some_and(|d| now_ms() + wait >= d.at_ms) {
                break;
            }
            sleep_ms(wait);
            if now_ms() >= first + schedule.lookup_budget_ms {
                break;
            }
        }
        let wait = match cap("discoLookup", schedule.lookup_timeout_ms, deadline) {
            Ok(wait) => wait,
            Err(e) => {
                failed = Some(e);
                break;
            }
        };
        let reply = match lp::call_node("discoLookup", &json!([service_id, ""]), wait) {
            Ok(r) => r,
            Err(e) => {
                failed = Some(e);
                continue;
            }
        };
        answered = true;
        let found = candidates_in(&reply, service_id, scope, auth_type);
        if !found.is_empty() {
            return (Discovery::Found(found), peers);
        }
    }
    match failed {
        Some(e) if !answered => (Discovery::LookupFailed(e), peers),
        _ => (Discovery::NoneAdvertising, peers),
    }
}

pub fn discover<A: ClientAction>(
    scope: &str,
    auth_type: &str,
    bootstrap_peers: &[String],
) -> Result<Value, String> {
    let (outcome, peers) = lookup(A::CODEC, scope, auth_type, bootstrap_peers);
    let candidates = match &outcome {
        Discovery::Unavailable(_) => return Err(outcome.message(A::PROVIDER, scope, auth_type)),
        Discovery::Found(c) => c.iter().map(Candidate::json).collect::<Vec<_>>(),
        Discovery::NotJoined | Discovery::NoneAdvertising | Discovery::LookupFailed(_) => {
            Vec::new()
        }
    };
    let mut out = json!({
        "serviceId": A::CODEC,
        "candidates": candidates,
        "joined": outcome != Discovery::NotJoined,
        "peers": peers,
    });
    if let Discovery::LookupFailed(e) = &outcome {
        out["lookupError"] = json!(e);
    }
    Ok(out)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    NoProvider,
    Refused,
    NotSubmitted,
    Unconfirmed,
    Failed,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::NoProvider => "no_provider",
            Kind::Refused => "refused",
            Kind::NotSubmitted => "not_submitted",
            Kind::Unconfirmed => "unconfirmed",
            Kind::Failed => "failed",
        }
    }
}

#[derive(Debug)]
pub struct Failure {
    pub kind: Kind,
    pub error: String,
    pub provider: Option<(String, bool)>,
    pub code: Option<String>,
    pub discovery: Option<&'static str>,
    pub certainty: Certainty,
    pub retryable: Option<bool>,
}

impl Failure {
    pub fn json(&self, peer_key: &str) -> Value {
        let mut out = json!({
            "kind": self.kind.as_str(),
            "error": self.error,
            "certainty": self.certainty.as_str(),
        });
        if let Some(retryable) = self.retryable {
            out["retryable"] = json!(retryable);
        }
        if let Some((peer, discovered)) = &self.provider {
            out[peer_key] = json!(peer);
            out["discovered"] = json!(discovered);
        }
        if let Some(code) = &self.code {
            out["reason"] = json!(code);
        }
        if self.kind == Kind::Unconfirmed {
            out["unconfirmed"] = json!(true);
        }
        if let Some(why) = self.discovery {
            out["discovery"] = json!(why);
        }
        out
    }
}

struct Ended {
    kind: Kind,
    message: String,
    code: Option<String>,
    certainty: Certainty,
    retryable: Option<bool>,
    replied: bool,
    next: bool,
}

impl Ended {
    fn unreached(message: String) -> Self {
        Ended {
            kind: Kind::NoProvider,
            message,
            code: None,
            certainty: Certainty::DefinitelyNotSubmitted,
            retryable: Some(true),
            replied: false,
            next: true,
        }
    }

    fn unconfirmed_read(message: String, timeout: bool) -> Self {
        Ended {
            kind: Kind::Unconfirmed,
            message,
            code: Some(if timeout { "timeout" } else { "read_failed" }.to_owned()),
            certainty: Certainty::OutcomeUnknown,
            retryable: Some(true),
            replied: false,
            next: false,
        }
    }

    fn broken(message: String) -> Self {
        Ended {
            kind: Kind::Failed,
            message,
            code: None,
            certainty: Certainty::DefinitelyNotSubmitted,
            retryable: Some(false),
            replied: false,
            next: false,
        }
    }
}

fn is_timeout(error: &str) -> bool {
    let lower = error.to_lowercase();
    lower.contains("timeout") || lower.contains("timed out")
}

fn ask<A: ClientAction, M: AsRef<str>>(
    action: &A,
    peer_id: &str,
    addrs: &[M],
    req: &SponsorRequest,
    request_b64: &str,
) -> Result<Value, Ended> {
    let mut pr_args = json!({
        "peerId": peer_id,
        "multiaddrs": null,
        "proto": A::CODEC,
        "requestB64": request_b64,
        "timeoutMs": REQUEST_TIMEOUT_MS,
    });
    pr_args["multiaddrs"] = addrs.iter().map(|a| a.as_ref()).collect();
    let pr = match lp::call_node(
        "protocolRequest",
        &json!([pr_args.to_string()]),
        REQUEST_CALL_TIMEOUT_MS,
    ) {
        Ok(v) => v,
        Err(e)
            if e.contains("dial failed")
                || e.contains("dial returned no stream")
                || e.contains("write failed") =>
        {
            return Err(Ended::unreached(e))
        }
        Err(e) if e.contains("read failed") => {
            let timeout = is_timeout(&e);
            return Err(Ended::unconfirmed_read(e, timeout));
        }
        Err(e) if is_timeout(&e) => {
            return Err(Ended::unconfirmed_read(
                format!("{e} (REQUEST_CALL_TIMEOUT_MS={REQUEST_CALL_TIMEOUT_MS}ms)"),
                true,
            ));
        }
        Err(e) => return Err(Ended::broken(e)),
    };
    let resp_b64 = pr
        .get("responseB64")
        .and_then(Value::as_str)
        .ok_or_else(|| Ended::broken(format!("protocolRequest: no responseB64 in {pr}")))?;
    let frame = b64_decode(resp_b64).map_err(Ended::broken)?;
    let resp = SponsorResponse::decode(&frame).map_err(Ended::broken)?;
    if resp.request_id != req.request_id {
        return Err(Ended::broken(format!(
            "{} response requestId mismatch",
            A::PROVIDER
        )));
    }
    let replied = |kind: Kind,
                   next: bool,
                   certainty: Certainty,
                   retryable: Option<bool>,
                   message: Option<String>,
                   code: Option<String>| Ended {
        kind,
        message: message.unwrap_or_else(|| format!("{} gave no reason", A::PROVIDER)),
        code,
        certainty,
        retryable,
        replied: true,
        next,
    };
    match resp.status {
        Status::Granted => {
            let unusable = |why: String| {
                replied(
                    Kind::Failed,
                    false,
                    Certainty::DefinitelyNotSubmitted,
                    Some(false),
                    Some(why),
                    None,
                )
            };
            let result = resp
                .result
                .ok_or_else(|| unusable(format!("{} granted without a result", A::PROVIDER)))?;
            action.grant(&result, peer_id).map_err(unusable)
        }
        Status::Refused => Err(replied(
            Kind::Refused,
            true,
            Certainty::DefinitelyNotSubmitted,
            Some(resp.retryable.unwrap_or(false)),
            resp.message,
            resp.code,
        )),
        Status::NotSubmitted => Err(replied(
            Kind::NotSubmitted,
            true,
            Certainty::DefinitelyNotSubmitted,
            resp.retryable,
            resp.message,
            None,
        )),
        Status::Unconfirmed => Err(replied(
            Kind::Unconfirmed,
            false,
            Certainty::OutcomeUnknown,
            Some(resp.retryable.unwrap_or(true)),
            resp.message,
            None,
        )),
    }
}

pub fn auth_payload<'a>(
    args: &'a Value,
    domain: &str,
    action: &[u8; 32],
) -> Result<(&'a str, Vec<u8>), String> {
    let auth_type = args.get("authType").and_then(Value::as_str).unwrap_or("");
    let payload_hex = args
        .get("authPayload")
        .and_then(Value::as_str)
        .unwrap_or("");
    let provider = args
        .get("authProvider")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !payload_hex.is_empty() && !provider.is_empty() {
        return Err("authPayload and authProvider are mutually exclusive".into());
    }
    if auth_type.is_empty() && (!payload_hex.is_empty() || !provider.is_empty()) {
        return Err("authPayload/authProvider need an explicit authType".into());
    }
    if provider.is_empty() {
        let payload = hex::decode(payload_hex.trim_start_matches("0x"))
            .map_err(|e| format!("authPayload hex: {e}"))?;
        return Ok((auth_type, payload));
    }
    let prod_req = ProduceRequestRef {
        auth_type,
        domain,
        action_hex: &hex::encode(action),
        args: args.get("authArgs"),
    };
    let prod_json =
        serde_json::to_string(&prod_req).map_err(|e| format!("produce request: {e}"))?;
    let reply = lp::call_module_json(
        provider,
        auth_vector::PRODUCE_METHOD,
        &json!([prod_json]),
        PRODUCE_TIMEOUT_MS,
    )?;
    let reply = auth_vector::parse_produce_reply(&reply)
        .map_err(|e| format!("auth provider {provider}: {e}"))?;
    let payload = hex::decode(reply.payload_hex.trim_start_matches("0x"))
        .map_err(|e| format!("auth provider payload hex: {e}"))?;
    Ok((auth_type, payload))
}

pub struct Route<'a> {
    pub discover: bool,
    pub configured: Option<(&'a str, &'a str)>,
    pub spread: usize,
    pub bootstrap_peers: &'a [String],
    /// Candidates the caller found by a `discover` for the same scope and auth type: with
    /// `discover`, asked in place of a new lookup, as found ones are.
    pub found: Option<&'a [Candidate]>,
}

pub fn request<A: ClientAction>(
    action: &A,
    route: &Route<'_>,
    req: &SponsorRequest,
) -> Result<Value, Failure> {
    let request_b64 = b64(&req.encode());
    let auth_type = String::from_utf8_lossy(&req.authentication_type);
    let mut tried: Vec<String> = Vec::new();
    let mut last: Option<(String, Ended)> = None;
    let mut discovery = None;
    let node = node_for_discovery(route.bootstrap_peers);
    if let (true, Some(scope)) = (route.discover, req.scope.as_deref()) {
        let outcome = match (&node, route.found) {
            (Ok(()), Some([])) => Discovery::NoneAdvertising,
            (Ok(()), Some(found)) => Discovery::Found(found.to_vec()),
            (Ok(()), None) => look(A::CODEC, scope, &auth_type).0,
            (Err(e), _) => Discovery::Unavailable(e.clone()),
        };
        match outcome {
            Discovery::Found(mut found) => {
                let at = route.spread % found.len();
                found.rotate_left(at);
                for c in found {
                    match ask(action, &c.peer_id, &c.addrs, req, &request_b64) {
                        Ok(mut out) => {
                            out["discovered"] = json!(true);
                            return Ok(out);
                        }
                        Err(ended) if ended.next => {
                            tried.push(format!("{}: {}", c.peer_id, ended.message));
                            last = ended.replied.then_some((c.peer_id, ended));
                        }
                        Err(ended) => {
                            return Err(Failure {
                                kind: ended.kind,
                                error: format!("{}: {}", c.peer_id, ended.message),
                                provider: ended.replied.then_some((c.peer_id, true)),
                                code: ended.code,
                                discovery: None,
                                certainty: ended.certainty,
                                retryable: ended.retryable,
                            });
                        }
                    }
                }
            }
            outcome => {
                tried.push(outcome.message(A::PROVIDER, scope, &auth_type));
                discovery = outcome.code();
            }
        }
    }
    if let Some((peer_id, multiaddr)) = route.configured {
        let up = if route.bootstrap_peers.is_empty() {
            bring_node_up(route.bootstrap_peers)
        } else {
            node
        };
        if let Err(e) = up {
            tried.insert(0, e);
            return Err(Failure {
                kind: Kind::NoProvider,
                error: tried.join("; before that: "),
                provider: None,
                code: None,
                discovery,
                certainty: Certainty::DefinitelyNotSubmitted,
                retryable: Some(discovery != Some("unavailable")),
            });
        }
        return match ask(action, peer_id, &[multiaddr], req, &request_b64) {
            Ok(mut out) => {
                out["discovered"] = json!(false);
                Ok(out)
            }
            Err(ended) => Err(Failure {
                kind: ended.kind,
                error: if tried.is_empty() {
                    ended.message
                } else {
                    format!("{}; before that: {}", ended.message, tried.join("; "))
                },
                provider: ended.replied.then(|| (peer_id.to_owned(), false)),
                code: ended.code,
                discovery: discovery.filter(|_| ended.kind == Kind::NoProvider),
                certainty: ended.certainty,
                retryable: ended.retryable,
            }),
        };
    }
    let error = format!(
        "no {} granted and none is configured: {}",
        A::PROVIDER,
        tried.join("; ")
    );
    Err(match last {
        Some((peer, ended)) => Failure {
            kind: ended.kind,
            error,
            provider: Some((peer, true)),
            code: ended.code,
            discovery: None,
            certainty: ended.certainty,
            retryable: ended.retryable,
        },
        None => Failure {
            kind: Kind::NoProvider,
            error,
            provider: None,
            code: None,
            discovery,
            certainty: Certainty::DefinitelyNotSubmitted,
            retryable: Some(discovery != Some("unavailable")),
        },
    })
}

#[cfg(test)]
mod tests {
    use paymaster_lp::now_s;
    use paymaster_wire::service_data;

    use super::*;

    struct Toy;

    impl ClientAction for Toy {
        const CODEC: &'static str = "/test/toy/1.0.0";

        fn grant(&self, result: &[u8], peer_id: &str) -> Result<Value, String> {
            let got = std::str::from_utf8(result).map_err(|e| e.to_string())?;
            Ok(json!({ "by": peer_id, "got": got }))
        }
    }

    const SCOPE: &str = "s1";

    fn req() -> SponsorRequest {
        SponsorRequest {
            request_id: "r".into(),
            action_kind: "toy/do".into(),
            action: b"x".to_vec(),
            scope: Some(SCOPE.into()),
            ..Default::default()
        }
    }

    #[derive(Clone)]
    enum Answer {
        Dial,
        Error(&'static str),
        Reply(Status, Option<&'static str>, Option<&'static str>),
        Frame(Vec<u8>),
    }

    fn granted() -> Answer {
        Answer::Reply(Status::Granted, None, None)
    }

    fn scripted(peers: usize, records: Value, answer: Answer) {
        lp::fake::install(Box::new(move |_, method, _| match method {
            "createNode" | "start" => Ok(json!(true)),
            "discoRegisterInterest" => Ok(json!(true)),
            "connectedPeers" => Ok(json!((0..peers)
                .map(|i| format!("P{i}"))
                .collect::<Vec<_>>())),
            "discoLookup" => Ok(records.clone()),
            "protocolRequest" => {
                let frame = match &answer {
                    Answer::Dial => return Err("protocolRequest: dial failed".into()),
                    Answer::Error(e) => return Err((*e).into()),
                    Answer::Frame(f) => f.clone(),
                    Answer::Reply(status, message, code) => SponsorResponse {
                        request_id: "r".into(),
                        status: *status,
                        message: message.map(str::to_owned),
                        result: (*status == Status::Granted).then(|| b"ok".to_vec()),
                        code: code.map(str::to_owned),
                        retryable: None,
                    }
                    .encode(),
                };
                Ok(json!({ "responseB64": b64(&frame) }))
            }
            m => Err(format!("unscripted {m}")),
        }));
    }

    fn advertising(peers: &[&str], auth_type: &str) -> Value {
        let data = service_data(&[(SCOPE, auth_type)]).unwrap();
        peers
            .iter()
            .map(|peer| {
                json!({ "peerId": peer, "seqNo": 1, "addrs": ["/ip4/127.0.0.1/tcp/1"],
                        "services": [{ "id": Toy::CODEC, "data": b64(data.as_bytes()) }] })
            })
            .collect()
    }

    #[test]
    fn a_lookup_reply_yields_the_providers_advertising_the_pair() {
        let (d, m) = (hex::encode([0xd; 32]), hex::encode([0xa; 32]));
        let data = service_data(&[(d.as_str(), "peer-any")]).unwrap();
        let rec = |peer: &str, data: &str, addrs: Value| {
            json!({ "peerId": peer, "seqNo": 1, "addrs": addrs,
                    "services": [{ "id": Toy::CODEC, "data": b64(data.as_bytes()) }] })
        };
        let reply = json!([
            rec("A", &data, json!(["/ip4/127.0.0.1/tcp/1"])),
            rec("B", &data, json!([])),
            rec("A", &data, json!(["/ip4/127.0.0.1/tcp/2"])),
            rec("C", "zzzz", json!(["/ip4/127.0.0.1/tcp/3"])),
            json!({ "peerId": "D", "addrs": ["/ip4/127.0.0.1/tcp/4"],
                    "services": [{ "id": "/other", "data": b64(data.as_bytes()) }] }),
        ]);
        let found =
            |scope: &str, auth_type: &str| candidates_in(&reply, Toy::CODEC, scope, auth_type);
        assert_eq!(
            found(&d, "peer-any"),
            [Candidate {
                peer_id: "A".into(),
                addrs: vec!["/ip4/127.0.0.1/tcp/1".into()]
            }]
        );
        assert!(found(&m, "peer-any").is_empty());
        assert!(found(&d, "eth-allowlist").is_empty());
        assert!(candidates_in(&json!([]), Toy::CODEC, &d, "peer-any").is_empty());
        assert!(candidates_in(&json!(null), Toy::CODEC, &d, "peer-any").is_empty());
    }

    #[test]
    fn a_lookup_says_why_it_found_nobody() {
        let t = "peer-any";
        let look = || lookup(Toy::CODEC, SCOPE, t, &peers());

        lp::fake::install(Box::new(|_, m, _| match m {
            "createNode" | "start" => Ok(json!(true)),
            m => Err(format!("{m}: service discovery not mounted")),
        }));
        let (d, _) = look();
        assert_eq!(
            d.message("provider", SCOPE, t),
            "discovery unavailable: discoRegisterInterest: service discovery not mounted"
        );
        assert_eq!(d.code(), Some("unavailable"));

        scripted(0, json!([]), granted());
        assert_eq!(look(), (Discovery::NotJoined, 0));
        assert_eq!(
            Discovery::NotJoined.message("provider", SCOPE, t),
            "discovery not joined: no connected peer after 20s"
        );
        assert_eq!(now_s(), lp::fake::START_S + JOIN_WAIT_S);
        assert!(!lp::fake::methods().iter().any(|m| m == "discoLookup"));

        scripted(2, json!([]), granted());
        assert_eq!(look(), (Discovery::NoneAdvertising, 2));
        assert_eq!(
            Discovery::NoneAdvertising.message("provider", SCOPE, t),
            "no provider advertises s1/peer-any"
        );
        assert_eq!(
            lp::fake::methods()
                .iter()
                .filter(|m| *m == "discoLookup")
                .count(),
            ALLOCATOR_SCHEDULE.lookup_waits_ms.len()
        );
        assert_eq!(now_s(), lp::fake::START_S + 2 + 4 + 8);

        scripted(1, advertising(&["A"], t), granted());
        assert_eq!(
            look(),
            (
                Discovery::Found(vec![Candidate {
                    peer_id: "A".into(),
                    addrs: vec!["/ip4/127.0.0.1/tcp/1".into()]
                }]),
                1
            )
        );
        assert_eq!(
            lp::fake::calls()[3],
            (
                "connectedPeers".to_string(),
                json!([lp::PEER_DIRECTION_OUTBOUND])
            )
        );

        scripted(0, json!([]), granted());
        assert_eq!(
            discover::<Toy>(SCOPE, "", &peers()).unwrap(),
            json!({ "serviceId": Toy::CODEC, "candidates": [], "joined": false, "peers": 0 })
        );
        lp::fake::install(Box::new(|_, m, _| Err(format!("{m}: libp2p down"))));
        assert_eq!(
            discover::<Toy>(SCOPE, "", &peers()).unwrap_err(),
            "discovery unavailable: createNode: libp2p down"
        );
        lp::fake::clear();
    }

    #[test]
    fn the_allocator_look_keeps_its_waits() {
        scripted(2, json!([]), granted());
        assert_eq!(
            lookup(Toy::CODEC, SCOPE, "", &peers()),
            (Discovery::NoneAdvertising, 2)
        );
        let waits: Vec<(String, i32)> = lp::fake::methods()
            .into_iter()
            .zip(lp::fake::timeouts())
            .collect();
        let at = |m: &str, w: i32| (m.to_owned(), w);
        assert_eq!(
            waits,
            [
                at("createNode", 30_000),
                at("start", 30_000),
                at("discoRegisterInterest", 30_000),
                at("connectedPeers", 10_000),
                at("discoLookup", 30_000),
                at("discoLookup", 30_000),
                at("discoLookup", 30_000),
                at("discoLookup", 30_000),
            ]
        );
        lp::fake::clear();
    }

    #[test]
    fn a_deadline_cuts_waits_and_refuses_calls_at_it() {
        scripted(1, json!([]), granted());
        let d = Deadline::after(Duration::from_millis(5_000));
        assert_eq!(d.at_ms, lp::fake::START_S * 1000 + 5_000);
        assert_eq!(d.cap("m", 30_000), Ok(5_000));
        assert_eq!(d.cap("m", 1_000), Ok(1_000));
        assert_eq!(d.share(1, 2).left_ms(), 2_500);
        assert_eq!(d.share(3, 4).left_ms(), 3_750);
        assert_eq!(d.share(5, 4), d);
        lp::fake::advance_ms(4_000);
        assert_eq!(d.share(1, 2).left_ms(), 500);
        assert!(!d.passed());
        lp::fake::advance_ms(1_000);
        assert!(d.passed());
        assert_eq!(d.cap("m", 30_000), Err(format!("m: {TIME_UP}")));
        assert_eq!(
            bring_node_up_by(&peers(), d),
            Err(format!("createNode: {TIME_UP}"))
        );
        assert_eq!(
            look_by(Toy::CODEC, SCOPE, "", &ALLOCATOR_SCHEDULE, d),
            (
                Discovery::LookupFailed(format!("discoRegisterInterest: {TIME_UP}")),
                0
            )
        );
        assert!(lp::fake::calls().is_empty());
        lp::fake::clear();
    }

    const TIMED_OUT: &str = "discoLookup: Failed to lookup: timeout";

    // A node with one peer whose lookups answer from `lookups` in turn, the last one
    // for every later call; an Err lookup takes `fail_s` seconds of the fake clock.
    fn lookups_in_turn(lookups: Vec<Result<Value, String>>, fail_s: u64) {
        let next = std::sync::atomic::AtomicUsize::new(0);
        lp::fake::install(Box::new(move |_, m, _| match m {
            "createNode" | "start" | "discoRegisterInterest" => Ok(json!(true)),
            "connectedPeers" => Ok(json!(["P0"])),
            "discoLookup" => {
                let at = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let answer = lookups[at.min(lookups.len() - 1)].clone();
                if answer.is_err() {
                    lp::fake::advance(fail_s);
                }
                answer
            }
            m => Err(format!("unscripted {m}")),
        }));
    }

    fn lookups_made() -> usize {
        lp::fake::methods()
            .iter()
            .filter(|m| *m == "discoLookup")
            .count()
    }

    #[test]
    fn a_failed_lookup_is_tried_again_and_ends_as_a_miss() {
        let t = "peer-any";
        let look = || lookup(Toy::CODEC, SCOPE, t, &peers());
        let failed = || Discovery::LookupFailed(TIMED_OUT.into());

        lookups_in_turn(vec![Err(TIMED_OUT.into())], 0);
        assert_eq!(look(), (failed(), 1));
        assert_eq!(lookups_made(), 4);
        assert_eq!(failed().code(), Some("none_advertising"));
        assert_eq!(
            failed().message("provider", SCOPE, t),
            format!("no provider found for s1/peer-any: every lookup failed: {TIMED_OUT}")
        );

        // Each lookup times out after 30 s: none starts 70 s or more after the first.
        lookups_in_turn(vec![Err(TIMED_OUT.into())], 30);
        assert_eq!(look(), (failed(), 1));
        assert_eq!(lookups_made(), 3);
        assert_eq!(now_s(), lp::fake::START_S + 30 + 2 + 30 + 4 + 30 + 8);

        lookups_in_turn(vec![Err(TIMED_OUT.into()), Ok(advertising(&["A"], t))], 30);
        assert!(matches!(look(), (Discovery::Found(c), 1) if c.len() == 1));
        assert_eq!(lookups_made(), 2);

        lookups_in_turn(vec![Err(TIMED_OUT.into()), Ok(json!([]))], 0);
        assert_eq!(look(), (Discovery::NoneAdvertising, 1));

        lookups_in_turn(vec![Err(TIMED_OUT.into())], 0);
        assert_eq!(
            discover::<Toy>(SCOPE, t, &peers()).unwrap(),
            json!({ "serviceId": Toy::CODEC, "candidates": [], "joined": true, "peers": 1,
                    "lookupError": TIMED_OUT })
        );

        let peers = peers();
        let discovering = Route {
            discover: true,
            configured: None,
            spread: 0,
            bootstrap_peers: &peers,
            found: None,
        };
        lookups_in_turn(vec![Err(TIMED_OUT.into())], 0);
        let f = request(&Toy, &discovering, &req())
            .unwrap_err()
            .json("peer");
        assert_eq!(f["kind"], "no_provider");
        assert_eq!(f["discovery"], "none_advertising");
        assert!(
            f["error"].as_str().unwrap().ends_with(TIMED_OUT),
            "{}",
            f["error"]
        );
        lp::fake::clear();
    }

    fn peers() -> Vec<String> {
        vec![
            "/dns4/a.example/tcp/30303/p2p/PeerA".to_string(),
            "/ip4/10.0.0.2/tcp/1/p2p/PeerB".to_string(),
        ]
    }

    #[test]
    fn a_node_config_names_each_given_peer_once() {
        let mut given = peers();
        given.push("/ip4/9.9.9.9/tcp/9/p2p/PeerB".to_string());
        assert_eq!(
            node_config(&given).unwrap(),
            json!({
                "bootstrapNodes": [
                    { "peerId": "PeerA", "addrs": ["/dns4/a.example/tcp/30303"] },
                    { "peerId": "PeerB", "addrs": ["/ip4/10.0.0.2/tcp/1"] },
                ],
            })
        );
        assert_eq!(node_config(&[]).unwrap(), json!({ "bootstrapNodes": [] }));
        for bad in [
            "/ip4/10.0.0.2/tcp/1",
            "/p2p/PeerA",
            "/ip4/1.1.1.1/tcp/1/p2p/",
        ] {
            let e = node_config(&[bad.to_string()]).unwrap_err();
            assert!(e.contains("not a /p2p/ multiaddr"), "{bad}: {e}");
        }
    }

    fn with_node(create: Result<Value, String>, start: Result<Value, String>) {
        lp::fake::install(Box::new(move |_, method, _| match method {
            "createNode" => create.clone(),
            "start" => start.clone(),
            "discoRegisterInterest" => Ok(json!(true)),
            "connectedPeers" => Ok(json!(["P0"])),
            "discoLookup" => Ok(advertising(&["A"], "peer-any")),
            m => Err(format!("unscripted {m}")),
        }));
    }

    #[test]
    fn a_lookup_with_peers_brings_the_node_up_first() {
        let look = || lookup(Toy::CODEC, SCOPE, "peer-any", &peers()).0;
        let found = |d: &Discovery| matches!(d, Discovery::Found(c) if c.len() == 1);

        with_node(Ok(json!(true)), Ok(json!(true)));
        assert!(found(&look()));
        let calls = lp::fake::calls();
        assert_eq!(
            lp::fake::methods()[..3],
            ["createNode", "start", "discoRegisterInterest"]
        );
        let config: Value = serde_json::from_str(calls[0].1[0].as_str().unwrap()).unwrap();
        assert_eq!(config.as_object().unwrap().len(), 1);
        assert_eq!(
            config["bootstrapNodes"][0],
            json!({ "peerId": "PeerA", "addrs": ["/dns4/a.example/tcp/30303"] })
        );
        assert_eq!(calls[1].1, json!([]));

        with_node(
            Err("createNode: node already created".into()),
            Ok(json!(true)),
        );
        assert!(found(&look()));
        assert_eq!(lp::fake::methods()[1], "start");

        with_node(
            Ok(json!(true)),
            Err("start: Failed to start libp2p: timeout".into()),
        );
        assert!(found(&look()));

        with_node(Err("createNode: bad transport".into()), Ok(json!(true)));
        assert_eq!(
            look(),
            Discovery::Unavailable("createNode: bad transport".into())
        );
        assert_eq!(lp::fake::methods(), ["createNode"]);

        with_node(Ok(json!(true)), Err("start: no listen address".into()));
        assert_eq!(
            look(),
            Discovery::Unavailable("start: no listen address".into())
        );

        with_node(Ok(json!(true)), Ok(json!(true)));
        assert_eq!(
            lookup(Toy::CODEC, SCOPE, "peer-any", &[]).0,
            Discovery::Unavailable(NO_BOOTSTRAP_PEER.into())
        );

        let bad = vec!["/ip4/10.0.0.2/tcp/1".to_string()];
        let (d, _) = lookup(Toy::CODEC, SCOPE, "peer-any", &bad);
        assert_eq!(d.code(), Some("unavailable"));
        assert!(lp::fake::methods().is_empty());
        lp::fake::clear();
    }

    #[test]
    fn a_request_with_peers_brings_the_node_up_before_it_asks() {
        let peers = peers();
        let direct = Route {
            discover: false,
            configured: Some(("G", "/m")),
            spread: 0,
            bootstrap_peers: &peers,
            found: None,
        };
        lp::fake::install(Box::new(|_, method, _| match method {
            "createNode" | "start" => Ok(json!(true)),
            "protocolRequest" => Ok(json!({ "responseB64": b64(&SponsorResponse {
                request_id: "r".into(),
                status: Status::Granted,
                message: None,
                result: Some(b"ok".to_vec()),
                code: None,
                retryable: None,
            }
            .encode()) })),
            m => Err(format!("unscripted {m}")),
        }));
        assert_eq!(
            request(&Toy, &direct, &req()).unwrap(),
            json!({ "by": "G", "got": "ok", "discovered": false })
        );
        assert_eq!(
            lp::fake::methods(),
            ["createNode", "start", "protocolRequest"]
        );

        let discovering = Route {
            discover: true,
            configured: None,
            spread: 0,
            bootstrap_peers: &peers,
            found: None,
        };
        lp::fake::install(Box::new(|_, method, _| match method {
            "createNode" => Err("createNode: bad transport".into()),
            m => Err(format!("unscripted {m}")),
        }));
        let f = request(&Toy, &discovering, &req()).unwrap_err();
        assert_eq!(f.json("peer")["kind"], "no_provider");
        assert_eq!(f.json("peer")["discovery"], "unavailable");
        assert_eq!(lp::fake::methods(), ["createNode"]);
        lp::fake::clear();
    }

    #[test]
    fn providers_are_asked_in_turn_until_one_acts_on_the_request() {
        let peers = peers();
        let route = |configured| Route {
            discover: true,
            configured,
            spread: 1,
            bootstrap_peers: &peers,
            found: None,
        };
        let asked = || {
            lp::fake::calls()
                .into_iter()
                .filter(|(m, _)| m == "protocolRequest")
                .map(|(_, a)| {
                    let args: Value = serde_json::from_str(a[0].as_str().unwrap()).unwrap();
                    assert_eq!(args["proto"], Toy::CODEC);
                    assert_eq!(args["requestB64"], b64(&req().encode()));
                    args["peerId"].as_str().unwrap().to_string()
                })
                .collect::<Vec<_>>()
        };

        scripted(1, advertising(&["A", "B"], ""), granted());
        assert_eq!(
            request(&Toy, &route(None), &req()).unwrap(),
            json!({ "by": "B", "got": "ok", "discovered": true })
        );
        assert_eq!(asked(), ["B"]);

        let refuse = Answer::Reply(Status::Refused, Some("denied"), Some("auth_rejected"));
        scripted(1, advertising(&["A", "B"], ""), refuse);
        let f = request(&Toy, &route(Some(("G", "/m"))), &req()).unwrap_err();
        assert_eq!(asked(), ["B", "A", "G"]);
        assert_eq!(
            f.json("peer"),
            json!({
                "kind": "refused",
                "reason": "auth_rejected",
                "error": "denied; before that: B: denied; A: denied",
                "peer": "G",
                "discovered": false,
                "certainty": "not_submitted",
                "retryable": false,
            })
        );

        scripted(
            1,
            advertising(&["A", "B"], ""),
            Answer::Reply(Status::NotSubmitted, Some("no funds"), None),
        );
        let f = request(&Toy, &route(None), &req()).unwrap_err();
        assert_eq!(asked(), ["B", "A"]);
        assert_eq!(
            f.json("peer"),
            json!({
                "kind": "not_submitted",
                "error": "no provider granted and none is configured: B: no funds; A: no funds",
                "peer": "A",
                "discovered": true,
                "certainty": "not_submitted",
            })
        );

        scripted(
            1,
            advertising(&["A", "B"], ""),
            Answer::Reply(Status::Unconfirmed, Some("not on chain"), None),
        );
        let f = request(&Toy, &route(Some(("G", "/m"))), &req()).unwrap_err();
        assert_eq!(asked(), ["B"]);
        assert_eq!(
            f.json("peer"),
            json!({
                "kind": "unconfirmed",
                "error": "B: not on chain",
                "peer": "B",
                "discovered": true,
                "unconfirmed": true,
                "certainty": "unknown",
                "retryable": true,
            })
        );

        scripted(1, advertising(&["A"], ""), Answer::Dial);
        let f = request(&Toy, &route(None), &req()).unwrap_err();
        assert_eq!(
            f.json("peer"),
            json!({
                "kind": "no_provider",
                "error": "no provider granted and none is configured: A: protocolRequest: dial failed",
                "certainty": "not_submitted",
                "retryable": true,
            })
        );
        scripted(1, json!([]), granted());
        let f = request(&Toy, &route(None), &req()).unwrap_err();
        assert_eq!(f.json("peer")["kind"], "no_provider");
        assert_eq!(f.json("peer")["discovery"], "none_advertising");
        scripted(0, json!([]), Answer::Dial);
        let f = request(&Toy, &route(Some(("G", "/m"))), &req()).unwrap_err();
        assert_eq!(f.json("peer")["kind"], "no_provider");
        assert_eq!(f.json("peer")["discovery"], "not_joined");
        scripted(1, advertising(&["A"], ""), granted());
        let direct = Route {
            discover: false,
            configured: Some(("G", "/m")),
            spread: 0,
            bootstrap_peers: &[],
            found: None,
        };
        assert_eq!(
            request(&Toy, &direct, &req()).unwrap(),
            json!({ "by": "G", "got": "ok", "discovered": false })
        );
        assert_eq!(asked(), ["G"]);
        lp::fake::clear();
    }

    #[test]
    fn candidates_the_caller_found_are_asked_without_a_lookup() {
        let peers = peers();
        let found = [
            Candidate {
                peer_id: "A".into(),
                addrs: vec!["/ip4/127.0.0.1/tcp/1".into()],
            },
            Candidate {
                peer_id: "B".into(),
                addrs: vec!["/ip4/127.0.0.1/tcp/2".into()],
            },
        ];
        let route = |configured, found| Route {
            discover: true,
            configured,
            spread: 1,
            bootstrap_peers: &peers,
            found,
        };
        let asked = || {
            lp::fake::calls()
                .into_iter()
                .filter(|(m, _)| m == "protocolRequest")
                .map(|(_, a)| {
                    let args: Value = serde_json::from_str(a[0].as_str().unwrap()).unwrap();
                    format!("{} {}", args["peerId"], args["multiaddrs"])
                })
                .collect::<Vec<_>>()
        };

        scripted(1, advertising(&["X"], ""), granted());
        assert_eq!(
            request(&Toy, &route(None, Some(&found)), &req()).unwrap(),
            json!({ "by": "B", "got": "ok", "discovered": true })
        );
        assert_eq!(
            lp::fake::methods(),
            ["createNode", "start", "protocolRequest"]
        );

        scripted(1, advertising(&["X"], ""), Answer::Dial);
        let f = request(&Toy, &route(Some(("G", "/m")), Some(&found)), &req()).unwrap_err();
        assert_eq!(
            asked(),
            [
                r#""B" ["/ip4/127.0.0.1/tcp/2"]"#,
                r#""A" ["/ip4/127.0.0.1/tcp/1"]"#,
                r#""G" ["/m"]"#
            ]
        );
        assert_eq!(f.json("peer")["kind"], "no_provider");
        assert_eq!(f.json("peer")["discovery"], Value::Null);

        scripted(1, advertising(&["X"], ""), granted());
        let f = request(&Toy, &route(None, Some(&[])), &req()).unwrap_err();
        assert_eq!(f.json("peer")["kind"], "no_provider");
        assert_eq!(f.json("peer")["discovery"], "none_advertising");
        assert_eq!(lp::fake::methods(), ["createNode", "start"]);
        lp::fake::clear();
    }

    #[test]
    fn a_candidate_reads_back_from_its_json() {
        let c = Candidate {
            peer_id: "A".into(),
            addrs: vec!["/m1".into(), "/m2".into()],
        };
        assert_eq!(Candidate::from_json(&c.json()), Some(c));
        for bad in [
            json!("A"),
            json!({ "addrs": ["/m"] }),
            json!({ "peerId": " ", "addrs": ["/m"] }),
            json!({ "peerId": "A" }),
            json!({ "peerId": "A", "addrs": [] }),
            json!({ "peerId": "A", "addrs": ["/m", 7] }),
            json!({ "peerId": "A", "addrs": [""] }),
        ] {
            assert_eq!(Candidate::from_json(&bad), None, "{bad}");
        }
    }

    #[test]
    fn a_reply_that_cannot_be_used_stops_without_another_provider() {
        let peers = peers();
        let route = Route {
            discover: true,
            configured: Some(("G", "/m")),
            spread: 0,
            bootstrap_peers: &peers,
            found: None,
        };
        let asked = || {
            lp::fake::methods()
                .iter()
                .filter(|m| *m == "protocolRequest")
                .count()
        };

        let other = SponsorResponse {
            request_id: "other".into(),
            status: Status::Granted,
            message: None,
            result: Some(b"ok".to_vec()),
            code: None,
            retryable: None,
        };
        for frame in [vec![0xff], other.encode()] {
            scripted(1, advertising(&["A", "B"], ""), Answer::Frame(frame));
            let f = request(&Toy, &route, &req()).unwrap_err();
            assert_eq!(f.kind, Kind::Failed, "{f:?}");
            assert_eq!(f.provider, None);
            assert_eq!(asked(), 1);
        }
        let empty = SponsorResponse {
            request_id: "r".into(),
            status: Status::Granted,
            message: None,
            result: None,
            code: None,
            retryable: None,
        };
        scripted(
            1,
            advertising(&["A", "B"], ""),
            Answer::Frame(empty.encode()),
        );
        let f = request(&Toy, &route, &req()).unwrap_err();
        assert_eq!(f.kind, Kind::Failed);
        assert_eq!(f.error, "A: provider granted without a result");
        assert_eq!(f.provider, Some(("A".to_string(), true)));
        assert_eq!(asked(), 1);
        lp::fake::clear();
    }

    #[test]
    fn a_read_failure_after_write_is_unconfirmed_and_stops_without_another_provider() {
        let peers = peers();
        let route = Route {
            discover: true,
            configured: Some(("G", "/m")),
            spread: 0,
            bootstrap_peers: &peers,
            found: None,
        };
        let asked = || {
            lp::fake::methods()
                .iter()
                .filter(|m| *m == "protocolRequest")
                .count()
        };

        scripted(
            1,
            advertising(&["A", "B"], ""),
            Answer::Error(
                "protocolRequest: read failed: Failed to read LP from stream: timeout (355000ms limit)",
            ),
        );
        let f = request(&Toy, &route, &req()).unwrap_err();
        assert_eq!(f.kind, Kind::Unconfirmed);
        assert_eq!(f.code.as_deref(), Some("timeout"));
        assert_eq!(f.provider, None);
        assert_eq!(f.json("peer")["unconfirmed"], json!(true));
        assert_eq!(f.json("peer")["reason"], json!("timeout"));
        assert_eq!(asked(), 1, "must not dial B or G after write succeeded");

        scripted(
            1,
            advertising(&["A", "B"], ""),
            Answer::Error("protocolRequest: read failed: stream closed"),
        );
        let f = request(&Toy, &route, &req()).unwrap_err();
        assert_eq!(f.kind, Kind::Unconfirmed);
        assert_eq!(f.code.as_deref(), Some("read_failed"));
        assert_eq!(f.json("peer")["unconfirmed"], json!(true));
        assert_eq!(asked(), 1);

        scripted(
            1,
            advertising(&["A", "B"], ""),
            Answer::Error("protocolRequest: reply channel timed out"),
        );
        let f = request(&Toy, &route, &req()).unwrap_err();
        assert_eq!(f.kind, Kind::Unconfirmed);
        assert_eq!(f.code.as_deref(), Some("timeout"));
        assert!(f.error.contains("REQUEST_CALL_TIMEOUT_MS="), "{}", f.error);
        assert_eq!(asked(), 1);

        scripted(
            1,
            advertising(&["A", "B"], ""),
            Answer::Error("protocolRequest: dial failed: Failed to dial: timeout"),
        );
        let f = request(&Toy, &route, &req()).unwrap_err();
        assert_eq!(
            f.kind,
            Kind::NoProvider,
            "dial timeout never sent the request"
        );
        assert_eq!(asked(), 3, "tried A, B, and configured G");
        lp::fake::clear();
    }

    #[test]
    fn the_auth_payload_is_raw_produced_or_empty() {
        let action = [7u8; 32];
        let auth =
            |args: Value| auth_payload(&args, "toy", &action).map(|(t, p)| (t.to_string(), p));
        assert_eq!(auth(json!({})).unwrap(), (String::new(), Vec::new()));
        assert_eq!(
            auth(json!({ "authType": "peer-any" })).unwrap(),
            ("peer-any".to_string(), Vec::new())
        );
        assert_eq!(
            auth(json!({ "authType": "t", "authPayload": "0x0aff" })).unwrap(),
            ("t".to_string(), vec![0x0a, 0xff])
        );
        for (args, needle) in [
            (
                json!({ "authType": "t", "authPayload": "aa", "authProvider": "m" }),
                "mutually exclusive",
            ),
            (json!({ "authPayload": "aa" }), "need an explicit authType"),
            (json!({ "authProvider": "m" }), "need an explicit authType"),
            (
                json!({ "authType": "t", "authPayload": "zz" }),
                "authPayload hex",
            ),
        ] {
            let e = auth(args.clone()).unwrap_err();
            assert!(e.contains(needle), "{args}: {e}");
        }

        lp::fake::install(Box::new(move |target, method, a| {
            assert_eq!((target, method), ("signer", auth_vector::PRODUCE_METHOD));
            let req: Value = serde_json::from_str(a[0].as_str().unwrap()).unwrap();
            assert_eq!(req["auth_type"], "t");
            assert_eq!(req["domain"], "toy");
            assert_eq!(req["action_hex"], hex::encode(action));
            assert_eq!(req["args"], json!({ "key": "k" }));
            Ok(json!({ "payload_hex": "beef" }))
        }));
        assert_eq!(
            auth(json!({ "authType": "t", "authProvider": "signer", "authArgs": { "key": "k" } }))
                .unwrap(),
            ("t".to_string(), vec![0xbe, 0xef])
        );
        lp::fake::clear();
    }

    #[test]
    fn failure_json_preserves_all_four_certainty_x_retryability_combinations() {
        let cases = [
            (
                Status::NotSubmitted,
                Some(false),
                Kind::NotSubmitted,
                Certainty::DefinitelyNotSubmitted,
                Some(false),
            ),
            (
                Status::NotSubmitted,
                Some(true),
                Kind::NotSubmitted,
                Certainty::DefinitelyNotSubmitted,
                Some(true),
            ),
            (
                Status::Unconfirmed,
                Some(true),
                Kind::Unconfirmed,
                Certainty::OutcomeUnknown,
                Some(true),
            ),
            (
                Status::Unconfirmed,
                Some(false),
                Kind::Unconfirmed,
                Certainty::OutcomeUnknown,
                Some(false),
            ),
        ];
        let route = Route {
            discover: false,
            configured: Some(("G", "/ip4/127.0.0.1/tcp/1")),
            spread: 0,
            bootstrap_peers: &[],
            found: None,
        };
        for (status, wire_retryable, want_kind, want_certainty, want_retryable) in cases {
            let frame = SponsorResponse {
                request_id: "r".into(),
                status,
                message: Some("msg".into()),
                result: None,
                code: None,
                retryable: wire_retryable,
            }
            .encode();
            scripted(1, json!([]), Answer::Frame(frame));
            let f = request(&Toy, &route, &req()).unwrap_err();
            assert_eq!(f.kind, want_kind);
            assert_eq!(f.certainty, want_certainty);
            assert_eq!(f.retryable, want_retryable);
            let j = f.json("allocator");
            assert_eq!(j["certainty"], want_certainty.as_str());
            assert_eq!(j["retryable"], json!(want_retryable.unwrap()));
            assert_eq!(
                j.get("unconfirmed").and_then(Value::as_bool),
                (want_certainty == Certainty::OutcomeUnknown).then_some(true)
            );
        }
        lp::fake::clear();
    }
}
