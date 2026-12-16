//! What every served protocol shares: the advertisement arguments, mounting the codec, and
//! the worker that accepts one inbound stream at a time and answers it.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use paymaster_lp::{self as lp, b64, b64_decode};
use serde_json::{json, Value};

use crate::advert::{AdBoard, AdSpec, Advertiser};
use crate::lock;

const ACCEPT_TIMEOUT_MS: i32 = 2_000;
const ACCEPT_IDLE: &str = "timeout waiting for inbound stream";
const ACCEPT_CALL_MARGIN_MS: i32 = 3_000;
const READ_TIMEOUT_MS: i32 = 60_000;
const WRITE_TIMEOUT_MS: i32 = 30_000;
const MOUNT_TIMEOUT_MS: i32 = 30_000;
const MAX_IN_FLIGHT_STREAMS: usize = 32;

struct InFlightGuard(Arc<AtomicUsize>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct ServeState {
    pub(crate) mounted: bool,
    pub(crate) advertiser: Option<Advertiser>,
}

impl Default for ServeState {
    fn default() -> Self {
        ServeState {
            mounted: false,
            advertiser: Some(Advertiser::default()),
        }
    }
}

fn blob(v: &Value) -> Value {
    json!([v.to_string()])
}

/// `advertise` (whether to advertise; `None` when not given) and `advertiseAddrs` of serve
/// arguments.
pub(crate) fn advertise_args(a: &Value) -> Result<(Option<bool>, Option<Vec<String>>), String> {
    let advertise_wanted = match a.get("advertise") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return Err("advertise must be a boolean".into()),
    };
    let advertise_addrs = match a.get("advertiseAddrs") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => Some(
            items
                .iter()
                .map(|v| v.as_str().map(str::to_owned))
                .collect::<Option<Vec<String>>>()
                .ok_or("advertiseAddrs must be an array of multiaddr strings")?,
        ),
        Some(_) => return Err("advertiseAddrs must be an array of multiaddr strings".into()),
    };
    Ok((advertise_wanted, advertise_addrs))
}

/// Mounts `codec` and publishes `wanted` on the first serve; on a later one, while the worker
/// owns the advertiser, only records `wanted` for it. Returns the advertiser the caller's new
/// worker takes, on the first serve only.
///
/// The codec is mounted before any advertisement is placed: a refused mount places none. The
/// codec is mounted once (`state.mounted`; libp2p_module has no unmount), so when the
/// advertisement asked for (`advertise: true`) is then refused, the serve fails with the
/// protocol mounted and unadvertised, and the next serve only advertises.
pub(crate) fn go_live(
    state: &mut ServeState,
    ads: &AdBoard,
    codec: &str,
    wanted: Option<AdSpec>,
    advertise_wanted: Option<bool>,
    reply: &mut Value,
) -> Result<Option<Advertiser>, String> {
    let Some(advertiser) = state.advertiser.as_mut() else {
        if *lock(&ads.placed) == wanted {
            reply["advertised"] = json!(wanted.is_some());
        } else {
            reply["advertisePending"] = json!(true);
        }
        *lock(&ads.wanted) = wanted;
        return Ok(None);
    };
    if !state.mounted {
        lp::call_libp2p("mountProtocol", &json!([codec]), MOUNT_TIMEOUT_MS)
            .map_err(|e| format!("mountProtocol: {e}"))?;
        state.mounted = true;
    }
    *lock(&ads.wanted) = wanted;
    advertiser.first(ads, codec, reply, advertise_wanted)?;
    Ok(state.advertiser.take())
}

/// The response frame to a request frame from a peer.
pub(crate) type HandlerFn = dyn Fn(&[u8], Option<&str>) -> Vec<u8> + Send + Sync;
pub(crate) type Handler = Arc<HandlerFn>;

/// Keeps the advertisement current and answers each inbound stream of `codec` with
/// `handle(request, peer_id)`, concurrently (capped at `MAX_IN_FLIGHT_STREAMS`), forever.
pub(crate) fn worker_loop(
    name: &'static str,
    codec: &str,
    max_request_bytes: u64,
    ads: &AdBoard,
    mut advertiser: Advertiser,
    handle: &Handler,
) {
    let in_flight = Arc::new(AtomicUsize::new(0));
    loop {
        if let Err(e) = advertiser.tick(ads, codec) {
            eprintln!("{name} serve: advertisement: {e}");
        }
        if in_flight.load(Ordering::SeqCst) >= MAX_IN_FLIGHT_STREAMS {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        let accept = lp::call_libp2p(
            "protocolAcceptStream",
            &blob(&json!({ "proto": codec, "timeoutMs": ACCEPT_TIMEOUT_MS })),
            ACCEPT_TIMEOUT_MS + ACCEPT_CALL_MARGIN_MS,
        );
        let stream_id = match &accept {
            Ok(v) => v.get("streamId").and_then(Value::as_u64),
            Err(e) if e.contains(ACCEPT_IDLE) => continue,
            Err(_) => None,
        };
        let Some(stream_id) = stream_id else {
            eprintln!("{name} serve: accept had no streamId: {accept:?}");
            continue;
        };
        let peer_id = accept
            .as_ref()
            .ok()
            .and_then(|v| v.get("peerId"))
            .and_then(Value::as_str);
        in_flight.fetch_add(1, Ordering::SeqCst);
        let counter = Arc::clone(&in_flight);
        let handle_fn = Arc::clone(handle);
        let peer_owned = peer_id.map(str::to_owned);
        if let Err(e) = std::thread::Builder::new()
            .name(format!("{name}-stream-{stream_id}"))
            .spawn(move || {
                let _guard = InFlightGuard(counter);
                if let Err(e) = handle_stream(
                    stream_id,
                    peer_owned.as_deref(),
                    max_request_bytes,
                    &*handle_fn,
                ) {
                    eprintln!("{name} serve: stream {stream_id}: {e}");
                }
            })
        {
            in_flight.fetch_sub(1, Ordering::SeqCst);
            eprintln!("{name} serve: spawn stream {stream_id}: {e}");
            if let Err(e) = handle_stream(stream_id, peer_id, max_request_bytes, &**handle) {
                eprintln!("{name} serve: stream {stream_id}: {e}");
            }
        }
    }
}

fn handle_stream(
    stream_id: u64,
    peer_id: Option<&str>,
    max_request_bytes: u64,
    handle: &HandlerFn,
) -> Result<(), String> {
    let release = || {
        let _ = lp::call_libp2p(
            "streamReleaseJson",
            &blob(&json!({ "streamId": stream_id })),
            10_000,
        );
    };
    let req_bytes = (|| -> Result<Vec<u8>, String> {
        let read = lp::call_libp2p(
            "streamReadLpJson",
            &blob(&json!({
                "streamId": stream_id,
                "maxSize": max_request_bytes,
                "timeoutMs": READ_TIMEOUT_MS,
            })),
            READ_TIMEOUT_MS + 10_000,
        )?;
        let data_b64 = read
            .get("dataB64")
            .and_then(Value::as_str)
            .ok_or("streamReadLpJson: no dataB64")?;
        b64_decode(data_b64)
    })()
    .inspect_err(|_| release())?;

    let resp = handle(&req_bytes, peer_id);

    let _ = lp::call_libp2p(
        "streamWriteLpJson",
        &blob(&json!({ "streamId": stream_id, "dataB64": b64(&resp) })),
        WRITE_TIMEOUT_MS + 10_000,
    );
    release();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advert::tests::{ad_calls, libp2p_refusing, scripted_libp2p, spec};

    const CODEC: &str = "/test/live/1.0.0";

    fn first_serve(
        state: &mut ServeState,
        ads: &AdBoard,
        advertise_wanted: Option<bool>,
    ) -> (Result<Option<Advertiser>, String>, Value) {
        let mut reply = json!({});
        let live = go_live(
            state,
            ads,
            CODEC,
            Some(spec("abc")),
            advertise_wanted,
            &mut reply,
        );
        (live, reply)
    }

    #[test]
    fn a_first_serve_mounts_the_codec_then_places_the_advertisement() {
        let (mut state, ads) = (ServeState::default(), AdBoard::default());
        libp2p_refusing(&[], || 1);
        let (live, reply) = first_serve(&mut state, &ads, None);
        assert!(live.unwrap().is_some());
        assert_eq!(
            lp::fake::methods(),
            ["mountProtocol", "connectedPeers", "discoStartAdvertising"]
        );
        assert_eq!(
            ad_calls(),
            [
                ("mountProtocol".to_string(), json!([CODEC])),
                (
                    "discoStartAdvertising".to_string(),
                    json!([CODEC, "abc", ""])
                ),
            ]
        );
        assert_eq!(reply, json!({ "advertised": true, "advertisedToPeers": 1 }));
        assert!(state.mounted);
        assert!(state.advertiser.is_none());
        assert_eq!(*lock(&ads.placed), Some(spec("abc")));
        lp::fake::clear();
    }

    #[test]
    fn a_refused_mount_places_no_advertisement() {
        let (mut state, ads) = (ServeState::default(), AdBoard::default());
        scripted_libp2p(|| 1);
        for advertise_wanted in [None, Some(true)] {
            let (live, reply) = first_serve(&mut state, &ads, advertise_wanted);
            assert_eq!(
                live.err().as_deref(),
                Some("mountProtocol: refused in test")
            );
            assert_eq!(reply, json!({}));
        }
        assert_eq!(lp::fake::methods(), ["mountProtocol", "mountProtocol"]);
        assert!(!state.mounted);
        assert!(state.advertiser.is_some());
        assert_eq!(*lock(&ads.placed), None);
        lp::fake::clear();
    }

    #[test]
    fn a_refused_advertisement_fails_the_serve_only_when_asked_for_and_the_codec_is_mounted_once() {
        let (mut state, ads) = (ServeState::default(), AdBoard::default());
        libp2p_refusing(&["discoStartAdvertising"], || 1);
        let (live, reply) = first_serve(&mut state, &ads, None);
        assert!(live.unwrap().is_some(), "the worker places it later");
        assert_eq!(
            reply["advertiseError"],
            json!("discoStartAdvertising: refused in test")
        );

        let (mut state, ads) = (ServeState::default(), AdBoard::default());
        libp2p_refusing(&["discoStartAdvertising"], || 1);
        let (live, _) = first_serve(&mut state, &ads, Some(true));
        assert_eq!(
            live.err().as_deref(),
            Some("advertise: discoStartAdvertising: refused in test")
        );
        assert_eq!(
            lp::fake::methods(),
            ["mountProtocol", "connectedPeers", "discoStartAdvertising"]
        );
        assert!(state.mounted);
        assert!(state.advertiser.is_some());
        assert_eq!(*lock(&ads.placed), None);

        libp2p_refusing(&[], || 1);
        let (live, reply) = first_serve(&mut state, &ads, Some(true));
        assert!(live.unwrap().is_some());
        assert_eq!(
            lp::fake::methods(),
            ["connectedPeers", "discoStartAdvertising"]
        );
        assert_eq!(reply["advertised"], json!(true));
        assert!(state.advertiser.is_none());
        lp::fake::clear();
    }
}
