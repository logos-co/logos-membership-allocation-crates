//! The read-only path beside `Engine`: a protocol that answers from data it holds, with no
//! auth gate, no credential store and no chain submission. It is advertised and served like
//! an `Engine` service, under `(scope, "")` pairs.

use std::sync::{Arc, Mutex};

use paymaster_wire::service_data;
use serde_json::{json, Value};

use crate::advert::{AdBoard, AdSpec, Advertiser};
use crate::engine::Configured;
use crate::live::{advertise_args, go_live, worker_loop, ServeState};
use crate::lock;

pub trait Responder: Send + Sync + 'static {
    type Cfg: Send + Sync + 'static;

    const NAME: &'static str;
    const CODEC: &'static str;
    const MAX_REQUEST_BYTES: u64 = 4096;

    fn configure(&self, args: &Value) -> Result<Configured<Self::Cfg>, String>;
    /// The response frame to `request`; `cfg` is `None` until a serve succeeded.
    fn respond(&self, cfg: Option<&Self::Cfg>, request: &[u8], peer_id: Option<&str>) -> Vec<u8>;
}

pub struct ReadOnly<R: Responder> {
    responder: R,
    served: Mutex<Option<Arc<R::Cfg>>>,
    ads: AdBoard,
}

impl<R: Responder> ReadOnly<R> {
    pub fn new(responder: R) -> Self {
        ReadOnly {
            responder,
            served: Mutex::new(None),
            ads: AdBoard::default(),
        }
    }

    pub fn responder(&self) -> &R {
        &self.responder
    }

    /// Configures the responder from `args_json` and advertises its scopes (unless
    /// `advertise` is false, at `advertiseAddrs` when given). The first serve mounts the codec
    /// before it places the advertisement, then starts the worker.
    pub fn serve(
        self: &Arc<Self>,
        state: &mut ServeState,
        args_json: &str,
    ) -> Result<Value, String> {
        let a: Value = serde_json::from_str(args_json).map_err(|e| format!("serve args: {e}"))?;
        let Configured {
            cfg,
            scopes,
            mut reply,
        } = self.responder.configure(&a)?;
        let (advertise_wanted, advertise_addrs) = advertise_args(&a)?;
        let data = match advertise_wanted {
            Some(false) => None,
            _ => {
                let pairs: Vec<(&str, &str)> = scopes.iter().map(|s| (s.as_str(), "")).collect();
                Some(service_data(&pairs)?)
            }
        };
        *lock(&self.served) = Some(Arc::new(cfg));

        reply["mounted"] = json!(true);
        reply["advertised"] = json!(false);
        if let Some(data) = &data {
            reply["serviceId"] = json!(R::CODEC);
            reply["serviceData"] = json!(data);
        }
        let wanted = data.map(|data| AdSpec {
            data,
            addrs: advertise_addrs,
        });
        if let Some(advertiser) = go_live(
            state,
            &self.ads,
            R::CODEC,
            wanted,
            advertise_wanted,
            &mut reply,
        )? {
            let me = Arc::clone(self);
            std::thread::spawn(move || me.worker_loop(advertiser));
        }
        Ok(reply)
    }

    fn worker_loop(self: Arc<Self>, advertiser: Advertiser) {
        let handler = Arc::clone(&self);
        let handle: crate::live::Handler =
            Arc::new(move |req, peer_id| handler.handle_request(req, peer_id));
        worker_loop(
            R::NAME,
            R::CODEC,
            R::MAX_REQUEST_BYTES,
            &self.ads,
            advertiser,
            &handle,
        );
    }

    pub fn handle_request(&self, request: &[u8], peer_id: Option<&str>) -> Vec<u8> {
        let cfg = lock(&self.served).as_ref().map(Arc::clone);
        self.responder.respond(cfg.as_deref(), request, peer_id)
    }
}

#[cfg(test)]
mod tests {
    use paymaster_lp as lp;

    use super::*;
    use crate::advert::tests::{ad_calls, libp2p_refusing, scripted_libp2p, spec};

    struct Echo;

    impl Responder for Echo {
        type Cfg = String;

        const NAME: &'static str = "echo";
        const CODEC: &'static str = "/test/echo/1.0.0";

        fn configure(&self, args: &Value) -> Result<Configured<String>, String> {
            let scope = args
                .get("scope")
                .and_then(Value::as_str)
                .ok_or("missing scope")?;
            Ok(Configured {
                cfg: scope.to_owned(),
                scopes: vec![scope.to_owned(), "s2".to_owned()],
                reply: json!({ "scope": scope }),
            })
        }

        fn respond(&self, cfg: Option<&String>, request: &[u8], _: Option<&str>) -> Vec<u8> {
            let mut out = cfg.map_or(b"none:".to_vec(), |s| format!("{s}:").into_bytes());
            out.extend_from_slice(request);
            out
        }
    }

    #[test]
    fn a_read_only_service_advertises_its_scopes_and_answers_from_its_config() {
        let ro = Arc::new(ReadOnly::new(Echo));
        assert_eq!(ro.handle_request(b"q", None), b"none:q");

        let mut first = ServeState::default();
        scripted_libp2p(|| 1);
        let e = ro
            .serve(&mut first, &json!({ "scope": "s1" }).to_string())
            .unwrap_err();
        assert_eq!(e, "mountProtocol: refused in test");
        assert_eq!(
            lp::fake::methods(),
            ["mountProtocol"],
            "a refused mount places no advertisement"
        );

        let asked = json!({ "scope": "s1", "advertise": true }).to_string();
        libp2p_refusing(&["discoStartAdvertising"], || 1);
        let e = ro.serve(&mut first, &asked).unwrap_err();
        assert_eq!(e, "advertise: discoStartAdvertising: refused in test");
        let data = service_data(&[("s1", ""), ("s2", "")]).unwrap();
        assert_eq!(
            ad_calls(),
            [
                ("mountProtocol".to_string(), json!([Echo::CODEC])),
                (
                    "discoStartAdvertising".to_string(),
                    json!([Echo::CODEC, data, ""])
                ),
            ]
        );
        assert_eq!(ro.handle_request(b"q", None), b"s1:q");
        libp2p_refusing(&["discoStartAdvertising"], || 1);
        ro.serve(&mut first, &asked).unwrap_err();
        assert_eq!(
            lp::fake::methods(),
            ["connectedPeers", "discoStartAdvertising"],
            "mounted once"
        );

        let mut serving = ServeState {
            mounted: true,
            advertiser: None,
        };
        *lock(&ro.ads.placed) = Some(spec(&data));
        lp::fake::install(Box::new(|_, m, _| Err(format!("unscripted {m}"))));
        let reply = ro
            .serve(
                &mut serving,
                &json!({ "scope": "s3", "advertise": false }).to_string(),
            )
            .unwrap();
        assert!(lp::fake::calls().is_empty());
        assert_eq!(
            reply,
            json!({ "scope": "s3", "mounted": true, "advertised": false, "advertisePending": true })
        );
        assert_eq!(ro.handle_request(b"q", None), b"s3:q");

        for (args, needle) in [
            (json!({}), "missing scope"),
            (
                json!({ "scope": "s1", "advertise": 1 }),
                "advertise must be a boolean",
            ),
        ] {
            let e = ro.serve(&mut serving, &args.to_string()).unwrap_err();
            assert!(e.contains(needle), "{args}: {e}");
        }
        lp::fake::clear();
    }
}
