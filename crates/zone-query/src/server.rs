//! The service side on libp2p: `ZoneService` is a `paymaster_service::Responder` over the
//! zones it is configured with, each read through its HTTP API. `ZoneServer` mounts
//! `PROTOCOL_ID`, answers each stream with `handle_request_among`, and advertises every
//! served registry (lowercase hex config account) as a scope.

use paymaster_service::{Configured, ReadOnly, Responder};
use paymaster_wire::{canonical_account, MAX_ADVERTISED_PAIRS};
use serde_json::{json, Value};

use crate::http::{HttpZone, DEFAULT_MAX_HEAD_AGE_MS};
use crate::source::{handle_request_among, ZoneSource};
use crate::{MAX_REQUEST_BYTES, PROTOCOL_ID};

pub struct ZoneService;

pub type ZoneServer = ReadOnly<ZoneService>;

/// One `zones[]` entry of the serve arguments: `{registry, url, maxHeadAgeMs?}`.
fn zone_of(entry: &Value, i: usize) -> Result<([u8; 32], HttpZone<crate::http::UreqGet>), String> {
    let at = |e: &str| format!("zones[{i}].{e}");
    let registry = entry
        .get("registry")
        .and_then(Value::as_str)
        .ok_or_else(|| at("registry must be a config account (hex or base58)"))?;
    let registry = canonical_account(registry).map_err(|e| at(&format!("registry: {e}")))?;
    let mut account = [0u8; 32];
    hex::decode_to_slice(&registry, &mut account).map_err(|e| at(&format!("registry: {e}")))?;
    let url = entry
        .get("url")
        .and_then(Value::as_str)
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .ok_or_else(|| at("url must be the zone's http(s):// base URL"))?;
    let max_head_age_ms = match entry.get("maxHeadAgeMs") {
        None | Some(Value::Null) => Some(DEFAULT_MAX_HEAD_AGE_MS),
        Some(v) => match v.as_u64() {
            Some(0) => None,
            Some(ms) => Some(ms),
            None => return Err(at("maxHeadAgeMs must be milliseconds, 0 for no bound")),
        },
    };
    Ok((
        account,
        HttpZone::new(url, account).max_head_age_ms(max_head_age_ms),
    ))
}

impl Responder for ZoneService {
    type Cfg = Vec<Box<dyn ZoneSource>>;

    const NAME: &'static str = "zone_query";
    const CODEC: &'static str = PROTOCOL_ID;
    const MAX_REQUEST_BYTES: u64 = MAX_REQUEST_BYTES as u64;

    fn configure(&self, args: &Value) -> Result<Configured<Self::Cfg>, String> {
        let entries = args
            .get("zones")
            .and_then(Value::as_array)
            .filter(|z| !z.is_empty())
            .ok_or("zones must be a non-empty array of {registry, url, maxHeadAgeMs?}")?;
        if entries.len() > MAX_ADVERTISED_PAIRS {
            return Err(format!(
                "one service advertises at most {MAX_ADVERTISED_PAIRS} registries, not {}",
                entries.len()
            ));
        }
        let mut sources: Vec<Box<dyn ZoneSource>> = Vec::new();
        let mut scopes = Vec::new();
        for (i, entry) in entries.iter().enumerate() {
            let (account, zone) = zone_of(entry, i)?;
            let scope = hex::encode(account);
            if scopes.contains(&scope) {
                return Err(format!("zones[{i}].registry: {scope} is given twice"));
            }
            scopes.push(scope);
            sources.push(Box::new(zone));
        }
        Ok(Configured {
            cfg: sources,
            reply: json!({ "serviceId": PROTOCOL_ID, "registries": scopes }),
            scopes,
        })
    }

    fn respond(&self, cfg: Option<&Self::Cfg>, request: &[u8], _: Option<&str>) -> Vec<u8> {
        handle_request_among(request, cfg.map(Vec::as_slice).unwrap_or(&[]))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use paymaster_lp as lp;
    use paymaster_service::ServeState;
    use paymaster_wire::service_data;

    use super::*;
    use crate::source::tests::REGISTRY;
    use crate::wire::{Query, Request, Response, Status};
    use crate::PROTOCOL_VERSION;

    fn zones(entries: Value) -> Value {
        let mut args = serde_json::Map::new();
        args.insert("zones".into(), entries);
        Value::Object(args)
    }

    #[test]
    fn the_service_is_configured_with_one_zone_per_registry() {
        let hex_registry = hex::encode(REGISTRY);
        let c = ZoneService
            .configure(&zones(json!([
                { "registry": hex_registry.to_uppercase(), "url": "http://127.0.0.1:8080" },
                { "registry": "CZ8YUVdk7znjrUmnb5n7kgySk9yRAsQDYmyCxzfSky9t", "url": "http://127.0.0.1:8081",
                  "maxHeadAgeMs": 0 },
            ])))
            .unwrap();
        assert_eq!(c.scopes, [hex_registry.clone(), "ab".repeat(32)]);
        assert_eq!(c.cfg.len(), 2);
        assert_eq!(c.cfg[1].registry(), [0xAB; 32]);
        assert_eq!(
            c.reply,
            json!({ "serviceId": PROTOCOL_ID, "registries": [hex_registry, "ab".repeat(32)] })
        );

        let entry = |extra: Value| {
            let mut e = json!({ "registry": hex::encode(REGISTRY), "url": "http://z" });
            e.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            zones(json!([e]))
        };
        for (args, needle) in [
            (json!({}), "zones must be a non-empty array"),
            (zones(json!([])), "zones must be a non-empty array"),
            (
                entry(json!({ "registry": "nope" })),
                "zones[0].registry: account 'nope'",
            ),
            (entry(json!({ "url": "z:8080" })), "zones[0].url must be"),
            (
                entry(json!({ "maxHeadAgeMs": -1 })),
                "zones[0].maxHeadAgeMs must be",
            ),
            (
                zones(json!([
                    { "registry": hex::encode(REGISTRY), "url": "http://a" },
                    { "registry": hex::encode(REGISTRY), "url": "http://b" },
                ])),
                "zones[1].registry: 5a5a",
            ),
            (
                zones(Value::Array(
                    (0..9u8)
                        .map(|i| json!({ "registry": hex::encode([i; 32]), "url": "http://z" }))
                        .collect(),
                )),
                "at most 8 registries, not 9",
            ),
        ] {
            let e = ZoneService.configure(&args).err().unwrap();
            assert!(e.contains(needle), "{args}: {e}");
        }
    }

    #[test]
    fn the_server_advertises_its_registries_and_answers_only_them() {
        let server = Arc::new(ZoneServer::new(ZoneService));
        let ask = |registry| {
            let req = Request {
                version: PROTOCOL_VERSION,
                request_id: "s".into(),
                registry,
                query: Query::Roots { window_size: 5 },
            };
            Response::decode(&server.handle_request(&req.encode(), None)).unwrap()
        };
        assert_eq!(ask(REGISTRY).status, Status::BadRequest);

        let refusing_ads = || {
            lp::fake::install(Box::new(|_, m, _| match m {
                "connectedPeers" => Ok(json!(["P0"])),
                "mountProtocol" => Ok(json!(true)),
                "discoStartAdvertising" => Err("refused in test".into()),
                m => Err(format!("unscripted {m}")),
            }))
        };
        // Port 9 is discard: nothing answers HTTP there.
        let mut args =
            zones(json!([{ "registry": hex::encode(REGISTRY), "url": "http://127.0.0.1:9" }]));
        args["advertise"] = json!(true);
        let mut state = ServeState::default();
        refusing_ads();
        let e = server.serve(&mut state, &args.to_string()).unwrap_err();
        assert_eq!(e, "advertise: discoStartAdvertising: refused in test");
        assert_eq!(
            lp::fake::methods(),
            ["mountProtocol", "connectedPeers", "discoStartAdvertising"]
        );
        let data = service_data(&[(hex::encode(REGISTRY).as_str(), "")]).unwrap();
        assert_eq!(
            lp::fake::calls()[2],
            (
                "discoStartAdvertising".to_string(),
                json!([PROTOCOL_ID, data, ""])
            )
        );
        refusing_ads();
        server.serve(&mut state, &args.to_string()).unwrap_err();
        assert_eq!(
            lp::fake::methods(),
            ["connectedPeers", "discoStartAdvertising"],
            "mounted once"
        );
        lp::fake::clear();

        let r = ask(REGISTRY);
        assert_eq!(r.status, Status::NotReady, "{r:?}");
        assert!(
            r.message
                .as_deref()
                .unwrap()
                .starts_with(&format!("zone: GET /roots/21?registry={}: ", hex::encode(REGISTRY))),
            "{r:?}"
        );
        assert_eq!(ask([0x11; 32]).status, Status::BadRequest);
    }
}
