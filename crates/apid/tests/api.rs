//! The daemon as a browser or script sees it: over real HTTPS, with
//! stand-ins for the other daemons.

#![allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    unreachable_pub
)]

mod common;

use std::time::Duration;

use common::{Answer, Device, PASSWORD, SETUP_CODE, Who, exchange, query, until, who};
use ruddi_apid::{clock, totp};
use ruddi_common::dhcpproto::{LeaseInfo, LeaseState, UnknownDevice};
use ruddi_common::querylog::QueryStatus;
use ruddi_common::{dnsctl, proto};
use ruddi_history::{HistoryStore as _, SqliteStore};
use serde_json::{Value, json};
use tokio::net::TcpStream;

const NOBODY: Who = Who {
    cookie: None,
    csrf: None,
    token: None,
};

#[tokio::test]
async fn the_first_admin_needs_the_setup_code() {
    let d = Device::start().await;
    assert_eq!(d.get(&NOBODY, "/setup").await["state"], "unclaimed");
    let claim = |code: &str, name: &str, password: &str| json!({ "setupCode": code, "username": name, "password": password });
    let post = async |body| d.call(&NOBODY, "POST", "/setup/claim", Some(body)).await;
    let a = post(claim(SETUP_CODE, "Jo Doe", "short")).await;
    assert_eq!(a.fields(), ["/username", "/password"]);
    assert_eq!(post(claim("WRONG-CODE", "jo", PASSWORD)).await.status, 401);
    assert_eq!(d.get(&NOBODY, "/setup").await["state"], "unclaimed");
    let a = post(claim(SETUP_CODE, "jo", PASSWORD)).await;
    assert_eq!(a.status, 201);
    let jo = who(&a);
    assert_eq!(d.get(&jo, "/auth/session").await["user"]["role"], "admin");
    assert_eq!(d.world().setup_done, 1);
    assert_eq!(d.get(&NOBODY, "/setup").await["state"], "claimed");
    assert_eq!(post(claim(SETUP_CODE, "eve", PASSWORD)).await.status, 409);
    // Nothing secret is readable for others.
    use std::os::unix::fs::PermissionsExt as _;
    for f in ["accounts.json", "tls-key.pem"] {
        let meta = std::fs::metadata(d.dir.path().join("api").join(f)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{f}");
    }
}

#[tokio::test]
async fn everything_but_the_way_in_needs_a_sign_in() {
    let d = Device::start().await;
    d.claim().await;
    let mut closed = 0;
    for (method, path, open) in d.operations() {
        if open {
            continue;
        }
        let path = path.replace("/api/v1", "").replace(['{', '}'], "");
        for who in [
            NOBODY,
            Who {
                cookie: Some("__Host-ruddi_session=guess".into()),
                csrf: Some("guess".into()),
                token: None,
            },
            Who {
                token: Some("ruddi_guess".into()),
                ..NOBODY
            },
        ] {
            let body = (method != "GET").then(|| json!({}));
            let a = d.call(&who, &method, &path, body).await;
            assert_eq!(a.status, 401, "{method} {path}");
        }
        closed += 1;
    }
    assert!(closed > 45, "{closed}");
    for path in ["/nothing", "/users/a/b", ""] {
        assert_eq!(
            d.call(&NOBODY, "GET", path, None).await.status,
            404,
            "{path}"
        );
    }
    assert_eq!(d.call(&NOBODY, "PUT", "/users", None).await.status, 405);
}

#[tokio::test]
async fn sessions_need_their_csrf_token_and_end() {
    let d = Device::start().await;
    let jo = d.claim().await;
    for csrf in [None, Some("wrong".to_owned())] {
        let other_site = Who { csrf, ..jo.clone() };
        let a = d.call(&other_site, "POST", "/lists/refresh", None).await;
        assert_eq!(a.status, 403);
        assert_eq!(d.call(&other_site, "GET", "/lists", None).await.status, 200);
    }
    assert_eq!(d.world().refreshed, 0);
    d.ok(&jo, "POST", "/lists/refresh", Value::Null).await;
    assert_eq!(d.world().refreshed, 1);

    let phone = who(&d.login("jo", PASSWORD).await);
    let a = d.call(&phone, "POST", "/auth/logout", None).await;
    assert!(a.headers["set-cookie"].ends_with("Max-Age=0"), "{a:?}");
    assert_eq!(d.call(&phone, "GET", "/account", None).await.status, 401);
    // A new password ends the other sessions, not this one.
    let phone = who(&d.login("jo", PASSWORD).await);
    let new = json!({ "currentPassword": PASSWORD, "newPassword": "a much better one" });
    let bad = json!({ "currentPassword": "not that one", "newPassword": "a much better one" });
    let a = d.call(&jo, "POST", "/account/password", Some(bad)).await;
    assert_eq!(a.fields(), ["/currentPassword"]);
    d.ok(&jo, "POST", "/account/password", new).await;
    assert_eq!(d.call(&phone, "GET", "/account", None).await.status, 401);
    d.get(&jo, "/account").await;
    assert_eq!(d.login("jo", PASSWORD).await.status, 401);
    assert_eq!(d.login("jo", "a much better one").await.status, 200);
}

#[tokio::test]
async fn guessing_gets_slow_and_says_nothing() {
    let d = Device::start().await;
    d.claim().await;
    let text = |a: &Answer| String::from_utf8(a.body.clone()).unwrap();
    let wrong = d.login("jo", "wrong password").await;
    let unknown = d.login("nobody", "wrong password").await;
    assert_eq!((wrong.status.as_u16(), unknown.status.as_u16()), (401, 401));
    assert_eq!(text(&wrong), text(&unknown));
    let mut last = unknown;
    for _ in 0..6 {
        last = d.login("jo", "wrong password").await;
        if last.status == 429 {
            break;
        }
    }
    assert_eq!(last.status, 429, "{last:?}");
    assert!(last.headers["retry-after"].parse::<u32>().unwrap() > 0);
    // The right password has to wait too.
    assert_eq!(d.login("jo", PASSWORD).await.status, 429);
}

#[tokio::test]
async fn two_factor_sign_in() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let secret_of = |v: &Value| {
        let uri = v["otpauthUri"].as_str().unwrap();
        assert!(uri.starts_with("otpauth://totp/"), "{uri}");
        v["secret"].as_str().unwrap().replace(' ', "")
    };
    // Codes must not run out in the middle.
    let into_step = clock::now().rem_euclid(30);
    if into_step > 18 {
        tokio::time::sleep(Duration::from_secs(u64::try_from(31 - into_step).unwrap())).await;
    }
    let start = json!({ "password": PASSWORD });
    let secret = secret_of(&d.ok(&jo, "POST", "/account/totp", start.clone()).await);
    let code = |ahead: i64| totp::code(&secret, clock::now() + ahead * 30);
    // Nothing changes before the first right code.
    assert_eq!(d.login("jo", PASSWORD).await.status, 200);
    let a = d
        .call(
            &jo,
            "POST",
            "/account/totp/confirm",
            Some(json!({ "code": "000000" })),
        )
        .await;
    assert_eq!(a.fields(), ["/code"]);
    let codes = d
        .ok(
            &jo,
            "POST",
            "/account/totp/confirm",
            json!({ "code": code(-1) }),
        )
        .await;
    let recovery = codes["codes"][0].as_str().unwrap().to_owned();
    assert_eq!(codes["codes"].as_array().unwrap().len(), 10);
    let account = d.get(&jo, "/account").await;
    assert_eq!(account["totpEnabled"], true);

    let challenge = async || {
        let a = d.login("jo", PASSWORD).await;
        assert_eq!(a.status, 202);
        assert!(!a.headers.contains_key("set-cookie"));
        a.json()["challenge"].as_str().unwrap().to_owned()
    };
    let second = async |body| {
        d.call(&NOBODY, "POST", "/auth/login/totp", Some(body))
            .await
    };
    let c = challenge().await;
    let a = second(json!({ "challenge": c, "code": "000000" })).await;
    assert_eq!(a.status, 401);
    let now = code(0);
    let a = second(json!({ "challenge": c, "code": now })).await;
    assert_eq!(a.status, 200, "{a:?}");
    d.get(&who(&a), "/account").await;
    // The same code or challenge is no good any more.
    let a = second(json!({ "challenge": c, "code": code(1) })).await;
    assert_eq!(a.json()["type"], "/problems/login-challenge-expired");
    let c = challenge().await;
    assert_eq!(
        second(json!({ "challenge": c, "code": now })).await.status,
        401
    );
    let typed = recovery.to_lowercase().replace('-', " ");
    let a = second(json!({ "challenge": c, "recoveryCode": typed })).await;
    assert_eq!(a.status, 200, "{a:?}");
    let c = challenge().await;
    let a = second(json!({ "challenge": c, "recoveryCode": recovery })).await;
    assert_eq!(a.status, 401);

    let off = json!({ "password": PASSWORD });
    d.ok(&jo, "POST", "/account/totp/disable", off).await;
    assert_eq!(d.login("jo", PASSWORD).await.status, 200);
}

#[tokio::test]
async fn roles_and_tokens_have_their_limits() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let user = json!({ "name": "ann.b", "role": "read_only", "password": PASSWORD });
    d.ok(&jo, "POST", "/users", user.clone()).await;
    assert_eq!(d.call(&jo, "POST", "/users", Some(user)).await.status, 409);
    let ann = who(&d.login("ann.b", PASSWORD).await);
    d.get(&ann, "/rules").await;
    let paused = json!({ "state": "paused", "durationSeconds": 300 });
    for (method, path, body) in [
        ("PUT", "/blocking", Some(paused.clone())),
        ("POST", "/lists/refresh", None),
        ("DELETE", "/queries", None),
        ("GET", "/users", None),
        ("GET", "/tokens", None),
    ] {
        assert_eq!(
            d.call(&ann, method, path, body).await.status,
            403,
            "{method} {path}"
        );
    }

    // Reading is all this role may do, but for the own account.
    for (method, path, open) in d.operations() {
        let path = path
            .strip_prefix("/api/v1")
            .unwrap()
            .replace(['{', '}'], "");
        let own = path.starts_with("/account") || path.starts_with("/auth");
        if method != "GET" && !open && !own && path != "/tools/lookup" {
            let status = d.call(&ann, &method, &path, None).await.status;
            assert_eq!(status, 403, "{method} {path}");
        }
    }

    let token = async |scope: &str| {
        let body = json!({ "name": format!("{scope} script"), "scope": scope });
        let v = d.ok(&jo, "POST", "/tokens", body).await;
        let who = Who {
            token: Some(v["secret"].as_str().unwrap().to_owned()),
            ..NOBODY
        };
        (who, v["token"]["id"].as_str().unwrap().to_owned())
    };
    let (reader, _) = token("read").await;
    let (switch, id) = token("blocking").await;
    let (all, _) = token("admin").await;
    d.get(&reader, "/stats/summary").await;
    let put = async |who| {
        d.call(who, "PUT", "/blocking", Some(paused.clone()))
            .await
            .status
    };
    assert_eq!(put(&reader).await, 403);
    assert_eq!(put(&switch).await, 200);
    assert_eq!(
        d.call(&switch, "POST", "/lists/refresh", None).await.status,
        403
    );
    d.ok(&all, "POST", "/lists/refresh", Value::Null).await;
    // No token makes tokens or accounts.
    for path in ["/tokens", "/users", "/account"] {
        assert_eq!(d.call(&all, "GET", path, None).await.status, 403, "{path}");
    }
    let listed = d.get(&jo, "/tokens").await;
    assert_eq!(listed["items"].as_array().unwrap().len(), 3);
    assert!(
        !listed
            .to_string()
            .contains(switch.token.as_deref().unwrap())
    );
    d.ok(&jo, "DELETE", &format!("/tokens/{id}"), Value::Null)
        .await;
    assert_eq!(put(&switch).await, 401);
    // The last admin stays.
    let a = d
        .call(
            &jo,
            "PATCH",
            "/users/jo",
            Some(json!({ "role": "read_only" })),
        )
        .await;
    assert_eq!(a.status, 409);
    let a = d
        .call(
            &jo,
            "PATCH",
            "/users/ann.b",
            Some(json!({ "role": "admin" })),
        )
        .await;
    assert_eq!(a.json()["role"], "admin");
    d.ok(&jo, "DELETE", "/users/ann.b", Value::Null).await;
    assert_eq!(d.call(&ann, "GET", "/rules", None).await.status, 401);
}

#[tokio::test]
async fn groups_lists_and_rules() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let kids = d
        .ok(
            &jo,
            "POST",
            "/groups",
            json!({ "name": "Kids", "description": "School" }),
        )
        .await;
    assert_eq!(kids["id"], "kids");
    let a = d
        .call(&jo, "POST", "/groups", Some(json!({ "name": "KIDS" })))
        .await;
    assert_eq!(a.fields(), ["/name"]);
    let v = d
        .ok(
            &jo,
            "PATCH",
            "/groups/default",
            json!({ "name": "Everybody" }),
        )
        .await;
    assert_eq!(
        (v["name"].as_str(), v["isDefault"].as_bool()),
        (Some("Everybody"), Some(true))
    );

    // Somebody else changes the config at the same moment.
    d.world().race = true;
    let list = json!({ "url": "https://lists.example/ads.txt", "kind": "block",
        "groups": ["kids"], "name": "Ad servers" });
    let v = d.ok(&jo, "POST", "/lists", list.clone()).await;
    assert_eq!(
        (v["id"].as_str(), v["health"]["state"].as_str()),
        (Some("ad-servers"), Some("pending"))
    );
    assert!(d.world().config.starts_with("# somebody else\n"));
    assert_eq!(d.call(&jo, "POST", "/lists", Some(list)).await.status, 409);
    let bad = json!({ "url": "http://lists.example/a", "kind": "allow", "groups": ["x"] });
    let a = d.call(&jo, "POST", "/lists", Some(bad)).await;
    assert_eq!(a.fields(), ["/url", "/groups"]);
    d.world().lists = vec![dnsctl::ListStatus {
        name: "ad-servers".into(),
        kind: "block".into(),
        enabled: true,
        groups: vec!["kids".into()],
        entries: 1234,
        last_success: Some(ruddi_common::unix_now()),
        last_error: None,
        invalid_lines: 2,
    }];
    let v = d
        .ok(&jo, "PATCH", "/lists/ad-servers", json!({ "name": "Ads" }))
        .await;
    assert_eq!(
        (v["name"].as_str(), v["health"]["entries"].as_u64()),
        (Some("Ads"), Some(1234))
    );
    assert_eq!(d.get(&jo, "/stats/summary").await["domainsOnLists"], 1234);

    let v = d.get(&jo, "/lists").await;
    assert_eq!(v["tooLarge"], Value::Null);
    d.world().lists_error = Some("too many rules".into());
    let v = d.get(&jo, "/lists").await;
    assert_eq!(v["tooLarge"], "too many rules");
    // A list from the catalog. Its name is also the path of the catalog.
    let known = async || {
        let v = d.get(&jo, "/lists/catalog").await;
        v["items"].as_array().unwrap().clone()
    };
    let all = known().await;
    assert!(all.iter().all(|l| l["subscribed"] == json!(false)));
    assert!(all.iter().any(|l| l["recommended"] == json!(true)));
    let list = json!({ "url": all[1]["url"], "name": "Catalog", "kind": all[1]["kind"],
        "groups": ["kids"] });
    let v = d.ok(&jo, "POST", "/lists", list).await;
    assert_eq!(v["id"], "catalog-2");
    let v: Vec<_> = known().await;
    assert_eq!(v[1]["subscribed"], json!(true));
    assert_eq!(v[0]["subscribed"], json!(false));

    let rule = json!({ "action": "block", "match": "subtree", "value": "*.Ads.example.",
        "groups": ["kids"], "comment": "loud" });
    let v = d.ok(&jo, "POST", "/rules", rule.clone()).await;
    assert_eq!(v["value"], "ads.example");
    let id = v["id"].as_str().unwrap().to_owned();
    assert_eq!(d.call(&jo, "POST", "/rules", Some(rule)).await.status, 409);
    // What only sysd knows to be wrong still points at the field.
    let bad = json!({ "action": "block", "match": "regex", "value": "(", "groups": ["kids"] });
    let a = d.call(&jo, "POST", "/rules", Some(bad)).await;
    assert_eq!(a.fields(), ["/value"]);
    let bad = json!({ "action": "allow", "match": "exact", "value": "a.example",
        "groups": ["kids"], "reply": "nxdomain" });
    let a = d.call(&jo, "POST", "/rules", Some(bad)).await;
    assert_eq!(a.fields(), ["/reply"]);
    let v = d
        .ok(
            &jo,
            "PATCH",
            &format!("/rules/{id}"),
            json!({ "enabled": false }),
        )
        .await;
    assert_eq!(
        (v["enabled"].as_bool(), v["comment"].as_str()),
        (Some(false), Some("loud"))
    );
    let a = d
        .call(&jo, "PATCH", "/rules/1", Some(json!({ "enabled": false })))
        .await;
    assert_eq!(a.status, 404);

    d.ok(&jo, "DELETE", "/groups/kids", Value::Null).await;
    let v = d.get(&jo, "/lists").await;
    assert_eq!(
        (&v["items"][0]["enabled"], &v["items"][0]["groups"]),
        (&json!(false), &json!(["default"]))
    );
    assert_eq!(
        d.call(&jo, "DELETE", "/groups/default", None).await.status,
        409
    );
    d.ok(&jo, "DELETE", "/lists/ad-servers", Value::Null).await;
    d.ok(&jo, "DELETE", &format!("/rules/{id}"), Value::Null)
        .await;
    assert_eq!(d.get(&jo, "/rules").await["items"], json!([]));
    for body in [
        "{",
        "[]",
        "{\"name\":1}",
        "{\"name\":\"a\",\"color\":\"red\"}",
    ] {
        let body = serde_json::from_str(body).unwrap_or(Value::String(body.into()));
        let a = d.call(&jo, "POST", "/groups", Some(body)).await;
        assert_eq!(a.status, 400);
    }
}

#[tokio::test]
async fn local_names_and_tools() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let nas = json!({ "name": "nas", "type": "A", "value": "10.0.0.2" });
    let v = d.ok(&jo, "POST", "/local-dns/records", nas.clone()).await;
    assert_eq!(
        (v["name"].as_str(), v["ttl"].as_u64()),
        (Some("nas.home.arpa"), Some(60))
    );
    let path = format!("/local-dns/records/{}", v["id"].as_str().unwrap());
    let post = async |v| d.call(&jo, "POST", "/local-dns/records", Some(v)).await;
    assert_eq!(post(nas).await.status, 409);
    assert_eq!(
        post(json!({ "name": "tv", "type": "A", "value": "nas" }))
            .await
            .fields(),
        ["/value"]
    );
    assert_eq!(
        post(json!({ "name": "a b", "type": "A", "value": "10.0.0.3" }))
            .await
            .fields(),
        ["/name"]
    );
    let moved = json!({ "name": "nas.home.arpa", "type": "A", "value": "10.0.0.9", "ttl": 60 });
    d.ok(&jo, "PATCH", &path, moved).await;
    assert!(
        d.world().config.contains("name = \"nas\""),
        "{}",
        d.world().config
    );
    assert_eq!(
        d.call(&jo, "DELETE", &path, None).await.status,
        404,
        "the id has changed"
    );
    let v = d.get(&jo, "/local-dns/records").await;
    assert_eq!(
        (v["localDomain"].as_str(), v["items"][0]["value"].as_str()),
        (Some("home.arpa"), Some("10.0.0.9"))
    );

    let zone = json!({ "zone": "192.168.7.3/24", "servers": ["192.168.7.1"] });
    let v = d
        .ok(&jo, "POST", "/local-dns/forwarders", zone.clone())
        .await;
    assert_eq!(v["zone"], "192.168.7.0/24");
    assert_eq!(
        d.call(&jo, "POST", "/local-dns/forwarders", Some(zone))
            .await
            .status,
        409
    );
    let bad = json!({ "zone": "corp.example", "servers": ["ns.corp.example"] });
    let a = d
        .call(&jo, "POST", "/local-dns/forwarders", Some(bad))
        .await;
    assert_eq!(a.fields(), ["/servers"]);
    let path = format!("/local-dns/forwarders/{}", v["id"].as_str().unwrap());
    d.ok(&jo, "DELETE", &path, Value::Null).await;

    let look = |via: &str| json!({ "name": "Ads.example.", "type": "a", "via": via });
    d.world().ede = Some("CNAME t.example blocked by list ads".into());
    let v = d.ok(&jo, "POST", "/tools/lookup", look("ruddi")).await;
    assert_eq!(
        (v["rcode"].as_str(), v["blocked"]["kind"].as_str()),
        (Some("NOERROR"), Some("cname"))
    );
    assert_eq!(v["answers"][0]["name"], "ads.example");
    d.world().ede = None;
    let v = d.ok(&jo, "POST", "/tools/lookup", look("upstreams")).await;
    assert_eq!(
        (v["server"].as_str(), &v["blocked"]),
        (Some("tls://9.9.9.9#dns.quad9.net"), &Value::Null)
    );
    let v = d.get(&jo, "/tools/explain?domain=ads.example.org").await;
    assert_eq!(
        (
            v["verdict"].as_str(),
            v["matches"].as_array().unwrap().len()
        ),
        (Some("blocked"), 1)
    );
    let a = d
        .call(&jo, "GET", "/tools/explain?domain=a%20b", None)
        .await;
    assert_eq!(a.fields(), ["/domain"]);
    let a = d
        .call(&jo, "GET", "/tools/explain?domain=a.example&group=x", None)
        .await;
    assert_eq!(a.fields(), ["/group"]);
}

fn lease(ip: &str, mac: &str, name: &str) -> LeaseInfo {
    LeaseInfo {
        ip: ip.parse().unwrap(),
        mac: mac.parse().unwrap(),
        client_id: None,
        hostname: Some(name.to_uppercase()),
        name: Some(name.into()),
        scope: Some("lan".into()),
        fixed: false,
        state: LeaseState::Active,
        expires: 1_800_086_400,
        first_seen: 1_800_000_000,
        last_seen: 1_800_000_000,
        vendor_class: None,
    }
}

#[tokio::test]
async fn the_device_changes_its_own_address() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let before = d.world().config.clone();
    let v = d.get(&jo, "/network").await;
    assert_eq!(
        (&v["ethernet"]["mode"], &v["ethernet"]["address"]),
        (&json!("dhcp"), &json!(null))
    );
    assert_eq!(
        (&v["wifi"]["enabled"], &v["pending"]),
        (&json!(false), &json!(null))
    );
    let confirm = async || d.call(&jo, "POST", "/network/confirm", None).await;
    let a = confirm().await;
    assert_eq!(a.status, 409, "{a:?}");

    let set = async |v| d.call(&jo, "PATCH", "/network/ethernet", Some(v)).await;
    let own = |address: &str, router: &str| json!({ "mode": "static", "address": address, "gateway": router, "ipv6Slaac": false });
    let a = set(json!({ "mode": "static", "address": " " })).await;
    assert_eq!(a.fields(), ["/address", "/gateway"]);
    for (address, router, field) in [
        ("192.168.1.2", "192.168.1.1", "/address"),
        ("192.168.1.0/24", "192.168.1.1", "/address"),
        ("192.168.1.2/24", "192.168.2.1", "/gateway"),
        ("192.168.1.2/24", "192.168.1.2", "/gateway"),
        ("192.168.1.2/24", "router", "/gateway"),
        ("192.168.1.2/24", "fd00::1", "/gateway"),
    ] {
        assert_eq!(set(own(address, router)).await.fields(), [field]);
    }
    assert_eq!(set(json!({})).await.status, 400);
    assert_eq!(d.world().config, before);

    let fixed = own("192.168.1.2/24", "192.168.1.1");
    let v = set(fixed.clone()).await.json();
    assert_eq!(
        (&v["ethernet"]["address"], &v["ethernet"]["ipv6Slaac"]),
        (&json!("192.168.1.2/24"), &json!(false))
    );
    let left = v["pending"]["remainingSeconds"].as_u64().unwrap();
    assert!((100..=120).contains(&left), "{left}");
    // Before the settings are in use nobody can know that they work.
    let a = confirm().await;
    assert_eq!(
        (a.status.as_u16(), &a.headers["retry-after"][..]),
        (409, "2")
    );
    d.world().network_wait(2);
    assert_eq!(confirm().await.status, 204);
    assert_eq!(confirm().await.status, 409);
    let v = d.get(&jo, "/network").await;
    assert_eq!(
        (&v["ethernet"]["gateway"], &v["pending"]),
        (&json!("192.168.1.1"), &json!(null))
    );
    // The same again is no change.
    assert_eq!(set(fixed).await.json()["pending"], json!(null));

    // Nobody confirms: the settings from before are back.
    let v = set(json!({ "mode": "dhcp", "address": "192.168.1.2/24" }))
        .await
        .json();
    assert_eq!(
        (&v["ethernet"]["mode"], &v["ethernet"]["address"]),
        (&json!("dhcp"), &json!(null))
    );
    assert!(!d.world().config.contains("\naddress = "));
    d.world().network_wait(130);
    assert_eq!(confirm().await.status, 409);
    let v = d.get(&jo, "/network").await;
    assert_eq!(v["ethernet"]["address"], "192.168.1.2/24");
}

#[tokio::test]
async fn wifi_settings() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let set = async |v| d.call(&jo, "PATCH", "/network/wifi", Some(v)).await;
    let home = json!({ "enabled": true, "country": "fi", "ssid": "Koti ", "security": "wpa2-wpa3",
        "mode": "dhcp", "passphrase": "battery staple" });
    let with = |changes: Value| {
        let mut v = home.clone();
        for (k, c) in changes.as_object().unwrap() {
            v[k] = c.clone();
        }
        v
    };
    let a = set(with(json!({ "country": "", "ssid": null }))).await;
    assert_eq!(a.fields(), ["/country", "/ssid"]);
    for bad in [json!(null), json!(""), json!("short")] {
        assert_eq!(
            set(with(json!({ "passphrase": bad }))).await.fields(),
            ["/passphrase"]
        );
    }
    assert_eq!(
        set(with(json!({ "security": "wep" }))).await.fields(),
        ["/security"]
    );

    let a = set(home.clone()).await;
    assert_eq!(a.status, 200, "{a:?}");
    let v = a.json();
    assert_eq!(
        (
            &v["wifi"]["country"],
            &v["wifi"]["ssid"],
            &v["wifi"]["security"]
        ),
        (&json!("FI"), &json!("Koti "), &json!("wpa2-wpa3"))
    );
    assert!(v["pending"].is_object());
    // Only `sysd` keeps the passphrase.
    let stored = d.world().wifi_passphrase.clone();
    assert_eq!(stored.as_deref(), Some("battery staple"));
    assert!(!a.json().to_string().contains("staple"));
    assert!(!d.world().config.contains("staple"));
    d.world().network_wait(2);
    d.ok(&jo, "POST", "/network/confirm", Value::Null).await;

    // The stored one is for this network only.
    let hidden = with(
        json!({ "hidden": true, "passphrase": null, "mode": "static",
        "address": "10.0.0.2/24", "gateway": "10.0.0.1" }),
    );
    let v = set(hidden.clone()).await.json();
    assert_eq!(
        (&v["wifi"]["hidden"], &v["wifi"]["address"]),
        (&json!(true), &json!("10.0.0.2/24"))
    );
    let a = set(with(json!({ "ssid": "Neighbour", "passphrase": null }))).await;
    assert_eq!(a.fields(), ["/passphrase"]);
    d.world().network_change = None;
    // Nothing but a new passphrase is a change too.
    let mut new = hidden;
    new["passphrase"] = json!("correct horse");
    assert!(set(new).await.json()["pending"].is_object());
    let stored = d.world().wifi_passphrase.clone();
    assert_eq!(stored.as_deref(), Some("correct horse"));
    // An open network has none.
    let open = with(json!({ "ssid": "Cafe", "security": "open", "passphrase": "x" }));
    assert_eq!(set(open).await.status, 200);
    let off = json!({ "enabled": false, "security": "wpa2", "mode": "dhcp" });
    let v = set(off).await.json();
    assert_eq!(
        (&v["wifi"]["enabled"], &v["wifi"]["ssid"]),
        (&json!(false), &json!(null))
    );
    let now = d.world().config.clone();
    assert!(now.contains("schema = 1"), "{now}");
}

#[tokio::test]
async fn dhcp_networks() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let v = d.get(&jo, "/dhcp").await;
    assert_eq!(
        (&v["enabled"], &v["running"]),
        (&json!(false), &json!(false))
    );
    let turn = async |on: bool| {
        d.call(&jo, "PATCH", "/dhcp", Some(json!({ "enabled": on })))
            .await
    };
    let title = |a: &Answer| {
        assert_eq!(a.status, 409, "{a:?}");
        a.json()["title"].as_str().unwrap().to_owned()
    };
    assert!(title(&turn(true).await).starts_with("Add a network"));

    let lan = json!({
        "name": "lan", "interface": "ethernet", "subnet": "192.168.1.0/24",
        "rangeStart": "192.168.1.100", "rangeEnd": " 192.168.1.199 ", "router": "192.168.1.1",
    });
    let with = |changes: Value| {
        let mut v = lan.clone();
        for (k, c) in changes.as_object().unwrap() {
            v[k] = c.clone();
        }
        v
    };
    let post = async |v| d.call(&jo, "POST", "/dhcp/scopes", Some(v)).await;
    let a = post(with(json!({
        "name": "My LAN", "rangeStart": "192.168.2.1", "leaseSeconds": 5,
        "exclude": ["x"], "options": [{ "code": 3, "type": "ip", "value": "10.0.0.1" }],
    })))
    .await;
    let mut fields = a.fields();
    fields.sort();
    assert_eq!(
        fields,
        [
            "/exclude",
            "/leaseSeconds",
            "/name",
            "/options",
            "/rangeStart"
        ]
    );
    let a = post(with(
        json!({ "rangeEnd": "nas", "dnsServers": ["fd00::1"] }),
    ))
    .await;
    assert_eq!(a.fields(), ["/rangeEnd", "/dnsServers"]);
    let mut no_router = lan.clone();
    no_router.as_object_mut().unwrap().remove("router");
    assert_eq!(post(no_router).await.status, 400, "must be said");

    let v = d.ok(&jo, "POST", "/dhcp/scopes", lan.clone()).await;
    assert_eq!(v["leaseSeconds"], 86400);
    assert_eq!(
        (&v["rapidCommit"], &v["domain"]),
        (&json!(true), &json!(null))
    );
    assert_eq!(
        (&v["deviceAddressFixed"], &v["status"]),
        (&json!(false), &json!(null))
    );
    let a = post(lan.clone()).await;
    assert_eq!(a.fields(), ["/name", "/interface", "/subnet"]);
    let iot = with(json!({
        "name": "iot", "interface": "eth0.20", "subnet": "10.20.0.0/24", "router": null,
        "rangeStart": "10.20.0.10", "rangeEnd": "10.20.0.20", "search": ["iot.example"],
        "options": [{ "code": 66, "type": "text", "value": "boot \"1\"" }],
    }));
    let v = d.ok(&jo, "POST", "/dhcp/scopes", iot).await;
    assert_eq!(
        (&v["router"], &v["deviceAddressFixed"]),
        (&json!(null), &json!(null))
    );
    // The first of two entries is the one that is wrong.
    let moved = with(json!({ "subnet": "10.20.0.0/16", "rangeStart": "10.20.1.1",
        "rangeEnd": "10.20.1.9", "router": "10.20.0.1" }));
    let a = d.call(&jo, "PATCH", "/dhcp/scopes/lan", Some(moved)).await;
    assert_eq!(a.fields(), ["/subnet"]);

    // The device cannot get its address from itself.
    let own = |address: &str, router: &str| json!({ "mode": "static", "address": address, "gateway": router });
    let set_own = async |v| d.call(&jo, "PATCH", "/network/ethernet", Some(v)).await;
    let elsewhere = own("192.168.2.2/24", "192.168.2.1");
    let address_needed = "This device needs a fixed address in 192.168.1.0/24 first";
    for (address, wait) in [(None, false), (Some(elsewhere.clone()), true)] {
        if let Some(v) = address {
            assert_eq!(set_own(v).await.status, 200);
        }
        if wait {
            d.world().network_wait(9);
            d.ok(&jo, "POST", "/network/confirm", Value::Null).await;
        }
        assert_eq!(title(&turn(true).await), address_needed);
    }
    let fixed = own("192.168.1.2/24", "192.168.1.1");
    assert_eq!(set_own(fixed).await.status, 200);
    assert!(title(&turn(true).await).contains("not confirmed yet"));
    d.world().network_wait(9);
    d.ok(&jo, "POST", "/network/confirm", Value::Null).await;

    assert_eq!(turn(true).await.status, 200);
    for v in [elsewhere, json!({ "mode": "dhcp" })] {
        assert!(title(&set_own(v).await).contains("is the DHCP server of 192.168.1.0/24"));
    }
    let away = with(
        json!({ "subnet": "192.168.2.0/24", "rangeStart": "192.168.2.10",
        "rangeEnd": "192.168.2.20", "router": "192.168.2.1" }),
    );
    let a = d.call(&jo, "PATCH", "/dhcp/scopes/lan", Some(away)).await;
    assert_eq!(a.fields(), ["/subnet"]);
    let v = d.get(&jo, "/dhcp").await;
    assert_eq!(v["scopes"][0]["deviceAddressFixed"], true);
    assert_eq!((&v["enabled"], &v["running"]), (&json!(true), &json!(true)));
    let status = &v["scopes"][0]["status"];
    assert_eq!(
        (&status["state"], &status["since"]),
        (&json!("active"), &json!("2027-01-15T08:00:07Z"))
    );
    assert_eq!(v["scopes"][1]["options"][0]["value"], "boot \"1\"");

    let change = with(json!({ "leaseSeconds": 3600, "domain": "home.example",
        "exclude": ["192.168.1.150-192.168.1.160"], "knownClientsOnly": true }));
    let v = d.ok(&jo, "PATCH", "/dhcp/scopes/lan", change).await;
    assert_eq!(
        (&v["leaseSeconds"], &v["domain"]),
        (&json!(3600), &json!("home.example"))
    );
    assert!(d.world().config.contains("lease_secs = 3600"));
    d.ok(&jo, "PATCH", "/dhcp/scopes/lan", lan.clone()).await;
    assert!(!d.world().config.contains("lease_secs = 3600"));

    // Fixed addresses stay inside the networks.
    let nas = json!({ "mac": "AA-BB-CC-00-00-01", "name": "NAS", "ip": "192.168.1.10" });
    d.ok(&jo, "POST", "/dhcp/hosts", nas).await;
    let a = d.call(&jo, "DELETE", "/dhcp/scopes/lan", None).await;
    assert_eq!(a.status, 409);
    assert!(
        a.json()["detail"]
            .as_str()
            .unwrap()
            .ends_with("first: nas.")
    );
    d.ok(&jo, "DELETE", "/dhcp/scopes/iot", Value::Null).await;
    let a = d.call(&jo, "DELETE", "/dhcp/scopes/iot", None).await;
    assert_eq!(a.status, 404);
    let v = d.get(&jo, "/dhcp/hosts").await;
    let nas = format!("/dhcp/hosts/{}", v["items"][0]["id"].as_str().unwrap());
    d.ok(&jo, "DELETE", &nas, Value::Null).await;
    let a = d.call(&jo, "DELETE", "/dhcp/scopes/lan", None).await;
    assert_eq!(a.status, 409, "DHCP is on");
    assert_eq!(turn(false).await.json()["running"], false);
    d.ok(&jo, "DELETE", "/dhcp/scopes/lan", Value::Null).await;
    let now = d.world().config.clone();
    assert!(
        now.contains("# DHCP server for IPv4. Off by default"),
        "{now}"
    );
}

#[tokio::test]
async fn dhcp_devices_and_leases() {
    let d = Device::start().await;
    let jo = d.claim().await;
    d.ok(
        &jo,
        "POST",
        "/dhcp/scopes",
        json!({ "name": "lan", "interface": "ethernet", "subnet": "192.168.1.0/24",
            "rangeStart": "192.168.1.100", "rangeEnd": "192.168.1.199",
            "router": "192.168.1.1" }),
    )
    .await;
    d.world().leases = vec![lease("192.168.1.100", "02:00:00:00:00:07", "tv")];
    d.world().unknown_devices = vec![UnknownDevice {
        mac: "02:00:00:00:00:08".parse().unwrap(),
        hostname: None,
        vendor_class: Some("android-dhcp-14".into()),
        scope: "lan".into(),
        first_seen: 1_800_000_000,
        last_seen: 1_800_000_000,
    }];
    assert_eq!(d.get(&jo, "/dhcp/leases").await["items"], json!([]));
    let a = d.call(&jo, "POST", "/dhcp/check", None).await;
    assert_eq!(a.status, 409, "DHCP is off");
    let forget = "/dhcp/leases/192.168.1.100";
    assert_eq!(d.call(&jo, "DELETE", forget, None).await.status, 404);

    d.fix_address("192.168.1.2/24", "192.168.1.1");
    d.ok(&jo, "PATCH", "/dhcp", json!({ "enabled": true }))
        .await;
    let v = d.get(&jo, "/dhcp").await;
    assert_eq!(v["unknownDevices"][0]["vendorClass"], "android-dhcp-14");
    let v = d.get(&jo, "/dhcp/leases").await;
    assert_eq!(
        (&v["items"][0]["name"], &v["items"][0]["expires"]),
        (&json!("tv"), &json!("2027-01-16T08:00:00Z"))
    );
    d.ok(&jo, "POST", "/dhcp/check", Value::Null).await;
    assert_eq!(d.world().dhcp_checks, 1);
    d.ok(&jo, "DELETE", forget, Value::Null).await;
    assert_eq!(d.call(&jo, "DELETE", forget, None).await.status, 404);
    assert_eq!(
        d.call(&jo, "DELETE", "/dhcp/leases/x", None).await.status,
        404
    );

    let post = async |v| d.call(&jo, "POST", "/dhcp/hosts", Some(v)).await;
    let tv = json!({ "mac": "02-00-00-00-00-07", "name": "TV", "ip": "192.168.1.20" });
    let a = post(tv.clone()).await;
    assert_eq!(a.status, 201, "{a:?}");
    let tv_id = a.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(
        (&a.json()["mac"], &a.json()["name"]),
        (&json!("02:00:00:00:00:07"), &json!("tv"))
    );
    let a = post(tv).await;
    assert_eq!(a.fields(), ["/ip"]);
    assert!(a.json()["detail"].as_str().unwrap().contains("of tv."));
    for (bad, field) in [
        (
            json!({ "mac": "02:00:00:00:00:07", "ip": "192.168.1.21" }),
            "/mac",
        ),
        (json!({ "mac": "tv" }), "/mac"),
        (json!({ "mac": "01:00:5e:00:00:01" }), "/mac"),
        (
            json!({ "mac": "02:00:00:00:00:09", "ip": "10.0.0.1" }),
            "/ip",
        ),
        (
            json!({ "mac": "02:00:00:00:00:09", "ip": "192.168.1.1" }),
            "/ip",
        ),
        (json!({ "mac": "02:00:00:00:00:09", "ip": "nas" }), "/ip"),
        (
            json!({ "mac": "02:00:00:00:00:09", "name": "my nas" }),
            "/name",
        ),
    ] {
        assert_eq!(post(bad.clone()).await.fields(), [field], "{bad}");
    }
    // A name, or only that it is known.
    d.ok(
        &jo,
        "POST",
        "/dhcp/hosts",
        json!({ "mac": "02:00:00:00:00:08", "name": "" }),
    )
    .await;
    let path = format!("/dhcp/hosts/{tv_id}");
    let v = d
        .ok(
            &jo,
            "PATCH",
            &path,
            json!({ "mac": "02:00:00:00:00:07", "name": "tele", "ip": null }),
        )
        .await;
    assert_eq!((&v["name"], &v["ip"]), (&json!("tele"), &json!(null)));
    assert_eq!(d.call(&jo, "DELETE", &path, None).await.status, 404);
    let v = d.get(&jo, "/dhcp/hosts").await;
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    assert_eq!(v["items"][1]["name"], Value::Null);

    // The DHCP server has stopped: the settings are still there.
    std::fs::remove_file(d.dir.path().join("dhcpd.sock")).unwrap();
    let v = d.get(&jo, "/dhcp").await;
    assert_eq!(
        (&v["enabled"], &v["running"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(v["scopes"][0]["name"], "lan");
    assert_eq!(d.call(&jo, "GET", "/dhcp/leases", None).await.status, 503);
}

#[tokio::test]
async fn devices_that_never_asked() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let mut fixed = lease("192.168.1.20", "02:00:00:00:00:07", "tv");
    fixed.fixed = true;
    let mut ended = lease("192.168.1.100", "00:00:5e:00:53:02", "old");
    ended.state = LeaseState::Expired;
    let mut conflict = lease("192.168.1.101", "02:00:00:00:00:09", "x");
    conflict.state = LeaseState::Conflict;
    // The router has this one now.
    let mut moved = lease("192.168.1.1", "02:00:00:00:00:10", "gone");
    let now = ruddi_common::unix_now();
    for l in [&mut fixed, &mut ended, &mut conflict, &mut moved] {
        l.last_seen = now - 100_000;
        l.first_seen = now - 200_000;
    }
    d.world().leases = vec![fixed, ended, conflict, moved];
    let list = async || {
        let v = d.get(&jo, "/clients").await["items"].clone();
        let mut items = v.as_array().unwrap().clone();
        items.sort_by_key(|c| c["id"].to_string());
        items
    };
    let ids = |items: &[Value]| -> Vec<String> {
        let id = |c: &Value| c["id"].as_str().unwrap().to_owned();
        items.iter().map(id).collect()
    };
    // DHCP is off, so the server is not even asked.
    let (router, laptop) = ("00:00:5e:00:53:01", "aa:bb:cc:dd:ee:02");
    let items = list().await;
    assert_eq!(ids(&items), [router, laptop]);
    assert_eq!(items[0]["vendor"], "ICANN, IANA Department");
    assert_eq!(
        (&items[0]["randomMac"], &items[0]["dhcp"], &items[0]["ip"]),
        (&json!(false), &Value::Null, &json!("192.168.1.1"))
    );
    assert_eq!(
        (&items[1]["randomMac"], &items[1]["vendor"]),
        (&json!(true), &Value::Null)
    );

    let lan = json!({ "name": "lan", "interface": "ethernet", "subnet": "192.168.1.0/24",
        "rangeStart": "192.168.1.100", "rangeEnd": "192.168.1.199", "router": "192.168.1.1" });
    d.ok(&jo, "POST", "/dhcp/scopes", lan).await;
    d.fix_address("192.168.1.2/24", "192.168.1.1");
    d.ok(&jo, "PATCH", "/dhcp", json!({ "enabled": true }))
        .await;
    for (name, value) in [("gate", "192.168.1.1"), ("old", "192.168.1.9")] {
        let record = json!({ "name": name, "type": "A", "value": value });
        d.ok(&jo, "POST", "/local-dns/records", record).await;
    }
    let items = list().await;
    let (old, tv) = ("00:00:5e:00:53:02", "02:00:00:00:00:07");
    assert_eq!(ids(&items), [router, old, tv, laptop]);
    let of = |key: &str| -> Vec<Value> { items.iter().map(|c| c[key].clone()).collect() };
    assert_eq!(json!(of("hostname")), json!(["gate", null, "tv", null]));
    assert_eq!(json!(of("dhcp")), json!([null, null, "fixed", null]));
    assert_eq!(json!(of("queries24h")), json!([0, 0, 0, 0]));
    // Known only from DHCP, and it can have a name and groups.
    let path = format!("/clients/{tv}");
    let v = d.ok(&jo, "PATCH", &path, json!({ "name": "TV" })).await;
    assert_eq!((&v["name"], &v["dhcp"]), (&json!("TV"), &json!("fixed")));
    assert_eq!(d.get(&jo, "/stats/summary").await["activeClients"], 0);

    std::fs::remove_file(d.dir.path().join("dhcpd.sock")).unwrap();
    assert_eq!(ids(&list().await), [router, laptop]);
}

#[tokio::test]
async fn the_device_and_its_updates() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let v = d.get(&jo, "/system/info").await;
    assert_eq!(
        (v["version"].as_str(), v["build"].as_str()),
        (Some("2027.01"), Some("rpi3-5"))
    );
    assert_eq!(
        (
            v["memory"]["totalBytes"].as_u64(),
            v["dataPartition"]["usedBytes"].as_u64()
        ),
        (Some(4096), Some(600))
    );
    let v = d.get(&jo, "/diagnostics").await;
    assert_eq!(v["items"][0]["code"], "under_voltage");
    let v = d.get(&jo, "/updates").await;
    assert_eq!(
        (v["phase"].as_str(), v["percent"].as_u64()),
        (Some("installing"), Some(43))
    );
    assert_eq!(
        (v["current"]["slot"].as_str(), v["lastCheckError"].as_str()),
        (Some("b"), Some("no network"))
    );
    assert_eq!(v["mode"], "install", "automatic unless the owner says no");
    let v = d
        .ok(&jo, "PATCH", "/updates", json!({ "mode": "check" }))
        .await;
    assert_eq!(
        (&v["mode"], &v["phase"]),
        (&json!("check"), &json!("installing"))
    );
    assert!(d.world().config.contains("mode = \"check\""));
    let generation = d.world().generation;
    d.ok(&jo, "PATCH", "/updates", json!({})).await;
    d.ok(&jo, "PATCH", "/updates", json!({ "mode": "check" }))
        .await;
    assert_eq!(d.world().generation, generation, "nothing to change");
    for wrong in [json!({ "mode": "sometimes" }), json!({ "channel": "beta" })] {
        let r = d.call(&jo, "PATCH", "/updates", Some(wrong)).await;
        assert_eq!(r.status, 400);
    }
    d.ok(&jo, "POST", "/updates/check", Value::Null).await;
    d.ok(&jo, "POST", "/updates/install", Value::Null).await;
    d.ok(&jo, "POST", "/updates/dismiss", Value::Null).await;
    d.ok(&jo, "POST", "/updates/go-back", Value::Null).await;
    assert!(matches!(
        d.world().updates[1],
        proto::Command::UpdateInstall {
            bundle: None,
            allow_downgrade: false
        }
    ));
    d.world().update_running = true;
    assert_eq!(
        d.call(&jo, "POST", "/updates/check", None).await.status,
        409
    );

    let pause = async |v: Value| d.call(&jo, "PUT", "/blocking", Some(v)).await;
    let v = pause(json!({ "state": "paused", "durationSeconds": 300, "group": "kids" }))
        .await
        .json();
    assert_eq!(
        (v["state"].as_str(), v["pausedGroups"][0]["group"].as_str()),
        (Some("enabled"), Some("kids"))
    );
    let v = pause(json!({ "state": "paused" })).await.json();
    assert_eq!(
        (v["state"].as_str(), &v["pausedUntil"]),
        (Some("paused"), &Value::Null)
    );
    assert_eq!(
        pause(json!({ "state": "enabled" })).await.json()["state"],
        "enabled"
    );
    let a = pause(json!({ "state": "paused", "durationSeconds": 0 })).await;
    assert_eq!(a.fields(), ["/durationSeconds"]);
}

#[tokio::test]
async fn the_history_is_what_is_stored_and_what_is_not_yet() {
    use QueryStatus::{Blocked, Cached, Forwarded};
    let now = clock::now_ms();
    // 100 stored queries, one a minute, the last one 10 minutes ago.
    let stored: Vec<_> = (1..=100)
        .map(|i| {
            let at = now - 10 * 60_000 - (100 - i64::try_from(i).unwrap()) * 60_000;
            let status = if i % 10 == 0 { Blocked } else { Forwarded };
            let name = if i % 10 == 0 {
                "ads.example"
            } else {
                "www.example"
            };
            query(
                i,
                at,
                if i % 2 == 0 { "10.0.0.2" } else { "10.0.0.3" },
                name,
                status,
            )
        })
        .collect();
    let d = Device::start_with(|dir| {
        let path = dir.join("history.db");
        let (mut store, _) = SqliteStore::open(&path, 512, ruddi_common::unix_now()).unwrap();
        store
            .append_batch(&stored.iter().collect::<Vec<_>>())
            .unwrap();
        store.close().unwrap();
    })
    .await;
    let jo = d.claim().await;
    {
        let mut w = d.world();
        w.config = "schema = 1\n[[dns.rules]]\nid = 7\nvalue = \"ads.example\"\n\
                    [[dns.clients]]\nmatch = \"10.0.0.3\"\nname = \"Tablet\"\n"
            .into();
        // Two of them are stored already.
        w.live = stored[98..].to_vec();
        w.live
            .extend((101..=105).map(|i| query(i, now - 1000, "10.0.0.2", "new.example", Cached)));
        w.flushed_id = 98;
    }
    // Every query once, newest first, whatever the page size.
    let mut ids = Vec::new();
    let mut cursor = String::new();
    loop {
        let v = d.get(&jo, &format!("/queries?limit=7{cursor}")).await;
        for q in v["items"].as_array().unwrap() {
            ids.push(q["id"].as_str().unwrap().parse::<u64>().unwrap());
        }
        match v["nextCursor"].as_str() {
            Some(c) => cursor = format!("&cursor={c}"),
            None => break,
        }
    }
    let expected: Vec<u64> = (1..=105).rev().collect();
    assert_eq!(ids, expected);

    let v = d.get(&jo, "/queries?client=tablet&status=blocked").await;
    assert_eq!(v["items"], json!([]), "only even ones are blocked");
    // Whole minutes, from the store and what is not in it yet.
    let time = |minutes: i64| clock::Time::from_ms(now - minutes * 60_000 + 30_000);
    let of = async |filter: String| {
        let v = d.get(&jo, &format!("/queries?limit=200&{filter}")).await;
        let items = v["items"].as_array().unwrap();
        assert_eq!(v["nextCursor"], Value::Null);
        items.len()
    };
    assert_eq!(of(format!("from={}", time(20))).await, 10 + 5);
    let filter = format!("from={}&to={}&status=blocked", time(40), time(20));
    assert_eq!(of(filter).await, 2);
    assert_eq!(of("list=7".into()).await, 0, "a rule is not a list");
    let v = d
        .get(
            &jo,
            "/queries?client=10.0.0.2&status=blocked&qtype=a&domain=ADS",
        )
        .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 10);
    let q = &v["items"][0];
    assert_eq!(
        (q["reason"]["kind"].as_str(), q["reason"]["rule"].as_str()),
        (Some("denylist"), Some("ads.example"))
    );
    assert_eq!(q["latencyMs"], 1.5);
    assert_eq!(
        d.get(&jo, "/queries?client=nobody").await["items"],
        json!([])
    );
    let a = d.call(&jo, "GET", "/queries?qtype=x&cursor=y", None).await;
    assert_eq!(a.fields(), ["/qtype", "/cursor"]);
    assert_eq!(
        d.call(&jo, "GET", "/queries?limit=x", None).await.status,
        400
    );

    let v = d.get(&jo, "/stats/summary").await;
    assert_eq!(
        (
            v["queries"].as_u64(),
            v["blocked"].as_u64(),
            v["cached"].as_u64()
        ),
        (Some(105), Some(10), Some(5))
    );
    assert_eq!(
        (v["activeClients"].as_u64(), v["blockedPercent"].as_f64()),
        (Some(2), Some(9.5))
    );
    for (range, count, seconds) in [("24h", 24, 3600), ("7d", 28, 21_600)] {
        let v = d.get(&jo, &format!("/stats/history?range={range}")).await;
        let buckets = v["buckets"].as_array().unwrap();
        assert_eq!(
            (buckets.len(), v["bucketSeconds"].as_u64()),
            (count, Some(seconds))
        );
        let sum = |k: &str| buckets.iter().map(|b| b[k].as_u64().unwrap()).sum::<u64>();
        assert_eq!((sum("allowed"), sum("blocked")), (95, 10), "{range}");
    }
    let top =
        async |kind: &str| d.get(&jo, &format!("/stats/top?kind={kind}")).await["items"].clone();
    assert_eq!(
        top("domains").await,
        json!([{ "name": "www.example", "count": 90 }, { "name": "new.example", "count": 5 }])
    );
    assert_eq!(
        top("blocked_domains").await,
        json!([{ "name": "ads.example", "count": 10 }])
    );
    assert_eq!(
        top("clients").await,
        json!([{ "name": "10.0.0.2", "count": 55 }, { "name": "Tablet", "count": 50 }])
    );
    assert_eq!(d.get(&jo, "/rules").await["items"][0]["hits24h"], 10);

    let v = d.get(&jo, "/clients").await;
    let first = &v["items"][0];
    assert_eq!(
        (
            first["id"].as_str(),
            first["queries24h"].as_u64(),
            first["blocked24h"].as_u64()
        ),
        (Some("aa:bb:cc:dd:ee:02"), Some(55), Some(10))
    );
    assert_eq!(first["addresses"], json!(["fd00::2", "10.0.0.2"]));
    assert_eq!(first["ip"], "10.0.0.2");
    let v = d
        .ok(
            &jo,
            "PATCH",
            "/clients/aa:bb:cc:dd:ee:02",
            json!({ "name": " TV " }),
        )
        .await;
    assert_eq!(
        (v["name"].as_str(), &v["groups"]),
        (Some("TV"), &json!(["default"]))
    );
    assert!(d.world().config.contains("match = \"aa:bb:cc:dd:ee:02\""));
    let v = d
        .ok(&jo, "PATCH", "/clients/10.0.0.3", json!({ "name": null }))
        .await;
    assert_eq!(v["name"], Value::Null);
    assert!(!d.world().config.contains("10.0.0.3"));
    let a = d
        .call(&jo, "PATCH", "/clients/10.0.0.2", Some(json!({})))
        .await;
    assert_eq!(a.status, 404, "this one goes by its MAC address");
    let a = d
        .call(
            &jo,
            "PATCH",
            "/clients/10.0.0.3",
            Some(json!({ "groups": [] })),
        )
        .await;
    assert_eq!(a.fields(), ["/groups"]);
    // And the router, which has never asked for a name.
    assert_eq!(d.get(&jo, "/groups").await["items"][0]["clients"], 3);

    d.ok(&jo, "DELETE", "/queries", Value::Null).await;
    assert!(d.world().cleared);
    assert_eq!(d.get(&jo, "/queries").await["items"], json!([]));
}

#[tokio::test]
async fn web_ui_files_and_headers() {
    let d = Device::start().await;
    let get = async |path: &str| {
        d.send(&format!("GET {path} HTTP/1.1\r\nhost: ruddi\r\n"), "")
            .await
    };
    for path in ["/", "/queries", "/lists?tab=rules"] {
        let a = get(path).await;
        assert_eq!(
            (a.status.as_u16(), a.headers["content-type"].as_str()),
            (200, "text/html; charset=utf-8")
        );
        assert!(a.headers["content-security-policy"].contains("default-src 'none'"));
        assert_eq!(a.headers["x-content-type-options"], "nosniff");
        assert_eq!(a.headers["cache-control"], "no-cache");
        assert!(!a.headers.contains_key("strict-transport-security"));
    }
    let a = get("/assets/app-1.js").await;
    assert!(a.headers["cache-control"].contains("immutable"), "{a:?}");
    for path in [
        "/assets/app-2.js",
        "/../api/accounts.json",
        "/%2e%2e/api/accounts.json",
        "/api/v1/nothing",
        "/api",
    ] {
        assert_eq!(get(path).await.status, 404, "{path}");
    }
    assert_eq!(
        get("/api/v1/setup").await.headers["cache-control"],
        "no-store"
    );
    let a = d.send("POST / HTTP/1.1\r\nhost: ruddi\r\n", "x").await;
    assert_eq!(a.status, 405);
}

#[tokio::test]
async fn port_80_only_points_to_https() {
    let d = Device::start().await;
    let ask = async |head: &str| {
        let mut s = TcpStream::connect(d.http).await.unwrap();
        exchange(&mut s, head, "").await
    };
    let a = ask("GET /healthz HTTP/1.1\r\nhost: localhost\r\n").await;
    assert_eq!((a.status.as_u16(), a.body.as_slice()), (200, &b"ok\n"[..]));
    let a = ask("GET /lists?tab=x HTTP/1.1\r\nhost: ruddi.home.arpa:80\r\n").await;
    let to = format!("https://ruddi.home.arpa:{}/lists?tab=x", d.https.port());
    assert_eq!(
        (a.status.as_u16(), a.headers["location"].as_str()),
        (307, to.as_str())
    );
    let a = ask("POST /api/v1/auth/login HTTP/1.1\r\nhost: ruddi\r\n").await;
    assert_eq!(a.status, 403);
}

#[tokio::test]
async fn a_damaged_accounts_file_does_not_open_the_device() {
    let d = Device::start_with(|dir| {
        std::fs::write(dir.join("api/accounts.json"), "{ \"format\": 1, \"use").unwrap();
    })
    .await;
    let a = d.call(&NOBODY, "GET", "/setup", None).await;
    assert!(a.status.is_server_error(), "{a:?}");
    let body = json!({ "setupCode": SETUP_CODE, "username": "eve", "password": PASSWORD });
    let a = d.call(&NOBODY, "POST", "/setup/claim", Some(body)).await;
    assert!(a.status.is_server_error(), "{a:?}");
    let mut s = TcpStream::connect(d.http).await.unwrap();
    let a = exchange(&mut s, "GET /healthz HTTP/1.1\r\nhost: localhost\r\n", "").await;
    assert_eq!(a.status, 503);
}

#[tokio::test]
async fn http_2_and_too_many_connections() {
    let d = Device::start().await;
    let tls = d.connect(&[b"h2"]).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut client, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(conn);
    let request = |path: &str| {
        http::Request::get(format!("https://ruddi{path}"))
            .body(())
            .unwrap()
    };
    client = client.ready().await.unwrap();
    let (a, _) = client.send_request(request("/api/v1/setup"), true).unwrap();
    let (b, _) = client.send_request(request("/"), true).unwrap();
    assert_eq!(a.await.unwrap().status(), 200);
    assert_eq!(b.await.unwrap().status(), 200);
    drop(client);

    // Idle connections are closed from the start when there are too many.
    let mut idle = Vec::new();
    for _ in 0..40 {
        idle.push(TcpStream::connect(d.https).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut closed = 0;
    for s in &idle {
        let mut byte = [0u8; 1];
        if matches!(s.try_read(&mut byte), Ok(0))
            || s.try_read(&mut byte)
                .is_err_and(|e| e.kind() != std::io::ErrorKind::WouldBlock)
        {
            closed += 1;
        }
    }
    assert!((20..40).contains(&closed), "{closed}");
    drop(idle);
    let start = std::time::Instant::now();
    until("connections are free again", || {
        start.elapsed() > Duration::from_millis(200)
    })
    .await;
    assert_eq!(d.get(&NOBODY, "/setup").await["state"], "unclaimed");
}
