//! The settings pages, end to end like `api.rs`.
#![allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    dead_code,
    unreachable_pub
)]

mod common;

use common::{Device, PASSWORD, Who, who};
use ruddi_common::config;
use ruddi_common::proto::{Command, NtpSource, NtpState};
use serde_json::{Value, json};

#[tokio::test]
async fn upstream_servers() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let v = d.get(&jo, "/upstreams").await;
    assert_eq!(
        (&v["isDefault"], &v["selection"]),
        (&json!(true), &json!("fastest"))
    );
    assert_eq!(v["servers"].as_array().unwrap().len(), 8);
    let first = &v["servers"][0];
    assert_eq!(first["tlsName"], "dns.quad9.net");
    assert_eq!(first["status"]["latencyMs"], 12);
    assert_eq!(v["servers"][1]["status"], Value::Null);
    let quad9 = v["presets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "quad9")
        .unwrap();

    let set = async |v: Value| d.call(&jo, "PATCH", "/upstreams", Some(v)).await;
    let a = set(json!({ "servers": ["9.9.9.9", "tls://1.1.1.1", "9.9.9.9:53"] })).await;
    assert_eq!(a.fields(), ["/servers/1", "/servers/2"]);
    assert_eq!(set(json!({ "servers": [] })).await.fields(), ["/servers"]);
    assert_eq!(
        set(json!({ "timeoutMs": 1 })).await.fields(),
        ["/timeoutMs"]
    );
    let v = set(json!({ "servers": quad9["servers"], "selection": "failover", "timeoutMs": 900 }))
        .await
        .json();
    assert_eq!(
        (&v["isDefault"], &v["selection"], &v["timeoutMs"]),
        (&json!(false), &json!("failover"), &json!(900))
    );
    let dns = config::parse(&d.world().config).unwrap().config.dns;
    assert_eq!(json!(dns.upstreams), quad9["servers"]);
    // The comments of the file are still there.
    assert!(d.world().config.contains("# Upstream resolvers."));

    let test = async |s: &str| {
        d.ok(&jo, "POST", "/upstreams/test", json!({ "server": s }))
            .await
    };
    assert_eq!(test("1.1.1.1").await["works"], true);
    let v = test("192.0.2.9").await;
    assert_eq!(
        (&v["works"], &v["error"]),
        (&json!(false), &json!("No upstream answered."))
    );
    let a = d
        .call(
            &jo,
            "POST",
            "/upstreams/test",
            Some(json!({ "server": "127.0.0.1" })),
        )
        .await;
    assert_eq!(a.fields(), ["/server"]);

    // The lookup tool can ask any server too, but only for an admin.
    let look = |s: &str| json!({ "name": "example.org", "via": "server", "server": s });
    let v = d.ok(&jo, "POST", "/tools/lookup", look("1.1.1.1")).await;
    assert_eq!(v["server"], "1.1.1.1:53");
    let new = json!({ "name": "ann", "password": PASSWORD, "role": "read_only" });
    d.ok(&jo, "POST", "/users", new).await;
    let ann = who(&d.login("ann", PASSWORD).await);
    let ask = async |s: &str| d.call(&ann, "POST", "/tools/lookup", Some(look(s))).await;
    assert_eq!(ask("1.1.1.1").await.status, 403);
    assert_eq!(ask("tls://9.9.9.9#dns.quad9.net").await.status, 200);
    assert_eq!(ask("").await.fields(), ["/server"]);
}

#[tokio::test]
async fn how_dns_answers() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let v = d.get(&jo, "/dns/settings").await;
    assert_eq!(
        (&v["responseMode"], &v["keepCache"]),
        (&json!("null"), &json!("auto"))
    );
    let all = json!({ "dohCanary": true, "privateRelay": true, "resolverArpa": true });
    assert_eq!(v["specialDomains"], all);
    assert_eq!(v["allowLocalNetworks"], true);

    let set = async |v: Value| d.call(&jo, "PATCH", "/dns/settings", Some(v)).await;
    assert_eq!(
        set(json!({ "responseMode": "ip" })).await.fields(),
        ["/responseIps"]
    );
    let a = set(json!({ "responseMode": "ip", "responseIps": ["10.0.0.1", "10.0.0.2"] })).await;
    assert_eq!(a.fields(), ["/responseIps"]);
    let change = json!({
        "responseMode": "ip", "responseIps": ["10.0.0.1"], "blockTtlSeconds": 60,
        "rebindingAllow": ["Lab.Example."], "allowClients": ["10.0.0.9/8"],
        "rateLimitPerMinute": 0, "keepCache": "off", "localDomain": "lan",
        "specialDomains": { "privateRelay": false }, "prefetch": false,
        "allowLocalNetworks": false,
    });
    let v = set(change).await.json();
    assert_eq!(v["allowClients"], json!(["10.0.0.0/8"]));
    assert_eq!(v["allowLocalNetworks"], false);
    assert_eq!(v["rebindingAllow"], json!(["lab.example"]));
    assert_eq!(v["specialDomains"]["privateRelay"], false);
    assert_eq!(v["specialDomains"]["dohCanary"], true);
    let dns = config::parse(&d.world().config).unwrap().config.dns;
    assert_eq!((dns.block_ttl, dns.rate_limit_per_minute), (60, 0));
    assert_eq!((dns.local_domain.as_str(), dns.prefetch), ("lan", false));
    assert!(!dns.allow_local_networks);
    // Special-use names that never reach any server can't be the local domain.
    let bad = set(json!({ "localDomain": "home.onion" })).await;
    assert_eq!(bad.fields(), ["/localDomain"]);

    // Somebody turned them all off in the file: only the chosen one comes back.
    d.world().config = "schema = 1\n[dns]\nspecial_domains = false\n".into();
    d.world().generation += 1;
    let v = set(json!({ "specialDomains": { "dohCanary": true } }))
        .await
        .json();
    let one = json!({ "dohCanary": true, "privateRelay": false, "resolverArpa": false });
    assert_eq!(v["specialDomains"], one);

    d.ok(&jo, "POST", "/dns/flush-cache", Value::Null).await;
    assert_eq!(d.world().cache_flushed, 1);
}

#[tokio::test]
async fn what_the_cache_keeps() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let v = d.get(&jo, "/dns/settings").await;
    let times = |v: &Value| {
        [
            "cacheMinTtlSeconds",
            "cacheMaxTtlSeconds",
            "cacheMaxNegativeTtlSeconds",
            "serveStaleMaxSeconds",
        ]
        .map(|k| v[k].clone())
    };
    assert_eq!(
        times(&v),
        [json!(0), json!(86_400), json!(3_600), json!(86_400)]
    );
    assert_eq!(v["cacheExclude"], json!([]));

    let set = async |v: Value| d.call(&jo, "PATCH", "/dns/settings", Some(v)).await;
    // Shorter than the longest time already set, or than the new one.
    assert_eq!(
        set(json!({ "cacheMaxTtlSeconds": 120, "cacheMinTtlSeconds": 300 }))
            .await
            .fields(),
        ["/cacheMinTtlSeconds"]
    );
    let change = json!({
        "cacheMinTtlSeconds": 300, "cacheMaxTtlSeconds": 7200,
        "cacheMaxNegativeTtlSeconds": 0, "serveStaleMaxSeconds": 3600,
        "cacheExclude": ["Bank.Example."],
    });
    let v = set(change).await.json();
    assert_eq!(times(&v), [json!(300), json!(7200), json!(0), json!(3600)]);
    assert_eq!(v["cacheExclude"], json!(["bank.example"]));
    let dns = config::parse(&d.world().config).unwrap().config.dns;
    assert_eq!(
        (
            dns.cache_min_ttl,
            dns.cache_max_ttl,
            dns.cache_max_negative_ttl
        ),
        (300, 7200, 0)
    );
    assert_eq!(dns.serve_stale_max_seconds, 3600);
    assert_eq!(dns.cache_exclude, ["bank.example"]);
    assert_eq!(
        set(json!({ "cacheMaxTtlSeconds": 120 })).await.fields(),
        ["/cacheMaxTtlSeconds"]
    );
}

#[tokio::test]
async fn what_the_history_keeps() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let v = d.get(&jo, "/privacy").await;
    assert_eq!((&v["level"], &v["queryDays"]), (&json!("full"), &json!(0)));
    assert_eq!(
        v["inUse"],
        json!({ "queryDays": 30, "statsDays": 365, "maxMib": 256 })
    );

    let set = async |v: Value| d.call(&jo, "PATCH", "/privacy", Some(v)).await;
    assert_eq!(set(json!({ "maxMib": 3 })).await.fields(), ["/maxMib"]);
    assert_eq!(
        set(json!({ "statsDays": 0 })).await.fields(),
        ["/statsDays"]
    );
    let a = set(json!({ "excludeClients": ["10.0.0.9", "tv"], "excludeDomains": ["a b"] })).await;
    assert_eq!(a.fields(), ["/excludeClients/1", "/excludeDomains/0"]);
    let change = json!({
        "level": "hide_clients", "queryDays": 3, "maxMib": 100,
        "excludeClients": ["10.0.0.9"], "excludeDomains": ["Example.org"],
    });
    let v = set(change).await.json();
    assert_eq!(
        v["inUse"],
        json!({ "queryDays": 3, "statsDays": 365, "maxMib": 100 })
    );
    assert_eq!(v["excludeDomains"], json!(["example.org"]));
    let text = d.world().config.clone();
    let history = config::parse(&text).unwrap().config.dns.history;
    assert_eq!(history.exclude_clients, ["10.0.0.9"]);
    assert!(text.contains("privacy = \"hide_clients\""), "{text}");
}

#[tokio::test]
async fn the_clock_and_its_servers() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let v = d.get(&jo, "/time").await;
    assert_eq!(
        (&v["state"], &v["sources"]),
        (&json!("restored"), &json!(null))
    );
    assert_eq!(
        (&v["isDefault"], &v["serveLan"]),
        (&json!(true), &json!(true))
    );
    let zones = d.get(&jo, "/time/zones").await;
    assert_eq!(zones["items"], json!(["Europe/Helsinki", "UTC"]));

    let change = json!({ "timeZone": "Europe/Helsinki", "serveLan": false,
        "servers": ["192.0.2.1", "Time.Example."] });
    let v = d.ok(&jo, "PATCH", "/time", change).await;
    assert_eq!(v["servers"], json!(["192.0.2.1", "time.example"]));
    assert_eq!(
        (&v["isDefault"], &v["serveLan"]),
        (&json!(false), &json!(false))
    );
    let config = d.world().config.clone();
    assert!(
        config.contains("timezone = \"Europe/Helsinki\""),
        "{config}"
    );
    let bad = json!({ "timeZone": "Europe/Nowhere", "servers": [] });
    let a = d.call(&jo, "PATCH", "/time", Some(bad)).await;
    assert_eq!(a.fields(), ["/servers", "/timeZone"]);

    let set = |time: &str| Some(json!({ "time": time }));
    let a = d
        .call(&jo, "POST", "/time/set", set("2027-01-02T03:04:05+02:00"))
        .await;
    assert_eq!(a.status, 200);
    let unix_ms = 1_798_851_845_000;
    assert_eq!(d.world().device, [Command::SetTime { unix_ms }]);
    let a = d
        .call(&jo, "POST", "/time/set", set("1999-01-01T00:00:00Z"))
        .await;
    assert_eq!(a.fields(), ["/time"]);
    assert_eq!(
        d.call(&jo, "POST", "/time/set", set("now")).await.status,
        400
    );

    {
        let mut w = d.world();
        w.synced = true;
        w.ntp = Some(NtpState {
            stratum: 4,
            serving: false,
            sources: vec![NtpSource {
                name: "192.0.2.1".into(),
                address: "192.0.2.1".into(),
                answering: true,
                offset_ms: Some(-0.25),
                delay_ms: Some(9.5),
                last_answer: Some(1_800_000_000),
            }],
        });
    }
    let v = d.get(&jo, "/time").await;
    assert_eq!(
        (&v["state"], &v["offsetMs"]),
        (&json!("synced"), &json!(-0.25))
    );
    assert_eq!(v["sources"][0]["lastAnswer"], "2027-01-15T08:00:00Z");
    assert_eq!(v["sources"][1]["answering"], false);
    let a = d
        .call(&jo, "POST", "/time/set", set("2027-01-02T03:04:05Z"))
        .await;
    assert_eq!(a.status, 409);
}

#[tokio::test]
async fn name_light_and_button() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let v = d.get(&jo, "/system/settings").await;
    let new = json!({ "hostname": "ruddi", "statusLed": true, "resetButtonGpio": null,
        "profile": "auto" });
    assert_eq!(v, new);
    let change = json!({ "hostname": "Pi-One", "statusLed": false, "resetButtonGpio": 17,
        "profile": "lite" });
    let v = d.ok(&jo, "PATCH", "/system/settings", change).await;
    assert_eq!(
        (&v["hostname"], &v["resetButtonGpio"]),
        (&json!("pi-one"), &json!(17))
    );
    let v = d
        .ok(
            &jo,
            "PATCH",
            "/system/settings",
            json!({ "statusLed": true }),
        )
        .await;
    assert_eq!(
        (&v["statusLed"], &v["resetButtonGpio"]),
        (&json!(true), &json!(17))
    );
    let v = d
        .ok(
            &jo,
            "PATCH",
            "/system/settings",
            json!({ "resetButtonGpio": null }),
        )
        .await;
    assert_eq!(v["resetButtonGpio"], json!(null));
    let bad = json!({ "hostname": "no dots.here", "resetButtonGpio": 1 });
    let a = d.call(&jo, "PATCH", "/system/settings", Some(bad)).await;
    assert_eq!(a.fields(), ["/hostname", "/resetButtonGpio"]);
}

#[tokio::test]
async fn restart_shut_down_and_start_as_new() {
    let d = Device::start().await;
    let jo = d.claim().await;
    for path in ["/system/restart", "/system/shutdown"] {
        assert_eq!(d.call(&jo, "POST", path, None).await.status, 202);
    }
    let reset = |password: &str| Some(json!({ "password": password, "keepNetwork": true }));
    let path = "/system/factory-reset";
    let a = d.call(&jo, "POST", path, reset("not mine")).await;
    assert_eq!(a.fields(), ["/password"]);
    assert_eq!(d.world().device, [Command::Reboot {}, Command::PowerOff {}]);
    let body = json!({ "name": "script", "scope": "admin" });
    let v = d.ok(&jo, "POST", "/tokens", body).await;
    let script = Who {
        token: Some(v["secret"].as_str().unwrap().into()),
        ..Who::default()
    };
    assert_eq!(
        d.call(&script, "POST", path, reset(PASSWORD)).await.status,
        403
    );
    assert_eq!(d.call(&jo, "POST", path, reset(PASSWORD)).await.status, 202);
    let last = d.world().device.last().cloned();
    assert_eq!(last, Some(Command::FactoryReset { keep_network: true }));
}

#[tokio::test]
async fn ssh_needs_a_key_and_the_password() {
    const KEY: &str = "ssh-ed25519 \
        AAAAC3NzaC1lZDI1NTE5AAAAIGb3a7mhRzoBm7SV9nZCx4/Rr4jqWuP2MRSCpyLzcPb3 jo@laptop";
    let d = Device::start().await;
    let jo = d.claim().await;
    let v = d.get(&jo, "/ssh").await;
    assert_eq!(
        v,
        json!({ "enabled": false, "passwordLogin": false, "keys": [] })
    );
    let on = |p: Value| Some(json!({ "enabled": true, "password": p }));
    let call = async |method: &str, path: &str, body| d.call(&jo, method, path, body).await;
    assert_eq!(call("PATCH", "/ssh", on(json!(PASSWORD))).await.status, 409);

    let add = |key: &str, p: &str| Some(json!({ "key": key, "password": p }));
    let a = call("POST", "/ssh/keys", add("hello", PASSWORD)).await;
    assert_eq!(a.fields(), ["/key"]);
    let a = call("POST", "/ssh/keys", add(KEY, "wrong")).await;
    assert_eq!(a.fields(), ["/password"]);
    let a = call("POST", "/ssh/keys", add(KEY, PASSWORD)).await;
    assert_eq!(
        (a.status.as_u16(), a.json()["comment"].as_str()),
        (201, Some("jo@laptop"))
    );
    let key = a.json();
    let a = call("POST", "/ssh/keys", add(KEY, PASSWORD)).await;
    assert_eq!(a.status, 409);

    let a = call("PATCH", "/ssh", Some(json!({ "enabled": true }))).await;
    assert_eq!(a.fields(), ["/password"]);
    let a = call("PATCH", "/ssh", on(json!("wrong"))).await;
    assert_eq!(a.fields(), ["/password"]);
    let v = call("PATCH", "/ssh", on(json!(PASSWORD))).await.json();
    assert_eq!((&v["enabled"], &v["keys"][0]), (&json!(true), &key));

    let path = format!("/ssh/keys/{}", key["id"].as_str().unwrap());
    assert_eq!(call("DELETE", &path, None).await.status, 204);
    assert_eq!(call("DELETE", &path, None).await.status, 404);
    let v = d.get(&jo, "/ssh").await;
    assert_eq!(
        v,
        json!({ "enabled": false, "passwordLogin": false, "keys": [] })
    );
}

#[tokio::test]
async fn ssh_with_passwords_needs_no_key() {
    const KEY: &str = "ssh-ed25519 \
        AAAAC3NzaC1lZDI1NTE5AAAAIGb3a7mhRzoBm7SV9nZCx4/Rr4jqWuP2MRSCpyLzcPb3 jo@laptop";
    let d = Device::start().await;
    let jo = d.claim().await;
    let call = async |method: &str, path: &str, body| d.call(&jo, method, path, body).await;
    let patch = async |body: Value| call("PATCH", "/ssh", Some(body)).await;
    let state = |v: &Value| {
        (
            v["enabled"] == json!(true),
            v["passwordLogin"] == json!(true),
        )
    };
    // As stored: `enabled` never without a key.
    let stored = || {
        let text = d.world.lock().unwrap().config.clone();
        let ssh = ruddi_common::config::parse(&text).unwrap().config.ssh;
        (ssh.enabled, ssh.password_login)
    };

    let open = json!({ "enabled": true, "passwordLogin": true });
    assert_eq!(patch(open).await.fields(), ["/password"]);
    let open = |p: &str| json!({ "enabled": true, "passwordLogin": true, "password": p });
    assert_eq!(patch(open("wrong")).await.fields(), ["/password"]);
    assert_eq!(state(&patch(open(PASSWORD)).await.json()), (true, true));
    assert_eq!(stored(), (false, true));
    // The same again opens nothing new, so it asks nothing.
    let same = json!({ "enabled": true, "passwordLogin": true });
    assert_eq!(state(&patch(same).await.json()), (true, true));

    let key = json!({ "key": KEY, "password": PASSWORD });
    let key = call("POST", "/ssh/keys", Some(key)).await.json();
    assert_eq!(stored(), (true, true));
    // Only keys from now on, and back.
    let keys = json!({ "enabled": true, "passwordLogin": false });
    assert_eq!(state(&patch(keys).await.json()), (true, false));
    assert_eq!(stored(), (true, false));
    let again = json!({ "enabled": true, "passwordLogin": true });
    assert_eq!(patch(again).await.fields(), ["/password"]);
    assert_eq!(state(&patch(open(PASSWORD)).await.json()), (true, true));

    // Without the last key passwords still work.
    let path = format!("/ssh/keys/{}", key["id"].as_str().unwrap());
    assert_eq!(call("DELETE", &path, None).await.status, 204);
    assert_eq!(state(&d.get(&jo, "/ssh").await), (true, true));
    assert_eq!(stored(), (false, true));
    let keys = json!({ "enabled": true, "passwordLogin": false });
    assert_eq!(patch(keys).await.status, 409, "nobody could sign in");

    let v = patch(json!({ "enabled": false, "passwordLogin": true })).await;
    assert_eq!(state(&v.json()), (false, false));
    assert_eq!(stored(), (false, false));
}

#[tokio::test]
async fn settings_come_back_from_a_file() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let call = async |method: &str, path: &str, body| d.call(&jo, method, path, body).await;
    let rule = async |v: &str| {
        let body = json!({ "action": "block", "match": "subtree", "value": v,
            "groups": ["default"] });
        let a = call("POST", "/rules", Some(body)).await;
        assert_eq!(a.status, 201, "{:?}", a.json());
    };
    rule("one.example").await;
    rule("two.example").await;

    let a = call("GET", "/backup", None).await;
    assert_eq!(a.status, 200);
    assert_eq!(a.headers["content-type"], "application/toml");
    let name = &a.headers["content-disposition"];
    assert!(
        name.starts_with("attachment; filename=\"ruddi-settings-"),
        "{name}"
    );
    assert_eq!(a.headers["cache-control"], "no-store");
    let file = String::from_utf8(a.body).unwrap();

    let check = async |file: &str| {
        d.ok(&jo, "POST", "/backup/check", json!({ "file": file }))
            .await
    };
    let v = check(&file).await;
    assert!(v["savedAt"].is_string() && v["hostname"].is_string());
    assert_eq!(v["needsWifiPassphrase"], json!(false));
    let of = |v: &Value, part: &str| {
        let parts = v["parts"].as_array().unwrap();
        parts.iter().find(|p| p["part"] == part).unwrap()["changes"].clone()
    };
    for part in ["dns", "dhcp", "network", "system", "updates", "ssh"] {
        assert_eq!(of(&v, part), json!([]), "{part}");
    }

    // The device moves on.
    rule("three.example").await;
    let rules = d.get(&jo, "/rules").await;
    let id = rules["items"][0]["id"].as_str().unwrap();
    assert_eq!(
        call("DELETE", &format!("/rules/{id}"), None).await.status,
        204
    );
    let zone = json!({ "timeZone": "Europe/Helsinki" });
    d.ok(&jo, "PATCH", "/time", zone).await;
    let v = check(&file).await;
    assert_eq!(
        of(&v, "dns"),
        json!([{ "setting": "dns.rules", "before": null, "after": null,
            "added": 1, "removed": 1, "changed": 0 }])
    );
    assert_eq!(of(&v, "system")[0]["setting"], "system.timezone");
    assert_eq!(of(&v, "system")[0]["before"], "Europe/Helsinki");

    let restore = async |file: &str, parts: Value, password: &str| {
        let body = json!({ "file": file, "parts": parts, "password": password });
        call("POST", "/backup/restore", Some(body)).await
    };
    let a = restore(&file, json!([]), PASSWORD).await;
    assert_eq!(a.fields(), ["/parts"]);
    let a = restore("[dns]\n", json!(["dns", "dhcp"]), PASSWORD).await;
    assert_eq!(a.fields(), ["/parts/1"]);
    let a = restore(&file, json!(["dns"]), "wrong").await;
    assert_eq!(a.fields(), ["/password"]);
    let a = restore("[dns]\nblock_ttl = 4000000000", json!(["dns"]), PASSWORD).await;
    assert_eq!(a.fields(), ["/file"]);
    assert_eq!(
        d.get(&jo, "/rules").await["items"][0]["value"],
        "two.example"
    );

    let a = restore(&file, json!(["dns"]), PASSWORD).await;
    assert_eq!(
        (a.status.as_u16(), a.json()),
        (200, json!({ "networkPending": null, "dhcpLeftOff": false }))
    );
    let rules = d.get(&jo, "/rules").await;
    let values: Vec<_> = rules["items"].as_array().unwrap().iter().collect();
    assert_eq!(
        (values.len(), &values[0]["value"], &values[1]["value"]),
        (2, &json!("one.example"), &json!("two.example"))
    );
    // The other parts stay, and so do the comments of the device's file.
    assert_eq!(d.get(&jo, "/time").await["timeZone"], "Europe/Helsinki");
    assert!(d.world().config.contains("# Upstream resolvers."));

    // A script can save the settings, not bring them back.
    let body = json!({ "name": "nightly backup", "scope": "admin" });
    let v = d.ok(&jo, "POST", "/tokens", body).await;
    let admin = Who {
        token: Some(v["secret"].as_str().unwrap().to_owned()),
        ..Who::default()
    };
    assert_eq!(d.call(&admin, "GET", "/backup", None).await.status, 200);
    let body = json!({ "file": file, "parts": ["dns"], "password": PASSWORD });
    let a = d.call(&admin, "POST", "/backup/restore", Some(body)).await;
    assert_eq!(a.status, 403);
    // The largest config fits.
    let long = format!("# {}\n[dns]\n", "\"".repeat(500_000));
    assert_eq!(check(&long).await["parts"][0]["part"], "dns");
    let body = json!({ "file": "#".repeat(1_400_000) });
    let a = call("POST", "/backup/check", Some(body)).await;
    assert_eq!(a.status, 413);
}

#[tokio::test]
async fn a_restored_network_is_on_trial() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let restore = async |file: &str, parts: Value, wifi: Value| {
        let body = json!({ "file": file, "parts": parts, "password": PASSWORD,
            "wifiPassphrase": wifi });
        d.call(&jo, "POST", "/backup/restore", Some(body)).await
    };
    let dhcp = "[dhcp]\nenabled = true\n[[dhcp.scopes]]\nname = \"home\"\n\
        subnet = \"192.168.1.0/24\"\nrange_start = \"192.168.1.100\"\n\
        range_end = \"192.168.1.200\"\nrouter = \"192.168.1.1\"\n";
    let network = "[network.ethernet]\nmode = \"static\"\naddress = \"192.168.1.5/24\"\n\
        gateway = \"192.168.1.1\"\n";
    let wifi = "[network.wifi]\nenabled = true\ncountry = \"FI\"\nssid = \"attic\"\n";
    // A DHCP server without an address of its own.
    let a = restore(dhcp, json!(["dhcp"]), Value::Null).await;
    assert_eq!(a.status, 409, "{a:?}");
    let all = format!("{dhcp}{network}{wifi}");
    let v = d
        .ok(&jo, "POST", "/backup/check", json!({ "file": all }))
        .await;
    assert_eq!(v["needsWifiPassphrase"], json!(true));
    let both = json!(["dhcp", "network"]);
    let a = restore(&all, both.clone(), Value::Null).await;
    assert_eq!(a.fields(), ["/wifiPassphrase"]);
    let a = restore(&all, both.clone(), json!("short")).await;
    assert_eq!(a.fields(), ["/wifiPassphrase"]);
    assert_eq!(d.world().wifi_passphrase, None);
    let a = restore(&all, both.clone(), json!("a long passphrase")).await;
    assert!(
        a.json()["networkPending"]["remainingSeconds"].is_u64(),
        "{a:?}"
    );
    assert_eq!(
        d.world().wifi_passphrase.as_deref(),
        Some("a long passphrase")
    );
    // It starts once the address is certain.
    assert_eq!(a.json()["dhcpLeftOff"], json!(true));
    let v = d.get(&jo, "/dhcp").await;
    assert_eq!(v["enabled"], json!(false));
    assert_eq!(v["scopes"][0]["name"], "home");
    let v = d.get(&jo, "/network").await;
    assert_eq!(v["ethernet"]["address"], "192.168.1.5/24");
    let a = restore(&all, json!(["dhcp"]), Value::Null).await;
    assert_eq!(a.status, 409, "{a:?}");
    d.world().network_wait(2);
    d.ok(&jo, "POST", "/network/confirm", Value::Null).await;
    let a = restore(&all, both, Value::Null).await;
    assert_eq!(
        a.json(),
        json!({ "networkPending": null, "dhcpLeftOff": false })
    );
    assert_eq!(d.get(&jo, "/dhcp").await["enabled"], json!(true));
}

#[tokio::test]
async fn a_restored_ssh_key_needs_the_password() {
    const KEY: &str = "ssh-ed25519 \
        AAAAC3NzaC1lZDI1NTE5AAAAIGb3a7mhRzoBm7SV9nZCx4/Rr4jqWuP2MRSCpyLzcPb3 jo@laptop";
    let d = Device::start().await;
    let jo = d.claim().await;
    let file = format!("[ssh]\nenabled = true\nauthorized_keys = [\"{KEY}\"]\n");
    let restore = async |password: &str| {
        let body = json!({ "file": file, "parts": ["ssh"], "password": password });
        d.call(&jo, "POST", "/backup/restore", Some(body)).await
    };
    assert_eq!(restore("").await.fields(), ["/password"]);
    assert_eq!(d.get(&jo, "/ssh").await["keys"], json!([]));
    assert_eq!(restore(PASSWORD).await.status, 200);
    let v = d.get(&jo, "/ssh").await;
    assert_eq!(
        (&v["enabled"], &v["keys"][0]["comment"]),
        (&json!(true), &json!("jo@laptop"))
    );
}

#[tokio::test]
async fn a_file_for_support() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let get = async || d.call(&jo, "GET", "/diagnostics/bundle", None).await;
    // It is a lot of work for a Pi 1: one at a time.
    let (a, b) = tokio::join!(get(), get());
    let (a, b) = if a.status == 200 { (a, b) } else { (b, a) };
    assert_eq!((a.status.as_u16(), b.status.as_u16()), (200, 409));
    assert_eq!(a.body, b"RuDDI OS, for support\n");
    let name = &a.headers["content-disposition"];
    assert!(
        name.starts_with("attachment; filename=\"ruddi-support-"),
        "{name}"
    );
    assert_eq!(get().await.status, 200);
    let user = json!({ "name": "ann", "role": "read_only", "password": PASSWORD });
    d.ok(&jo, "POST", "/users", user).await;
    let ann = who(&d.login("ann", PASSWORD).await);
    for path in ["/diagnostics/bundle", "/backup"] {
        assert_eq!(d.call(&ann, "GET", path, None).await.status, 403, "{path}");
    }
}
