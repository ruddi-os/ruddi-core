//! `openapi/openapi.json`, the contract that the web UI is built against,
//! made from the types in [`crate::api`]. After a change there, run
//! `cargo run -p ruddi-apid --example openapi`.

use serde_json::{Map, Value, json};
use utoipa::OpenApi;

use crate::api::{
    account, backup, blocking, clients, device, dhcp, dns_settings, groups, lists, live, local_dns,
    network, privacy, queries, rules, setup, sign_in, ssh, stats, system, time, tokens, tools,
    updates, upstreams, users,
};
use crate::auth::{COOKIE, CSRF_HEADER};
use crate::problem::Problem;

const PREFIX: &str = "/api/v1";

#[derive(OpenApi)]
#[openapi(
    info(
        title = "RuDDI OS API",
        version = "1",
        description = "Errors are RFC 9457 problem documents. A browser signs in and gets a \
                       cookie; every request that changes something then needs the CSRF token \
                       from the session in the x-csrf-token header. Scripts use an API token \
                       and need neither."
    ),
    paths(
        setup::get_setup,
        setup::claim_device,
        sign_in::get_session,
        sign_in::login,
        sign_in::login_totp,
        sign_in::logout,
        account::get_account,
        account::change_password,
        account::start_totp,
        account::confirm_totp,
        account::disable_totp,
        account::new_recovery_codes,
        users::list_users,
        users::create_user,
        users::update_user,
        users::delete_user,
        tokens::list_tokens,
        tokens::create_token,
        tokens::delete_token,
        system::get_system_info,
        device::get_system_settings,
        device::update_system_settings,
        device::restart,
        device::shut_down,
        device::factory_reset,
        backup::get_backup,
        backup::check_backup,
        backup::restore_backup,
        ssh::get_ssh,
        ssh::update_ssh,
        ssh::create_ssh_key,
        ssh::delete_ssh_key,
        time::get_time,
        time::update_time,
        time::list_time_zones,
        time::set_time,
        stats::get_stats_summary,
        stats::get_stats_history,
        stats::get_stats_top,
        blocking::get_blocking,
        blocking::set_blocking,
        queries::list_queries,
        queries::clear_queries,
        live::watch_queries,
        privacy::get_privacy_settings,
        privacy::update_privacy_settings,
        upstreams::get_upstreams,
        upstreams::update_upstreams,
        upstreams::test_upstream,
        dns_settings::get_dns_settings,
        dns_settings::update_dns_settings,
        dns_settings::flush_dns_cache,
        groups::list_groups,
        groups::create_group,
        groups::update_group,
        groups::delete_group,
        lists::list_subscriptions,
        lists::get_list_catalog,
        lists::create_list,
        lists::refresh_lists,
        lists::update_list,
        lists::delete_list,
        rules::list_rules,
        rules::create_rule,
        rules::update_rule,
        rules::delete_rule,
        clients::list_clients,
        clients::update_client,
        local_dns::list_local_records,
        local_dns::create_local_record,
        local_dns::update_local_record,
        local_dns::delete_local_record,
        local_dns::list_forwarders,
        local_dns::create_forwarder,
        local_dns::delete_forwarder,
        dhcp::get_dhcp,
        dhcp::update_dhcp,
        dhcp::create_dhcp_scope,
        dhcp::update_dhcp_scope,
        dhcp::delete_dhcp_scope,
        dhcp::list_dhcp_hosts,
        dhcp::create_dhcp_host,
        dhcp::update_dhcp_host,
        dhcp::delete_dhcp_host,
        dhcp::list_dhcp_leases,
        dhcp::delete_dhcp_lease,
        dhcp::check_dhcp_servers,
        network::get_network,
        network::update_ethernet,
        network::update_wifi,
        network::confirm_network,
        tools::lookup,
        tools::explain_domain,
        system::list_diagnostics,
        system::get_diagnostics_bundle,
        updates::get_update_status,
        updates::change_update_settings,
        updates::check_for_updates,
        updates::install_update,
        updates::go_back,
        updates::dismiss_update_notice,
    ),
    components(schemas(Problem))
)]
struct Doc;

fn problem(description: &str) -> Value {
    json!({
        "description": description,
        "content": {
            "application/problem+json": {
                "schema": { "$ref": "#/components/schemas/Problem" }
            }
        }
    })
}

/// The whole document, as it is written to the file.
pub fn document() -> serde_json::Result<String> {
    let mut doc = serde_json::to_value(Doc::openapi())?;
    let mut paths = Map::new();
    if let Some(all) = doc.get_mut("paths").and_then(Value::as_object_mut) {
        for (path, mut item) in std::mem::take(all) {
            for (method, op) in item.as_object_mut().into_iter().flatten() {
                complete(&path, method, op);
            }
            paths.insert(format!("{PREFIX}{path}"), item);
        }
    }
    if let Some(doc) = doc.as_object_mut() {
        doc.insert("paths".into(), Value::Object(paths));
        doc.insert("servers".into(), json!([{ "url": "/" }]));
        doc.insert(
            "security".into(),
            json!([{ "session": [] }, { "token": [] }]),
        );
    }
    if let Some(c) = doc.get_mut("components").and_then(Value::as_object_mut) {
        c.insert(
            "responses".into(),
            json!({
                "Unauthorized": problem("Not signed in, or the session expired"),
                "Forbidden": problem("The role or the token's scope does not allow this"),
            }),
        );
        c.insert(
            "securitySchemes".into(),
            json!({
                "session": {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": COOKIE,
                    "description": format!("Changes also need the {CSRF_HEADER} header"),
                },
                "token": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Scoped, revocable API token",
                },
            }),
        );
    }
    let mut text = serde_json::to_string_pretty(&doc)?;
    text.push('\n');
    Ok(text)
}

/// Adds the answers that every endpoint behind the sign-in has.
fn complete(path: &str, method: &str, op: &mut Value) {
    if op.get("security").is_some() {
        return;
    }
    let Some(responses) = op.get_mut("responses").and_then(Value::as_object_mut) else {
        return;
    };
    let shared = |name: &str| json!({ "$ref": format!("#/components/responses/{name}") });
    responses
        .entry("401")
        .or_insert_with(|| shared("Unauthorized"));
    // Not for everybody who may read.
    let is_private = [
        "/account",
        "/backup",
        "/diagnostics/bundle",
        "/tokens",
        "/users",
    ]
    .iter()
    .any(|p| path.starts_with(p));
    if method != "get" || is_private {
        responses
            .entry("403")
            .or_insert_with(|| shared("Forbidden"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../openapi/openapi.json");
        let file = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            file == document().unwrap(),
            "run: cargo run -p ruddi-apid --example openapi"
        );
    }

    #[test]
    fn every_reference_has_its_target() {
        let doc: Value = serde_json::from_str(&document().unwrap()).unwrap();
        let mut open = vec![&doc];
        let mut seen = 0;
        while let Some(v) = open.pop() {
            match v {
                Value::Object(o) => {
                    if let Some(Value::String(r)) = o.get("$ref") {
                        let pointer = r.strip_prefix('#').unwrap();
                        assert!(doc.pointer(pointer).is_some(), "{r}");
                        seen += 1;
                    }
                    open.extend(o.values());
                }
                Value::Array(a) => open.extend(a),
                _ => {}
            }
        }
        assert!(seen > 100, "{seen}");
    }

    #[test]
    fn only_the_way_in_is_open() {
        let doc: Value = serde_json::from_str(&document().unwrap()).unwrap();
        let mut open = Vec::new();
        for (path, item) in doc["paths"].as_object().unwrap() {
            for (method, op) in item.as_object().unwrap() {
                if op.get("security").is_some() {
                    open.push(format!("{method} {path}"));
                }
            }
        }
        open.sort();
        assert_eq!(
            open,
            [
                "get /api/v1/setup",
                "post /api/v1/auth/login",
                "post /api/v1/auth/login/totp",
                "post /api/v1/setup/claim",
            ]
        );
    }
}
