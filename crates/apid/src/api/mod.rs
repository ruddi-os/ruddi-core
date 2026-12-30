//! REST API v1. One module per page of the web UI; the types here are the
//! contract, from which `openapi/openapi.json` is generated.

use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Request};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use http::request::Parts;
use http::{HeaderValue, header};
use serde::de::DeserializeOwned;

use crate::crypto;
use crate::problem::{Invalid, Problem};
use crate::state::App;

pub mod account;
pub mod backup;
pub mod blocking;
pub mod clients;
pub mod device;
pub mod dhcp;
pub mod dns_settings;
pub mod groups;
pub mod lists;
pub mod live;
pub mod local_dns;
pub mod network;
pub mod privacy;
pub mod queries;
pub mod rules;
pub mod setup;
pub mod sign_in;
pub mod ssh;
pub mod stats;
pub mod system;
pub mod time;
pub mod tokens;
pub mod tools;
pub mod updates;
pub mod upstreams;
pub mod users;

/// A JSON body; what is wrong with it comes back as a [`Problem`].
pub struct Json<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Json<T> {
    type Rejection = Problem;

    async fn from_request(request: Request, state: &S) -> Result<Self, Problem> {
        let axum::Json(value) = axum::Json::<T>::from_request(request, state).await?;
        Ok(Self(value))
    }
}

/// Query parameters.
pub struct Query<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for Query<T> {
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Problem> {
        let axum::extract::Query(value) =
            axum::extract::Query::<T>::from_request_parts(parts, state).await?;
        Ok(Self(value))
    }
}

/// The id at the end of a path.
pub struct Id(pub String);

impl<S: Send + Sync> FromRequestParts<S> for Id {
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Problem> {
        let axum::extract::Path(value) =
            axum::extract::Path::<String>::from_request_parts(parts, state).await?;
        Ok(Self(value))
    }
}

/// The same choices in the config or a protocol and in the API.
macro_rules! same_variants {
    ($a:ty, $b:ty: $($v:ident)*) => {
        impl From<$a> for $b {
            fn from(v: $a) -> Self {
                match v { $(<$a>::$v => Self::$v,)* }
            }
        }
    };
}
use same_variants;

/// Longest comment or description, in characters.
const MAX_COMMENT: usize = 200;

/// For `serde(default)`.
fn yes() -> bool {
    true
}

/// A line of text from a form: trimmed, not too long, nothing invisible.
fn line(errors: &mut Invalid, pointer: &str, text: &str, min: usize, max: usize) -> String {
    let text = text.trim();
    if text.chars().any(char::is_control) {
        errors.push(pointer, "Use one line of plain text.");
    } else if text.chars().count() > max {
        errors.push(pointer, format!("Use at most {max} characters."));
    } else if text.chars().count() < min {
        errors.push(pointer, "This is needed.");
    }
    text.to_owned()
}

/// Ids are made from what makes an entry unique, because the config has
/// none.
fn id_of(parts: &[&str]) -> String {
    let hash = crypto::sha256(parts.join("|").as_bytes());
    crypto::hex(hash.first_chunk::<8>().map_or(&hash[..], |h| h.as_slice()))
}

/// The plain letters of a Latin letter with a mark.
fn unmarked(c: char) -> Option<&'static str> {
    Some(match c {
        'à'..='å' | 'ā' | 'ă' | 'ą' => "a",
        'æ' => "ae",
        'ç' | 'ć' | 'č' => "c",
        'ď' | 'đ' | 'ð' => "d",
        'è'..='ë' | 'ē' | 'ė' | 'ę' | 'ě' => "e",
        'ì'..='ï' | 'ī' | 'į' | 'ı' => "i",
        'ł' => "l",
        'ñ' | 'ń' | 'ň' => "n",
        'ò'..='ö' | 'ø' | 'ō' | 'ő' => "o",
        'œ' => "oe",
        'ř' => "r",
        'ś' | 'š' | 'ş' | 'ș' => "s",
        'ß' => "ss",
        'ť' | 'ţ' | 'ț' => "t",
        'ù'..='ü' | 'ū' | 'ů' | 'ű' | 'ų' => "u",
        'ý' | 'ÿ' => "y",
        'ź' | 'ž' | 'ż' => "z",
        _ => return None,
    })
}

/// An id made from a name: `Kids & Co` becomes `kids-co`, or `kids-co-2`
/// if that is taken.
fn slug(name: &str, fallback: &str, max: usize, is_taken: impl Fn(&str) -> bool) -> String {
    let mut base = String::new();
    for c in name.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            base.push(c);
        } else if let Some(plain) = unmarked(c) {
            base.push_str(plain);
        } else if !base.is_empty() && !base.ends_with('-') {
            base.push('-');
        }
    }
    base.truncate(max.saturating_sub(5));
    let base = base.trim_end_matches('-');
    let base = if base.is_empty() { fallback } else { base };
    if !is_taken(base) {
        return base.to_owned();
    }
    (2..)
        .map(|n: u32| format!("{base}-{n}"))
        .find(|id| !is_taken(id))
        .unwrap_or_default()
}

pub async fn no_such_endpoint() -> Problem {
    Problem::not_found("No such endpoint")
}

/// A file that the browser saves. `name` has no quotes in it.
fn download(kind: &'static str, name: &str, text: String) -> Result<Response, Problem> {
    let name = format!("attachment; filename=\"{name}\"");
    let name = HeaderValue::from_str(&name).map_err(Problem::internal)?;
    let headers = [
        (header::CONTENT_TYPE, HeaderValue::from_static(kind)),
        (header::CONTENT_DISPOSITION, name),
    ];
    Ok((headers, text).into_response())
}

/// Runs something that waits for the card.
pub async fn blocking<T: Send + 'static, E: Send + 'static>(
    f: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T, Problem>
where
    Problem: From<E>,
{
    Ok(tokio::task::spawn_blocking(f).await??)
}

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/setup", get(setup::get_setup))
        .route("/setup/claim", post(setup::claim_device))
        .route("/auth/session", get(sign_in::get_session))
        .route("/auth/login", post(sign_in::login))
        .route("/auth/login/totp", post(sign_in::login_totp))
        .route("/auth/logout", post(sign_in::logout))
        .route("/account", get(account::get_account))
        .route("/account/password", post(account::change_password))
        .route("/account/totp", post(account::start_totp))
        .route("/account/totp/confirm", post(account::confirm_totp))
        .route("/account/totp/disable", post(account::disable_totp))
        .route("/account/recovery-codes", post(account::new_recovery_codes))
        .route("/users", get(users::list_users).post(users::create_user))
        .route(
            "/users/{name}",
            patch(users::update_user).delete(users::delete_user),
        )
        .route(
            "/tokens",
            get(tokens::list_tokens).post(tokens::create_token),
        )
        .route("/tokens/{id}", delete(tokens::delete_token))
        .route("/system/info", get(system::get_system_info))
        .route(
            "/system/settings",
            get(device::get_system_settings).patch(device::update_system_settings),
        )
        .route("/system/restart", post(device::restart))
        .route("/system/shutdown", post(device::shut_down))
        .route("/system/factory-reset", post(device::factory_reset))
        .route("/backup", get(backup::get_backup))
        .route(
            "/backup/check",
            post(backup::check_backup).layer(DefaultBodyLimit::max(backup::MAX_BODY)),
        )
        .route(
            "/backup/restore",
            post(backup::restore_backup).layer(DefaultBodyLimit::max(backup::MAX_BODY)),
        )
        .route("/ssh", get(ssh::get_ssh).patch(ssh::update_ssh))
        .route("/ssh/keys", post(ssh::create_ssh_key))
        .route("/ssh/keys/{id}", delete(ssh::delete_ssh_key))
        .route("/diagnostics", get(system::list_diagnostics))
        .route("/diagnostics/bundle", get(system::get_diagnostics_bundle))
        .route("/stats/summary", get(stats::get_stats_summary))
        .route("/stats/history", get(stats::get_stats_history))
        .route("/stats/top", get(stats::get_stats_top))
        .route(
            "/blocking",
            put(blocking::set_blocking).get(blocking::get_blocking),
        )
        .route("/queries/live", get(live::watch_queries))
        .route(
            "/queries",
            get(queries::list_queries).delete(queries::clear_queries),
        )
        .route(
            "/groups",
            get(groups::list_groups).post(groups::create_group),
        )
        .route(
            "/groups/{id}",
            patch(groups::update_group).delete(groups::delete_group),
        )
        .route(
            "/lists",
            get(lists::list_subscriptions).post(lists::create_list),
        )
        .route("/lists/catalog", get(lists::get_list_catalog))
        .route("/lists/refresh", post(lists::refresh_lists))
        .route(
            "/lists/{id}",
            patch(lists::update_list).delete(lists::delete_list),
        )
        .route("/rules", get(rules::list_rules).post(rules::create_rule))
        .route(
            "/rules/{id}",
            patch(rules::update_rule).delete(rules::delete_rule),
        )
        .route("/clients", get(clients::list_clients))
        .route("/clients/{id}", patch(clients::update_client))
        .route(
            "/local-dns/records",
            get(local_dns::list_local_records).post(local_dns::create_local_record),
        )
        .route(
            "/local-dns/records/{id}",
            patch(local_dns::update_local_record).delete(local_dns::delete_local_record),
        )
        .route(
            "/local-dns/forwarders",
            get(local_dns::list_forwarders).post(local_dns::create_forwarder),
        )
        .route(
            "/local-dns/forwarders/{id}",
            delete(local_dns::delete_forwarder),
        )
        .route("/dhcp", get(dhcp::get_dhcp).patch(dhcp::update_dhcp))
        .route("/dhcp/scopes", post(dhcp::create_dhcp_scope))
        .route(
            "/dhcp/scopes/{name}",
            patch(dhcp::update_dhcp_scope).delete(dhcp::delete_dhcp_scope),
        )
        .route(
            "/dhcp/hosts",
            get(dhcp::list_dhcp_hosts).post(dhcp::create_dhcp_host),
        )
        .route(
            "/dhcp/hosts/{id}",
            patch(dhcp::update_dhcp_host).delete(dhcp::delete_dhcp_host),
        )
        .route("/dhcp/leases", get(dhcp::list_dhcp_leases))
        .route("/dhcp/leases/{ip}", delete(dhcp::delete_dhcp_lease))
        .route("/dhcp/check", post(dhcp::check_dhcp_servers))
        .route("/network", get(network::get_network))
        .route("/network/ethernet", patch(network::update_ethernet))
        .route("/network/wifi", patch(network::update_wifi))
        .route("/network/confirm", post(network::confirm_network))
        .route(
            "/upstreams",
            get(upstreams::get_upstreams).patch(upstreams::update_upstreams),
        )
        .route("/upstreams/test", post(upstreams::test_upstream))
        .route(
            "/dns/settings",
            get(dns_settings::get_dns_settings).patch(dns_settings::update_dns_settings),
        )
        .route("/dns/flush-cache", post(dns_settings::flush_dns_cache))
        .route(
            "/privacy",
            get(privacy::get_privacy_settings).patch(privacy::update_privacy_settings),
        )
        .route("/time", get(time::get_time).patch(time::update_time))
        .route("/time/zones", get(time::list_time_zones))
        .route("/time/set", post(time::set_time))
        .route("/tools/lookup", post(tools::lookup))
        .route("/tools/explain", get(tools::explain_domain))
        .route(
            "/updates",
            get(updates::get_update_status).patch(updates::change_update_settings),
        )
        .route("/updates/check", post(updates::check_for_updates))
        .route("/updates/install", post(updates::install_update))
        .route("/updates/go-back", post(updates::go_back))
        .route("/updates/dismiss", post(updates::dismiss_update_notice))
        .method_not_allowed_fallback(|| async {
            Problem::new(
                http::StatusCode::METHOD_NOT_ALLOWED,
                "This endpoint does not do that",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_make_ids() {
        let free = |_: &str| false;
        assert_eq!(slug("Kids & Co!", "group", 32, free), "kids-co");
        assert_eq!(slug("Äidin työhuone", "group", 32, free), "aidin-tyohuone");
        assert_eq!(slug("子供", "group", 32, free), "group");
        let taken = |id: &str| id == "group" || id == "group-2";
        assert_eq!(slug("..", "group", 32, taken), "group-3");
        let long = slug(&"a".repeat(80), "group", 32, |id| id.len() == 27);
        assert_eq!(long, format!("{}-2", "a".repeat(27)));
    }

    #[test]
    fn lines_are_trimmed_and_checked() {
        let check = |text: &str| {
            let mut errors = Invalid::new();
            let out = line(&mut errors, "/name", text, 1, 4);
            errors.finish().ok().map(|()| out)
        };
        assert_eq!(check("  äöå ").as_deref(), Some("äöå"));
        for bad in ["", "  ", "12345", "a\nb"] {
            assert_eq!(check(bad), None, "{bad:?}");
        }
    }
}
