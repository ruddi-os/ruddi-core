//! Allow and block rules that the owner wrote.

use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use ruddi_common::config::Config;
use ruddi_common::dnsconfig::canonical_name;
use ruddi_common::dnspolicy::{self, MAX_RULES, Rule, qtype_number};
use ruddi_common::querylog::ReasonKind;
use serde::{Deserialize, Serialize};
use toml_edit::Table;
use utoipa::ToSchema;

use super::clients::check_groups;
use super::{Id, Json, MAX_COMMENT, line};
use crate::auth::{Admin, Reader};
use crate::clock::{self, Time};
use crate::config::{Edited, add, entries, set, set_or_clear, strings};
use crate::history::a_day_ago;
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

/// 2026-01-01. Rule ids count the seconds from here, so that the id of a
/// removed rule is not used again: the history still has it.
const ID_EPOCH: i64 = 1_767_225_600;
const MAX_VALUE: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Allow,
    Block,
}

/// exact: this name only. subtree: the name and every name under it. regex:
/// Rust regex syntax, searched in the name; use ^ and $ for the whole name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum RuleMatch {
    Exact,
    Subtree,
    Regex,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DomainRule {
    pub id: String,
    pub action: RuleAction,
    #[serde(rename = "match")]
    pub match_: RuleMatch,
    pub value: String,
    pub comment: String,
    pub enabled: bool,
    pub groups: Vec<String>,
    /// Query types the rule is for; empty: all
    pub query_types: Vec<String>,
    /// Regex only: the rule is for names that do not match
    pub invert: bool,
    /// What a blocked name gets: nxdomain, null, nodata, refused or an IP
    /// address; empty: the usual answer
    pub reply: String,
    #[schema(required = true)]
    pub created_at: Option<Time>,
    #[serde(rename = "hits24h")]
    pub hits_24h: u64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DomainRules {
    pub items: Vec<DomainRule>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleInput {
    pub action: RuleAction,
    #[serde(rename = "match")]
    pub match_: RuleMatch,
    #[schema(min_length = 1, max_length = 255)]
    pub value: String,
    #[serde(default)]
    #[schema(max_length = 200)]
    pub comment: String,
    #[serde(default = "super::yes")]
    pub enabled: bool,
    #[schema(min_items = 1)]
    pub groups: Vec<String>,
    /// For example A, AAAA, HTTPS; empty: all
    #[serde(default)]
    #[schema(max_items = 16)]
    pub query_types: Vec<String>,
    #[serde(default)]
    pub invert: bool,
    #[serde(default)]
    #[schema(max_length = 64)]
    pub reply: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleUpdate {
    #[schema(nullable = false)]
    pub action: Option<RuleAction>,
    #[serde(rename = "match")]
    #[schema(nullable = false)]
    pub match_: Option<RuleMatch>,
    #[schema(nullable = false, min_length = 1, max_length = 255)]
    pub value: Option<String>,
    #[schema(nullable = false, max_length = 200)]
    pub comment: Option<String>,
    #[schema(nullable = false)]
    pub enabled: Option<bool>,
    #[schema(nullable = false, min_items = 1)]
    pub groups: Option<Vec<String>>,
    #[schema(nullable = false, max_items = 16)]
    pub query_types: Option<Vec<String>>,
    #[schema(nullable = false)]
    pub invert: Option<bool>,
    #[schema(nullable = false, max_length = 64)]
    pub reply: Option<String>,
}

fn view(r: &Rule, hits: u64) -> DomainRule {
    DomainRule {
        id: r.id.to_string(),
        action: match r.action {
            dnspolicy::RuleAction::Allow => RuleAction::Allow,
            dnspolicy::RuleAction::Deny => RuleAction::Block,
        },
        match_: match r.match_ {
            dnspolicy::RuleMatch::Exact => RuleMatch::Exact,
            dnspolicy::RuleMatch::Subtree => RuleMatch::Subtree,
            dnspolicy::RuleMatch::Regex => RuleMatch::Regex,
        },
        value: r.value.clone(),
        comment: r.comment.clone(),
        enabled: r.enabled,
        groups: r.groups.clone(),
        query_types: r.qtypes.clone(),
        invert: r.invert,
        reply: r.reply.clone(),
        created_at: (r.created > 0).then(|| Time::from_unix(r.created)),
        hits_24h: hits,
    }
}

/// `rule` with the changes, checked as far as `sysd` would not say it
/// better.
fn changed(mut rule: Rule, c: &RuleUpdate, config: &Config, errors: &mut Invalid) -> Rule {
    if let Some(a) = c.action {
        rule.action = match a {
            RuleAction::Allow => dnspolicy::RuleAction::Allow,
            RuleAction::Block => dnspolicy::RuleAction::Deny,
        };
    }
    if let Some(m) = c.match_ {
        rule.match_ = match m {
            RuleMatch::Exact => dnspolicy::RuleMatch::Exact,
            RuleMatch::Subtree => dnspolicy::RuleMatch::Subtree,
            RuleMatch::Regex => dnspolicy::RuleMatch::Regex,
        };
    }
    if let Some(v) = &c.value {
        rule.value = line(errors, "/value", v, 1, MAX_VALUE);
    }
    match rule.match_ {
        dnspolicy::RuleMatch::Exact => rule.value = canonical_name(&rule.value),
        dnspolicy::RuleMatch::Subtree => {
            // `*.example.org` is how others write it.
            let name = canonical_name(&rule.value);
            rule.value = name.strip_prefix("*.").unwrap_or(&name).to_owned();
        }
        dnspolicy::RuleMatch::Regex => {}
    }
    if let Some(v) = &c.comment {
        rule.comment = line(errors, "/comment", v, 0, MAX_COMMENT);
    }
    if let Some(v) = c.enabled {
        rule.enabled = v;
    }
    if let Some(v) = &c.groups {
        check_groups(errors, config, v);
        rule.groups.clone_from(v);
    }
    if let Some(v) = &c.query_types {
        if v.iter().any(|t| qtype_number(t).is_none()) {
            errors.push("/queryTypes", "Use query types such as A, AAAA or HTTPS.");
        }
        rule.qtypes = v.iter().map(|t| t.trim().to_ascii_uppercase()).collect();
    }
    if let Some(v) = c.invert {
        rule.invert = v;
    }
    if let Some(v) = &c.reply {
        rule.reply = v.trim().to_ascii_lowercase();
    }
    rule
}

fn is_same(a: &Rule, b: &Rule) -> bool {
    a.action == b.action
        && a.match_ == b.match_
        && a.value == b.value
        && a.qtypes == b.qtypes
        && a.invert == b.invert
}

fn write(t: &mut Table, r: &Rule) {
    let d = Rule::default();
    set(t, "id", i64::from(r.id));
    let action = match r.action {
        dnspolicy::RuleAction::Allow => "allow",
        dnspolicy::RuleAction::Deny => "deny",
    };
    set(t, "action", action);
    let match_ = match r.match_ {
        dnspolicy::RuleMatch::Exact => "exact",
        dnspolicy::RuleMatch::Subtree => "subtree",
        dnspolicy::RuleMatch::Regex => "regex",
    };
    set(t, "match", match_);
    set(t, "value", r.value.as_str());
    set_or_clear(t, "comment", r.comment.as_str(), r.comment.is_empty());
    set_or_clear(t, "enabled", r.enabled, r.enabled);
    set_or_clear(t, "groups", strings(&r.groups), r.groups == d.groups);
    let created = i64::try_from(r.created).unwrap_or(0);
    set_or_clear(t, "created", created, created == 0);
    set_or_clear(t, "qtypes", strings(&r.qtypes), r.qtypes.is_empty());
    set_or_clear(t, "invert", r.invert, !r.invert);
    set_or_clear(t, "reply", r.reply.as_str(), r.reply.is_empty());
}

fn next_id(rules: &[Rule], now: i64) -> u32 {
    let highest = rules.iter().map(|r| r.id).max().unwrap_or(0);
    let by_time = u32::try_from(now - ID_EPOCH).unwrap_or(0);
    highest.saturating_add(1).max(by_time)
}

fn no_such_rule() -> Problem {
    Problem::not_found("No such rule")
}

fn place(config: &Config, id: &str) -> Result<usize> {
    let rules = &config.dns.rules;
    rules
        .iter()
        .position(|r| r.id.to_string() == id)
        .ok_or_else(no_such_rule)
}

/// Queries each rule decided in the last 24 hours.
async fn views<'a>(app: &App, rules: impl Iterator<Item = &'a Rule>) -> Result<Vec<DomainRule>> {
    let reasons = app.history.reasons(a_day_ago()).await?;
    Ok(rules
        .map(|r| {
            let id = r.id.to_string();
            let hits = [ReasonKind::Rule, ReasonKind::Regex, ReasonKind::AllowRule]
                .iter()
                .filter_map(|kind| reasons.get(&(*kind, id.clone())))
                .sum();
            view(r, hits)
        })
        .collect())
}

/// All rules
#[utoipa::path(get, path = "/rules", tag = "rules", operation_id = "listRules",
    responses((status = 200, body = DomainRules)))]
pub async fn list_rules(State(app): State<Arc<App>>, _: Reader) -> Result<axum::Json<DomainRules>> {
    let config = app.config.get().await?;
    let items = views(&app, config.config.dns.rules.iter()).await?;
    Ok(axum::Json(DomainRules { items }))
}

/// Add a rule
#[utoipa::path(post, path = "/rules", tag = "rules", operation_id = "createRule",
    request_body = RuleInput,
    responses((status = 201, body = DomainRule),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn create_rule(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(b): Json<RuleInput>,
) -> Result<(StatusCode, axum::Json<DomainRule>)> {
    let input = RuleUpdate {
        action: Some(b.action),
        match_: Some(b.match_),
        value: Some(b.value),
        comment: Some(b.comment),
        enabled: Some(b.enabled),
        groups: Some(b.groups),
        query_types: Some(b.query_types),
        invert: Some(b.invert),
        reply: Some(b.reply),
    };
    let rule = app
        .config
        .edit(|doc, config| {
            let rules = &config.dns.rules;
            let now = clock::now();
            let new = Rule {
                id: next_id(rules, now),
                created: u64::try_from(now).unwrap_or(0),
                ..Rule::default()
            };
            let mut errors = Invalid::new();
            let rule = changed(new, &input, config, &mut errors);
            errors.finish()?;
            if rules.iter().any(|r| is_same(r, &rule)) {
                return Err(Problem::conflict("This rule is already here"));
            }
            if rules.len() >= MAX_RULES {
                return Err(Problem::conflict("There are too many rules"));
            }
            let mut table = Table::new();
            write(&mut table, &rule);
            let at = add(doc, "dns", "rules", table)?;
            Ok(Edited::at(rule, "dns.rules", at))
        })
        .await?;
    tracing::info!(rule = rule.id, by = %me.user.name, "rule added");
    Ok((StatusCode::CREATED, axum::Json(view(&rule, 0))))
}

/// Change a rule
#[utoipa::path(patch, path = "/rules/{id}", tag = "rules", operation_id = "updateRule",
    params(("id" = String, Path)), request_body = RuleUpdate,
    responses((status = 200, body = DomainRule),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 404, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn update_rule(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(id): Id,
    Json(change): Json<RuleUpdate>,
) -> Result<axum::Json<DomainRule>> {
    let rule = app
        .config
        .edit(|doc, config| {
            let at = place(config, &id)?;
            let rules = &config.dns.rules;
            let old = rules.get(at).ok_or_else(no_such_rule)?;
            let mut errors = Invalid::new();
            let rule = changed(old.clone(), &change, config, &mut errors);
            errors.finish()?;
            if rules.iter().any(|r| r.id != rule.id && is_same(r, &rule)) {
                return Err(Problem::conflict("Another rule already says this"));
            }
            let table = entries(doc, "dns", "rules")?
                .get_mut(at)
                .ok_or_else(no_such_rule)?;
            write(table, &rule);
            Ok(Edited::at(rule, "dns.rules", at))
        })
        .await?;
    tracing::info!(rule = rule.id, by = %me.user.name, "rule changed");
    let view = views(&app, std::iter::once(&rule)).await?.pop();
    view.map(axum::Json).ok_or_else(no_such_rule)
}

/// Remove a rule
#[utoipa::path(delete, path = "/rules/{id}", tag = "rules", operation_id = "deleteRule",
    params(("id" = String, Path)),
    responses((status = 204, description = "Done"),
        (status = 404, body = Problem, content_type = "application/problem+json")))]
pub async fn delete_rule(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(id): Id,
) -> Result<StatusCode> {
    app.config
        .edit(|doc, config| {
            entries(doc, "dns", "rules")?.remove(place(config, &id)?);
            Ok(Edited::new(()))
        })
        .await?;
    tracing::info!(rule = %id, by = %me.user.name, "rule removed");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_is_read_back() {
        let rule = Rule {
            id: 9,
            action: dnspolicy::RuleAction::Allow,
            match_: dnspolicy::RuleMatch::Regex,
            value: "^a\\.\"x\"$".into(),
            comment: "why".into(),
            enabled: false,
            groups: vec!["default".into(), "kids".into()],
            created: 1_800_000_000,
            qtypes: vec!["A".into()],
            invert: true,
            reply: String::new(),
        };
        let plain = Rule {
            id: 10,
            value: "example.org".into(),
            ..Rule::default()
        };
        let mut doc: toml_edit::DocumentMut = "schema = 1\n".parse().unwrap();
        for r in [&rule, &plain] {
            let mut t = Table::new();
            write(&mut t, r);
            entries(&mut doc, "dns", "rules").unwrap().push(t);
        }
        let text = doc.to_string();
        assert!(text.ends_with(
            "[[dns.rules]]\nid = 10\naction = \"deny\"\nmatch = \"exact\"\n\
             value = \"example.org\"\n"
        ));
        // `config::parse` wants the group to exist.
        let text = format!("{text}\n[[dns.groups]]\nid = \"kids\"\n");
        let read = ruddi_common::config::parse(&text).unwrap().config;
        assert_eq!(read.dns.rules, [rule, plain]);
    }

    #[test]
    fn names_are_written_one_way() {
        let change = |m, v: &str| RuleUpdate {
            action: None,
            match_: Some(m),
            value: Some(v.into()),
            comment: None,
            enabled: None,
            groups: None,
            query_types: None,
            invert: None,
            reply: None,
        };
        let value = |m, v| {
            let mut errors = Invalid::new();
            let r = changed(
                Rule::default(),
                &change(m, v),
                &Config::default(),
                &mut errors,
            );
            errors.finish().map(|()| r.value).unwrap_or_default()
        };
        assert_eq!(value(RuleMatch::Subtree, "*.Example.ORG."), "example.org");
        assert_eq!(
            value(RuleMatch::Exact, " Ads.Example.org "),
            "ads.example.org"
        );
        assert_eq!(value(RuleMatch::Regex, "^Ad\\d"), "^Ad\\d");
        assert_eq!(value(RuleMatch::Exact, " "), "");
    }

    #[test]
    fn ids_are_not_used_again() {
        let rule = |id| Rule {
            id,
            ..Rule::default()
        };
        assert_eq!(next_id(&[], ID_EPOCH + 100), 100);
        assert_eq!(next_id(&[rule(100)], ID_EPOCH + 100), 101);
        assert_eq!(next_id(&[rule(5)], 0), 6, "with the clock behind");
    }
}
