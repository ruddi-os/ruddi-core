//! Groups: who gets which lists and rules.

use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use ruddi_common::config::Config;
use ruddi_common::dnspolicy::{self, DEFAULT_GROUP, MAX_GROUPS};
use serde::{Deserialize, Serialize};
use toml_edit::{DocumentMut, Table};
use utoipa::ToSchema;

use super::clients::Directory;
use super::{Id, Json, MAX_COMMENT, line, slug};
use crate::auth::{Admin, Reader};
use crate::config::{Edited, add, entries, set, set_or_clear, strings};
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

const MAX_NAME: usize = 64;
const MAX_ID: usize = 32;

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub id: String,
    pub name: String,
    pub description: String,
    /// Clients in no other group use it. It can't be removed.
    pub is_default: bool,
    /// Clients in the group
    pub clients: usize,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Groups {
    pub items: Vec<Group>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupInput {
    #[schema(min_length = 1, max_length = 64)]
    pub name: String,
    #[serde(default)]
    #[schema(max_length = 200)]
    pub description: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupUpdate {
    #[schema(nullable = false, min_length = 1, max_length = 64)]
    pub name: Option<String>,
    #[schema(nullable = false, max_length = 200)]
    pub description: Option<String>,
}

/// The configured groups, `default` always first.
fn all(config: &Config) -> Vec<dnspolicy::Group> {
    let mut default = dnspolicy::Group {
        id: DEFAULT_GROUP.into(),
        ..dnspolicy::Group::default()
    };
    let mut rest = Vec::new();
    for g in &config.dns.groups {
        if g.id == DEFAULT_GROUP {
            default = g.clone();
        } else {
            rest.push(g.clone());
        }
    }
    rest.insert(0, default);
    for g in &mut rest {
        if g.name.is_empty() {
            g.name = if g.id == DEFAULT_GROUP {
                "Default".into()
            } else {
                g.id.clone()
            };
        }
    }
    rest
}

fn view(g: dnspolicy::Group, clients: usize) -> Group {
    Group {
        is_default: g.id == DEFAULT_GROUP,
        id: g.id,
        name: g.name,
        description: g.description,
        clients,
    }
}

async fn views(app: &Arc<App>) -> Result<Vec<Group>> {
    let directory = Directory::load_all(app).await?;
    let members: Vec<_> = directory
        .devices()
        .iter()
        .map(|d| directory.groups(d))
        .collect();
    let config = app.config.get().await?;
    Ok(all(&config.config)
        .into_iter()
        .map(|g| {
            let clients = members.iter().filter(|m| m.contains(&g.id)).count();
            view(g, clients)
        })
        .collect())
}

fn name_taken(config: &Config, name: &str, but: Option<&str>) -> Result<()> {
    let taken = all(config)
        .iter()
        .any(|g| g.name.to_lowercase() == name.to_lowercase() && Some(g.id.as_str()) != but);
    if taken {
        return Err(Invalid::one("/name", "Another group has this name."));
    }
    Ok(())
}

/// All groups
#[utoipa::path(get, path = "/groups", tag = "groups", operation_id = "listGroups",
    responses((status = 200, body = Groups)))]
pub async fn list_groups(State(app): State<Arc<App>>, _: Reader) -> Result<axum::Json<Groups>> {
    Ok(axum::Json(Groups {
        items: views(&app).await?,
    }))
}

/// Add a group
#[utoipa::path(post, path = "/groups", tag = "groups", operation_id = "createGroup",
    request_body = GroupInput,
    responses((status = 201, body = Group),
        (status = 400, body = Problem, content_type = "application/problem+json")))]
pub async fn create_group(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(body): Json<GroupInput>,
) -> Result<(StatusCode, axum::Json<Group>)> {
    let mut errors = Invalid::new();
    let name = line(&mut errors, "/name", &body.name, 1, MAX_NAME);
    let description = line(
        &mut errors,
        "/description",
        &body.description,
        0,
        MAX_COMMENT,
    );
    errors.finish()?;
    let group = app
        .config
        .edit(|doc, config| {
            name_taken(config, &name, None)?;
            let groups = all(config);
            if groups.len() >= MAX_GROUPS {
                return Err(Problem::conflict("There are too many groups"));
            }
            let id = slug(&name, "group", MAX_ID, |id| {
                groups.iter().any(|g| g.id == id)
            });
            let mut table = Table::new();
            set(&mut table, "id", id.as_str());
            set(&mut table, "name", name.as_str());
            set_or_clear(
                &mut table,
                "description",
                description.as_str(),
                description.is_empty(),
            );
            let at = add(doc, "dns", "groups", table)?;
            let group = dnspolicy::Group {
                id,
                name: name.clone(),
                description: description.clone(),
                response_mode: None,
            };
            Ok(Edited::at(group, "dns.groups", at))
        })
        .await?;
    tracing::info!(group = %group.id, by = %me.user.name, "group added");
    Ok((StatusCode::CREATED, axum::Json(view(group, 0))))
}

/// Rename or describe a group
#[utoipa::path(patch, path = "/groups/{id}", tag = "groups", operation_id = "updateGroup",
    params(("id" = String, Path)), request_body = GroupUpdate,
    responses((status = 200, body = Group),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 404, body = Problem, content_type = "application/problem+json")))]
pub async fn update_group(
    State(app): State<Arc<App>>,
    _: Admin,
    Id(id): Id,
    Json(body): Json<GroupUpdate>,
) -> Result<axum::Json<Group>> {
    let mut errors = Invalid::new();
    let name = body
        .name
        .map(|n| line(&mut errors, "/name", &n, 1, MAX_NAME));
    let description = body
        .description
        .map(|d| line(&mut errors, "/description", &d, 0, MAX_COMMENT));
    errors.finish()?;
    app.config
        .edit(|doc, config| {
            if !all(config).iter().any(|g| g.id == id) {
                return Err(no_such_group());
            }
            if let Some(name) = &name {
                name_taken(config, name, Some(&id))?;
            }
            let at = match config.dns.groups.iter().position(|g| g.id == id) {
                Some(at) => at,
                None => {
                    // `default` needs no entry until it says something.
                    let mut table = Table::new();
                    set(&mut table, "id", id.as_str());
                    add(doc, "dns", "groups", table)?
                }
            };
            let table = entries(doc, "dns", "groups")?
                .get_mut(at)
                .ok_or_else(no_such_group)?;
            if let Some(name) = &name {
                set(table, "name", name.as_str());
            }
            if let Some(d) = &description {
                set_or_clear(table, "description", d.as_str(), d.is_empty());
            }
            Ok(Edited::at((), "dns.groups", at))
        })
        .await?;
    views(&app)
        .await?
        .into_iter()
        .find(|g| g.id == id)
        .map(axum::Json)
        .ok_or_else(no_such_group)
}

fn no_such_group() -> Problem {
    Problem::not_found("No such group")
}

/// Remove a group. Its clients go back to the default group. Lists and
/// rules that only this group used are turned off.
#[utoipa::path(delete, path = "/groups/{id}", tag = "groups", operation_id = "deleteGroup",
    params(("id" = String, Path)),
    responses((status = 204, description = "Done"),
        (status = 404, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn delete_group(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(id): Id,
) -> Result<StatusCode> {
    if id == DEFAULT_GROUP {
        return Err(Problem::conflict("The default group can’t be removed"));
    }
    app.config
        .edit(|doc, config| {
            let dns = &config.dns;
            let at = dns
                .groups
                .iter()
                .position(|g| g.id == id)
                .ok_or_else(no_such_group)?;
            entries(doc, "dns", "groups")?.remove(at);
            let lists: Vec<_> = dns.lists.iter().map(|l| &l.groups).collect();
            leave(doc, "lists", &lists, &id, true)?;
            let rules: Vec<_> = dns.rules.iter().map(|r| &r.groups).collect();
            leave(doc, "rules", &rules, &id, true)?;
            let clients: Vec<_> = dns.clients.iter().map(|c| &c.groups).collect();
            leave(doc, "clients", &clients, &id, false)?;
            Ok(Edited::new(()))
        })
        .await?;
    tracing::info!(group = %id, by = %me.user.name, "group removed");
    Ok(StatusCode::NO_CONTENT)
}

/// Takes `id` out of the `groups` of every table of `[[dns.name]]` that has
/// it.
fn leave(
    doc: &mut DocumentMut,
    name: &str,
    groups: &[&Vec<String>],
    id: &str,
    turn_off: bool,
) -> Result<()> {
    if !groups.iter().any(|g| g.iter().any(|g| g == id)) {
        return Ok(());
    }
    let tables = entries(doc, "dns", name)?;
    for (table, groups) in tables.iter_mut().zip(groups) {
        if !groups.iter().any(|g| g == id) {
            continue;
        }
        let mut left: Vec<String> = groups.iter().filter(|g| *g != id).cloned().collect();
        if left.is_empty() {
            // In the default group, a list or rule for one group would
            // suddenly apply to everybody.
            left.push(DEFAULT_GROUP.into());
            if turn_off {
                set(table, "enabled", false);
            }
        }
        set(table, "groups", strings(&left));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ruddi_common::config;

    #[test]
    fn a_removed_group_leaves_nothing_behind() {
        let text = "schema = 1\n[[dns.groups]]\nid = \"kids\"\n\
             [[dns.lists]]\nname = \"a\"\nurl = \"https://a.example/\"\ngroups = [\"kids\"]\n\
             [[dns.lists]]\nname = \"b\"\nurl = \"https://b.example/\"\n\
             groups = [\"default\", \"kids\"]\n\
             [[dns.lists]]\nname = \"c\"\nurl = \"https://c.example/\"\n";
        let before = config::parse(text).unwrap().config;
        let mut doc: toml_edit::DocumentMut = text.parse().unwrap();
        let groups: Vec<_> = before.dns.lists.iter().map(|l| &l.groups).collect();
        leave(&mut doc, "lists", &groups, "kids", true).unwrap();
        let after = config::parse(&doc.to_string()).unwrap().config;
        let lists: Vec<_> = after
            .dns
            .lists
            .iter()
            .map(|l| (l.name.as_str(), l.enabled, l.groups.join(",")))
            .collect();
        let default = || "default".to_owned();
        assert_eq!(
            lists,
            [
                ("a", false, default()),
                ("b", true, default()),
                ("c", true, default())
            ]
        );
    }

    #[test]
    fn default_is_always_there() {
        let config = config::parse("schema = 1\n[[dns.groups]]\nid = \"kids\"\n")
            .unwrap()
            .config;
        let names: Vec<_> = all(&config).into_iter().map(|g| (g.id, g.name)).collect();
        assert_eq!(
            names,
            [
                ("default".into(), "Default".into()),
                ("kids".into(), "kids".into())
            ]
        );
        assert!(name_taken(&config, "KIDS", None).is_err());
        assert!(name_taken(&config, "KIDS", Some("kids")).is_ok());
        assert!(name_taken(&config, "default", None).is_err());
    }
}
