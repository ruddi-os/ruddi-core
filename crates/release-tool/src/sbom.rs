//! The list of what the binaries of a build consist of (CycloneDX 1.6), so
//! that a security notice about a library can be checked against every
//! release. Made from Cargo's own data; the same source gives the same file.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::tools::run;

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
    license: Option<String>,
    repository: Option<String>,
    source: Option<String>,
    manifest_path: String,
}

/// A package's name and version.
type Id = (String, String);

/// Which package needs which, from
/// `cargo tree --prefix depth --format ' {p}'`. (`cargo metadata` has this as
/// well, but with optional packages that no build uses.)
fn parse_tree(text: &str) -> Result<BTreeMap<Id, BTreeSet<Id>>> {
    let mut graph: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
    let mut above: Vec<Id> = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        // `2 serde v1.0.230`, maybe with more behind it.
        let mut words = line.split_whitespace();
        let mut read = || {
            let depth: usize = words.next()?.parse().ok()?;
            let name = words.next()?.to_owned();
            let version = words.next()?.strip_prefix('v')?.to_owned();
            Some((depth, (name, version)))
        };
        let (depth, id) = read().with_context(|| format!("unexpected line {line:?}"))?;
        above.truncate(depth);
        if let Some(parent) = above.last() {
            graph.entry(parent.clone()).or_default().insert(id.clone());
        }
        graph.entry(id.clone()).or_default();
        above.push(id);
    }
    Ok(graph)
}

#[derive(Deserialize)]
struct Lock {
    package: Vec<Locked>,
}

#[derive(Deserialize)]
struct Locked {
    name: String,
    version: String,
    checksum: Option<String>,
}

/// One library, as CycloneDX wants it.
#[derive(Serialize)]
struct Component {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "bom-ref")]
    reference: String,
    name: String,
    version: String,
    purl: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    licenses: Vec<Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hashes: Vec<Value>,
    #[serde(rename = "externalReferences", skip_serializing_if = "Vec::is_empty")]
    links: Vec<Value>,
}

impl Component {
    fn new(purl: String, name: &str, version: &str, license: Option<&str>) -> Self {
        Self {
            kind: "library",
            reference: purl.clone(),
            name: name.to_owned(),
            version: version.to_owned(),
            purl,
            licenses: license
                .map(|l| json!({ "expression": l }))
                .into_iter()
                .collect(),
            hashes: Vec::new(),
            links: Vec::new(),
        }
    }

    fn generic(name: &str, version: &str, license: &str) -> Self {
        let purl = format!("pkg:generic/{name}@{version}");
        Self::new(purl, name, version, Some(license))
    }
}

/// C libraries that come inside a crate: crate, name, the header with the
/// version and its `#define`.
const BUNDLED: [(&str, &str, &str, &str); 2] = [
    (
        "libsqlite3-sys",
        "sqlite",
        "sqlite3/sqlite3.h",
        "SQLITE_VERSION",
    ),
    (
        "aws-lc-sys",
        "aws-lc",
        "aws-lc/include/openssl/base.h",
        "AWSLC_VERSION_NUMBER_STRING",
    ),
];

/// `packages`: the workspace members whose binaries are shipped.
pub(crate) fn print(target: &str, packages: &[String], epoch: u64) -> Result<()> {
    let text = run(
        Command::new("cargo").args([
            "metadata",
            "--format-version=1",
            "--locked",
            "--filter-platform",
            target,
        ]),
        "",
    )?;
    let metadata: Metadata = serde_json::from_str(&text)?;
    let mut tree = Command::new("cargo");
    tree.args(["tree", "--locked", "--prefix=depth", "--format= {p}"])
        // Macros run in the compiler and leave nothing of themselves behind.
        .args(["--edges=normal,no-proc-macro", "--target", target]);
    for package in packages {
        tree.args(["--package", package]);
    }
    let graph = parse_tree(&run(&mut tree, "")?)?;
    let lock: Lock = toml::from_str(&std::fs::read_to_string("Cargo.lock")?)?;
    let rustc = run(Command::new("rustc").arg("--version"), "")?;
    let rust = rustc.split_whitespace().nth(1).context("rustc --version")?;
    let mut extra = vec![Component::generic("rust-std", rust, "MIT OR Apache-2.0")];
    if target.contains("musl") {
        let sysroot = run(Command::new("rustc").args(["--print", "sysroot"]), "")?;
        let libc = Path::new(sysroot.trim())
            .join("lib/rustlib")
            .join(target)
            .join("lib/self-contained/libc.a");
        let version =
            musl_version(&std::fs::read(&libc).with_context(|| libc.display().to_string())?)
                .context("no version in Rust's musl")?;
        extra.push(Component::generic("musl", &version, "MIT"));
    }
    let sbom = build(&metadata, &lock, &graph, extra, epoch)?;
    println!("{}", serde_json::to_string_pretty(&sbom)?);
    Ok(())
}

/// `__libc_version`, a string of its own in the library.
fn musl_version(libc: &[u8]) -> Option<String> {
    libc.split(|b| *b == 0)
        .filter(|s| s.len() < 12 && s.starts_with(b"1."))
        .filter_map(|s| std::str::from_utf8(s).ok())
        .find(|s| semver::Version::parse(s).is_ok())
        .map(str::to_owned)
}

fn defined(header: &str, name: &str) -> Option<String> {
    header.lines().find_map(|l| {
        let value = l
            .strip_prefix("#define ")?
            .trim_start()
            .strip_prefix(name)?
            .trim();
        Some(value.strip_prefix('"')?.strip_suffix('"')?.to_owned())
    })
}

fn build(
    metadata: &Metadata,
    lock: &Lock,
    graph: &BTreeMap<Id, BTreeSet<Id>>,
    mut components: Vec<Component>,
    epoch: u64,
) -> Result<Value> {
    let purl = |(name, version): &Id| format!("pkg:cargo/{name}@{version}");
    let mut product = "";
    let mut dependencies = Vec::new();
    for (id, needs) in graph {
        let p = metadata
            .packages
            .iter()
            .find(|p| p.name == id.0 && p.version == id.1)
            .with_context(|| format!("{} is not among the packages", purl(id)))?;
        let mut c = Component::new(purl(id), &p.name, &p.version, p.license.as_deref());
        if let Some(url) = p.repository.as_ref().filter(|u| u.starts_with("https://")) {
            c.links.push(json!({ "type": "vcs", "url": url }));
        }
        if p.source.is_none() {
            product = &p.version;
        }
        let locked = lock
            .package
            .iter()
            .find(|l| l.name == p.name && l.version == p.version);
        if let Some(sum) = locked.and_then(|l| l.checksum.as_ref()) {
            c.hashes.push(json!({ "alg": "SHA-256", "content": sum }));
        }
        let mut needs: Vec<_> = needs.iter().map(purl).collect();
        for (owner, name, header, define) in BUNDLED {
            if p.name == owner {
                let dir = Path::new(&p.manifest_path)
                    .parent()
                    .context("no directory")?;
                let text = std::fs::read_to_string(dir.join(header))
                    .with_context(|| format!("{owner}: {header}"))?;
                let v =
                    defined(&text, define).with_context(|| format!("no {define} in {header}"))?;
                let license = if name == "sqlite" {
                    "blessing"
                } else {
                    "Apache-2.0 AND ISC"
                };
                let inside = Component::generic(name, &v, license);
                needs.push(inside.reference.clone());
                components.push(inside);
            }
        }
        dependencies.push(json!({ "ref": c.reference, "dependsOn": needs }));
        components.push(c);
    }
    components.sort_by(|a, b| a.reference.cmp(&b.reference));

    let time = i64::try_from(epoch)
        .ok()
        .and_then(|t| time::OffsetDateTime::from_unix_timestamp(t).ok())
        .context("SOURCE_DATE_EPOCH")?;
    Ok(json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                time.year(), u8::from(time.month()), time.day(),
                time.hour(), time.minute(), time.second(),
            ),
            "component": {
                "type": "application",
                "bom-ref": "ruddi-core",
                "name": "ruddi-core",
                "version": product,
                "licenses": [{ "expression": "AGPL-3.0-or-later" }],
            },
        },
        "components": components,
        "dependencies": dependencies,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn versions_in_c_code() {
        let header = "/* x */\n#define SQLITE_VERSION        \"3.55.0\"\n#define SQLITE_VERSION_NUMBER 3055000\n";
        assert_eq!(defined(header, "SQLITE_VERSION").unwrap(), "3.55.0");
        assert_eq!(defined(header, "OTHER"), None);
        assert_eq!(musl_version(b"\0abc\x001.x\x001.2.5\0").unwrap(), "1.2.5");
        assert_eq!(musl_version(b"\0abc"), None);
    }

    #[test]
    fn packages_and_their_needs() {
        let tree = "0 daemon v0.7.0 (/x/daemon)\n1 a v1.0.0\n2 b v2.0.0\n1 b v2.0.0 (*)\n\n\
                    0 other v0.7.0 (/x/other)\n1 a v1.0.0 (*)\n";
        let graph = parse_tree(tree).unwrap();
        assert!(parse_tree("a v1").is_err());
        let package = |name: &str, version: &str, source: Value| {
            json!({
                "name": name, "version": version, "license": "MIT", "source": source,
                "repository": null, "manifest_path": "/x/Cargo.toml",
            })
        };
        let mut packages = vec![
            package("daemon", "0.7.0", Value::Null),
            package("other", "0.7.0", Value::Null),
            package("a", "1.0.0", json!("registry")),
            package("b", "1.0.0", json!("registry")),
        ];
        let lock: Lock =
            toml::from_str("[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nchecksum = \"abcd\"\n")
                .unwrap();
        let build = |packages: &[Value]| {
            let m = serde_json::from_value(json!({ "packages": packages })).unwrap();
            super::build(&m, &lock, &graph, vec![], 0)
        };
        let e = build(&packages).unwrap_err().to_string();
        assert!(e.contains("b@2.0.0"), "{e}");
        packages.push(package("b", "2.0.0", json!("registry")));
        let s = build(&packages).unwrap();
        let names: Vec<_> = s["components"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["purl"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "pkg:cargo/a@1.0.0",
                "pkg:cargo/b@2.0.0",
                "pkg:cargo/daemon@0.7.0",
                "pkg:cargo/other@0.7.0"
            ]
        );
        assert_eq!(s["components"][0]["hashes"][0]["content"], "abcd");
        assert_eq!(s["metadata"]["component"]["version"], "0.7.0");
        assert_eq!(s["metadata"]["timestamp"], "1970-01-01T00:00:00Z");
        assert_eq!(
            s["dependencies"][2]["dependsOn"],
            json!(["pkg:cargo/a@1.0.0", "pkg:cargo/b@2.0.0"])
        );
    }
}
