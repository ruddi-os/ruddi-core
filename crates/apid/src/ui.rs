//! The web UI files, from the read-only image.
//!
//! The list is read once at start and requests only look names up in it, so
//! no request path ever reaches the file system. The build put `.br` and
//! `.gz` versions next to the files; nothing is compressed here.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};

use crate::crypto;

/// The UI is about 1 MB; more than this is not the UI.
const MAX_FILES: usize = 2000;
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DEPTH: usize = 8;

#[derive(Debug, Clone)]
struct Variant {
    path: PathBuf,
    etag: HeaderValue,
}

#[derive(Debug, Clone)]
struct Entry {
    kind: &'static str,
    /// Hash in the name: never changes.
    immutable: bool,
    plain: Variant,
    brotli: Option<Variant>,
    gzip: Option<Variant>,
}

#[derive(Debug, Default)]
pub struct Ui {
    files: HashMap<String, Entry>,
}

fn content_type(name: &str) -> &'static str {
    match name.rsplit_once('.').map_or("", |(_, ext)| ext) {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "webmanifest" => "application/manifest+json",
        "txt" => "text/plain; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

fn walk(
    dir: &Path,
    prefix: &str,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.') || out.len() >= MAX_FILES {
            continue;
        }
        let kind = entry.file_type()?;
        let url = format!("{prefix}/{name}");
        if kind.is_dir() && depth < MAX_DEPTH {
            walk(&entry.path(), &url, depth + 1, out)?;
        } else if kind.is_file() && entry.metadata()?.len() <= MAX_FILE_BYTES {
            out.push((url, entry.path()));
        }
    }
    Ok(())
}

impl Ui {
    /// Reads the list of files in `dir`.
    pub fn load(dir: &Path) -> io::Result<Self> {
        let mut found = Vec::new();
        walk(dir, "", 0, &mut found)?;
        let mut variants = HashMap::new();
        for (url, path) in found {
            let hash = crypto::hex(&crypto::sha256(&std::fs::read(&path)?));
            let tag = hash.get(..24).unwrap_or(&hash);
            let etag = HeaderValue::from_str(&format!("\"{tag}\"")).map_err(io::Error::other)?;
            variants.insert(url, Variant { path, etag });
        }
        let mut files = HashMap::new();
        for (url, plain) in &variants {
            let is_variant = url
                .strip_suffix(".br")
                .or_else(|| url.strip_suffix(".gz"))
                .is_some_and(|base| variants.contains_key(base));
            if is_variant {
                continue;
            }
            files.insert(
                url.clone(),
                Entry {
                    kind: content_type(url),
                    immutable: url.starts_with("/assets/"),
                    plain: plain.clone(),
                    brotli: variants.get(&format!("{url}.br")).cloned(),
                    gzip: variants.get(&format!("{url}.gz")).cloned(),
                },
            );
        }
        if !files.contains_key("/index.html") {
            return Err(io::Error::other(format!(
                "{}: no index.html",
                dir.display()
            )));
        }
        Ok(Self { files })
    }

    /// Can the first page be served?
    pub fn is_ready(&self) -> bool {
        self.files
            .get("/index.html")
            .is_some_and(|e| std::fs::metadata(&e.plain.path).is_ok_and(|m| m.len() > 0))
    }

    /// Answers a request for anything outside the API. Page addresses
    /// (without a dot) get the start page; the UI routes them itself.
    pub async fn serve(&self, method: &Method, path: &str, headers: &HeaderMap) -> Response {
        if method != Method::GET && method != Method::HEAD {
            return (
                StatusCode::METHOD_NOT_ALLOWED,
                [(header::ALLOW, "GET, HEAD")],
            )
                .into_response();
        }
        let is_page = !path.rsplit('/').next().unwrap_or("").contains('.');
        let entry = self
            .files
            .get(path)
            .or_else(|| is_page.then(|| self.files.get("/index.html")).flatten());
        let Some(entry) = entry else {
            let text = if self.files.is_empty() {
                "The web UI is not installed on this device."
            } else {
                "Not found"
            };
            return (StatusCode::NOT_FOUND, text).into_response();
        };
        let (variant, encoding) = pick(entry, headers);
        let mut response = if matches_etag(headers, &variant.etag) {
            StatusCode::NOT_MODIFIED.into_response()
        } else {
            let path = variant.path.clone();
            match tokio::task::spawn_blocking(move || std::fs::read(path)).await {
                Ok(Ok(data)) if method == Method::HEAD => {
                    let mut r = Body::empty().into_response();
                    r.headers_mut()
                        .insert(header::CONTENT_LENGTH, HeaderValue::from(data.len()));
                    r
                }
                Ok(Ok(data)) => Body::from(Bytes::from(data)).into_response(),
                Ok(Err(e)) => {
                    tracing::error!(file = %variant.path.display(), "{e}");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        };
        let h = response.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(entry.kind));
        h.insert(header::ETAG, variant.etag.clone());
        h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(if entry.immutable {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            }),
        );
        if let Some(encoding) = encoding {
            h.insert(header::CONTENT_ENCODING, HeaderValue::from_static(encoding));
        }
        response
    }
}

fn accepts(headers: &HeaderMap, encoding: &str) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|part| {
            let mut fields = part.split(';').map(str::trim);
            fields
                .next()
                .is_some_and(|e| e.eq_ignore_ascii_case(encoding))
                && !fields.any(|q| matches!(q, "q=0" | "q=0.0" | "q=0.00" | "q=0.000"))
        })
}

fn pick<'a>(entry: &'a Entry, headers: &HeaderMap) -> (&'a Variant, Option<&'static str>) {
    for (variant, encoding) in [(&entry.brotli, "br"), (&entry.gzip, "gzip")] {
        if let Some(v) = variant
            && accepts(headers, encoding)
        {
            return (v, Some(encoding));
        }
    }
    (&entry.plain, None)
}

fn matches_etag(headers: &HeaderMap, etag: &HeaderValue) -> bool {
    let etag = etag.to_str().unwrap_or("");
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().trim_start_matches("W/") == etag)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ui() -> (tempfile::TempDir, Ui) {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("assets")).unwrap();
        for (name, text) in [
            ("index.html", "<html>"),
            ("index.html.br", "br"),
            ("index.html.gz", "gz"),
            ("assets/a-1.js", "js"),
            ("notes.gz", "an archive"),
            (".secret", "x"),
        ] {
            std::fs::write(d.path().join(name), text).unwrap();
        }
        let ui = Ui::load(d.path()).unwrap();
        (d, ui)
    }

    async fn get(ui: &Ui, path: &str, headers: &[(&str, &str)]) -> (Response, String) {
        let mut h = HeaderMap::new();
        for (k, v) in headers {
            h.insert(
                http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        let mut r = ui.serve(&Method::GET, path, &h).await;
        let body = std::mem::take(r.body_mut());
        let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
        (r, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn files_pages_and_nothing_else() {
        let (_d, ui) = ui();
        assert!(ui.is_ready());
        let (r, body) = get(&ui, "/assets/a-1.js", &[]).await;
        assert_eq!((r.status(), body.as_str()), (StatusCode::OK, "js"));
        assert!(
            r.headers()["cache-control"]
                .to_str()
                .unwrap()
                .contains("immutable")
        );
        for page in ["/", "/lists", "/queries/today"] {
            let (r, body) = get(&ui, page, &[]).await;
            assert_eq!((r.status().as_u16(), body.as_str()), (200, "<html>"));
            assert_eq!(r.headers()["cache-control"], "no-cache");
        }
        for path in [
            "/nothing.js",
            "/.secret",
            "/index.html.br",
            "/../index.html",
            "/assets/../index.html",
            "/assets/..%2findex.html",
        ] {
            assert_eq!(get(&ui, path, &[]).await.0.status(), 404, "{path}");
        }
        assert_eq!(get(&ui, "/notes.gz", &[]).await.1, "an archive");
    }

    #[tokio::test]
    async fn compressed_versions_and_caching() {
        let (_d, ui) = ui();
        let br = [("accept-encoding", "gzip, deflate, br, zstd")];
        let (r, body) = get(&ui, "/", &br).await;
        assert_eq!(
            (r.headers()["content-encoding"].as_bytes(), body.as_str()),
            (&b"br"[..], "br")
        );
        assert_eq!(r.headers()["content-type"], "text/html; charset=utf-8");
        let etag = r.headers()["etag"].to_str().unwrap().to_owned();
        let (_, body) = get(&ui, "/", &[("accept-encoding", "gzip;q=0.5, br;q=0")]).await;
        assert_eq!(body, "gz");
        let again = [br[0], ("if-none-match", etag.as_str())];
        let (r, body) = get(&ui, "/", &again).await;
        assert_eq!((r.status().as_u16(), body.as_str()), (304, ""));
        let (r, _) = get(&ui, "/", &[("if-none-match", etag.as_str())]).await;
        assert_eq!(r.status(), 200, "another encoding is another version");
        let r = ui.serve(&Method::POST, "/", &HeaderMap::new()).await;
        assert_eq!(r.status(), 405);
    }

    #[test]
    fn a_missing_ui_is_an_error_not_a_crash() {
        assert!(Ui::load(Path::new("/nonexistent")).is_err());
        assert!(!Ui::default().is_ready());
    }
}
