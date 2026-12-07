//! Static files (`docs/db/SPEC.md` §1): `/console/` from `apps/console`, `/journal/` from
//! `apps/site/demo` (only with `HAYSTASH_EXAMPLES=1`: it shares the console's origin; the same
//! files are the website's live demo at `/demo/`), `/offline-notes/` from `apps/site/offline-demo`
//! (the offline tables example, also only with `HAYSTASH_EXAMPLES=1`; the same files are the
//! website's offline live demo at `/offline-demo/`), `/sdk/` from
//! `packages/db`, and `/` redirecting to `/console/`.
//!
//! Only files of known static types are served, with their content type. Never a directory
//! listing, a dot-file, a `*.mjs` development script, a test or screenshot directory, or
//! `node_modules`; JSON only for the files listed in `SERVED_JSON` (none today, so neither
//! `package.json` nor any stray JSON file). A path is checked segment by segment, then resolved
//! with symlinks followed, and the resolved path is checked again the same way: it must still lie
//! inside the served directory.
//!
//! `/sdk/` responses carry `access-control-allow-origin: *` (public files, no credentials), so an
//! app on another origin can `import` the SDK (§1).

use crate::AppState;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The console's own policy (as in its `index.html`), plus `frame-ancestors`, which only a
/// header can carry.
const CONSOLE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; \
    form-action 'none'; frame-ancestors 'none'";

/// The example app's own policy (as in its `index.html`: the SDK compiles WebAssembly), plus
/// `frame-ancestors`, as for the console. The offline notes example uses the same one.
const JOURNAL_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
    style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; \
    base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Directory names never served at any depth.
const HIDDEN_DIRS: [&str; 5] = ["node_modules", "shots", "test", "tests", "target"];

/// JSON files that must be served, as paths below the served directories (`console/…`,
/// `journal/…`, `sdk/…`). No page needs one today.
const SERVED_JSON: [&str; 0] = [];

/// Served file types and their content types (`.json` only for `SERVED_JSON`).
fn content_type(name: &str) -> Option<&'static str> {
    if name.ends_with(".d.ts") {
        return Some("application/typescript; charset=utf-8");
    }
    let ext = name.rsplit_once('.')?.1;
    Some(match ext {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => return None,
    })
}

/// The static routes; `/console/` (and `/`, leading there) unless the console is switched off
/// (`HAYSTASH_CONSOLE=0`), `/journal/` and `/offline-notes/` only when the examples are switched on.
pub fn router(st: Arc<AppState>) -> Router {
    let mut r = Router::new()
        .route("/sdk", get(|| async { Redirect::permanent("/sdk/") }))
        .route("/sdk/", get(file))
        .route("/sdk/*rest", get(file));
    if st.cfg.console {
        r = r
            .route("/", get(|| async { Redirect::temporary("/console/") }))
            .route(
                "/console",
                get(|| async { Redirect::permanent("/console/") }),
            )
            .route("/console/", get(file))
            .route("/console/*rest", get(file));
    }
    if st.cfg.examples {
        r = r
            .route(
                "/journal",
                get(|| async { Redirect::permanent("/journal/") }),
            )
            .route("/journal/", get(file))
            .route("/journal/*rest", get(file))
            .route(
                "/offline-notes",
                get(|| async { Redirect::permanent("/offline-notes/") }),
            )
            .route("/offline-notes/", get(file))
            .route("/offline-notes/*rest", get(file));
    }
    r.with_state(st)
}

fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "not_found", "message": "no such file" })),
    )
        .into_response()
}

/// Decode `%XX` escapes; `None` for a bad escape or text that is not UTF-8.
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The path below the served directory for request path `rest` (what follows the prefix's
/// `/`), or `None` if any segment is not one that may be served. An empty last segment means
/// the directory's `index.html`.
pub(crate) fn relative(rest: &str) -> Option<PathBuf> {
    let mut path = PathBuf::new();
    let segments: Vec<&str> = rest.split('/').collect();
    for (i, raw) in segments.iter().enumerate() {
        let last = i == segments.len() - 1;
        let seg = percent_decode(raw)?;
        if seg.is_empty() && last {
            path.push("index.html");
            break;
        }
        let bad = seg.is_empty()
            || seg.starts_with('.')
            || seg.contains(['/', '\\', '\0', ':'])
            || (!last && HIDDEN_DIRS.contains(&seg.as_str()));
        if bad {
            return None;
        }
        path.push(seg);
    }
    path.file_name()?.to_str()?;
    Some(path)
}

/// The served directory for a request path, its name (`console`, `journal`, `offline-notes`,
/// `sdk`), and the
/// rest of the path after its prefix.
fn served<'a>(web_dir: &Path, path: &'a str) -> Option<(PathBuf, &'static str, &'a str)> {
    for (name, dir) in [
        ("console", "apps/console"),
        ("journal", "apps/site/demo"),
        ("offline-notes", "apps/site/offline-demo"),
        ("sdk", "packages/db"),
    ] {
        if let Some(rest) = path
            .strip_prefix('/')
            .and_then(|p| p.strip_prefix(name))
            .and_then(|p| p.strip_prefix('/'))
        {
            return Some((web_dir.join(dir), name, rest));
        }
    }
    None
}

/// Whether `rel` (below served directory `name`) may be served: every directory segment
/// visible and not hidden, and the file of a served type, or a listed JSON file.
fn allowed(name: &str, rel: &Path) -> bool {
    let mut parts = rel.components().peekable();
    while let Some(part) = parts.next() {
        let std::path::Component::Normal(seg) = part else {
            return false;
        };
        let Some(seg) = seg.to_str() else {
            return false;
        };
        let last = parts.peek().is_none();
        if seg.starts_with('.') || (!last && HIDDEN_DIRS.contains(&seg)) {
            return false;
        }
        if last {
            if seg.ends_with(".json") {
                let listed = format!("{name}/{}", rel.to_string_lossy());
                return SERVED_JSON.contains(&listed.as_str());
            }
            return content_type(seg).is_some();
        }
    }
    false
}

async fn file(State(st): State<Arc<AppState>>, req: Request) -> Response {
    let path = req.uri().path().to_string();
    let Some((dir, name, rest)) = served(&st.cfg.web_dir, &path) else {
        return not_found();
    };
    let Some(rel) = relative(rest).filter(|rel| allowed(name, rel)) else {
        return not_found();
    };
    let Ok(base) = tokio::fs::canonicalize(&dir).await else {
        return not_found();
    };
    let Ok(full) = tokio::fs::canonicalize(base.join(&rel)).await else {
        return not_found();
    };
    // Symlinks are followed above; the target must still be inside the served directory, pass
    // the same checks as the request path, and be a regular file.
    let inside = full
        .strip_prefix(&base)
        .is_ok_and(|resolved| allowed(name, resolved));
    let is_file = tokio::fs::metadata(&full).await.is_ok_and(|m| m.is_file());
    if !inside || !is_file {
        return not_found();
    }
    let Ok(bytes) = tokio::fs::read(&full).await else {
        return not_found();
    };
    let mut res = bytes.into_response();
    let h = res.headers_mut();
    let file_name = rel.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let ty = if file_name.ends_with(".json") {
        Some("application/json")
    } else {
        content_type(file_name)
    };
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(ty.unwrap_or("application/octet-stream")),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    res
}

/// On every response: `nosniff` and `no-referrer`; on `/console/` and the examples, no framing
/// and a content security policy; on `/sdk/`, `access-control-allow-origin: *`.
pub(crate) async fn security_headers(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let under = |prefix: &str| {
        path.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    let csp = if under("/console") {
        Some(CONSOLE_CSP)
    } else if under("/journal") || under("/offline-notes") {
        Some(JOURNAL_CSP)
    } else {
        None
    };
    let sdk = under("/sdk");
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if sdk {
        h.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
    }
    if let Some(csp) = csp {
        h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(csp),
        );
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_static_paths_resolve() {
        let ok = |p: &str| relative(p).filter(|r| allowed("sdk", r));
        assert_eq!(ok(""), Some(PathBuf::from("index.html")));
        assert_eq!(ok("package.json"), None);
        assert_eq!(ok("pkg/package.json"), None);
        assert!(!allowed("sdk", Path::new("node_modules/x.js")));
        assert!(!allowed("sdk", Path::new("a/.git/x.js")));
        assert_eq!(relative("app.js"), Some(PathBuf::from("app.js")));
        assert_eq!(
            relative("views/lock.js"),
            Some(PathBuf::from("views/lock.js"))
        );
        assert_eq!(relative("fonts/"), Some(PathBuf::from("fonts/index.html")));
        assert_eq!(
            relative("pkg/haystash_db_wasm_bg.wasm"),
            Some(PathBuf::from("pkg/haystash_db_wasm_bg.wasm"))
        );
        assert_eq!(relative("index.d.ts"), Some(PathBuf::from("index.d.ts")));
        for bad in [
            "../Cargo.toml",
            "..%2fCargo.toml",
            "%2e%2e/x.js",
            "views/../app.js",
            ".env",
            ".git/config",
            "dev-mock.mjs",
            "test.mjs",
            "shots/a.png",
            "test/index.js",
            "node_modules/x/y.js",
            "README.md",
            "views",
            "a//b.js",
            "a%00.js",
            "a\\b.js",
            "%zz.js",
            "%c3%28.js",
        ] {
            assert_eq!(ok(bad), None, "{bad}");
        }
        assert_eq!(content_type("x.wasm"), Some("application/wasm"));
    }
}
