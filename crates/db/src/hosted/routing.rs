//! Which project a request on a project address is for, and which of its routes it may reach.
//! This is the only code that picks a project: by the host name ([`HostMode::Subdomain`]; never
//! `X-Forwarded-Host` or the path) or by the path prefix `/p/<ref>/` ([`HostMode::Path`]; never
//! the host).

use super::HostMode;
use axum::extract::Request;
use axum::http::{header, HeaderValue, Uri};
use axum::response::Response;

/// The project `request` is for, and the URI it asks of that project (the `/p/<ref>` prefix
/// taken off in path mode, the query kept); `None` when it names no project or a route a project
/// address does not serve ([`public_path`]).
pub(super) fn project_target(mode: &HostMode, req: &Request) -> Option<(String, Uri)> {
    let (reference, path_and_query) = match mode {
        HostMode::Subdomain { domain } => {
            let pq = req
                .uri()
                .path_and_query()
                .map(|p| p.as_str().to_string())
                .unwrap_or_else(|| "/".into());
            (ref_from_host(req, domain)?, pq)
        }
        HostMode::Path => ref_from_path(req.uri())?,
    };
    let path = path_and_query.split('?').next().unwrap_or("");
    if !public_path(path) {
        return None;
    }
    let uri = path_and_query.parse::<Uri>().ok()?;
    Some((reference, uri))
}

/// A project reference as it may appear in a host name or path: 1 to 63 of `a-z`, `0-9`, `-`.
fn valid_ref(r: &str) -> bool {
    (1..=63).contains(&r.len())
        && r.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `<ref>` of a request to `<ref>.<domain>`: from the `Host` header (or the URI's authority, for
/// HTTP/2), never from `X-Forwarded-Host` or the path.
fn ref_from_host(req: &Request, domain: &str) -> Option<String> {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_string()))?;
    let host = host.rsplit_once('@').map_or(host.as_str(), |(_, h)| h);
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let label = name.strip_suffix(&domain)?.strip_suffix('.')?;
    valid_ref(label).then(|| label.to_string())
}

/// `(<ref>, the rest with its query)` of `/p/<ref>/<rest>`.
fn ref_from_path(uri: &Uri) -> Option<(String, String)> {
    let rest = uri.path().strip_prefix("/p/")?;
    let (r, rest) = rest.split_once('/')?;
    if !valid_ref(r) {
        return None;
    }
    let rest = match uri.query() {
        Some(q) => format!("/{rest}?{q}"),
        None => format!("/{rest}"),
    };
    Some((r.to_string(), rest))
}

/// In path mode the project's routes answer below `/p/<ref>`: a redirect to an absolute path of
/// the project (`/sdk` → `/sdk/`) is moved under `prefix`.
pub(super) fn under_prefix(resp: &mut Response, prefix: &str) {
    if !resp.status().is_redirection() {
        return;
    }
    let Some(loc) = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|l| l.to_str().ok())
        .filter(|l| l.starts_with('/') && !l.starts_with("//"))
    else {
        return;
    };
    if let Ok(v) = HeaderValue::from_str(&format!("{prefix}{loc}")) {
        resp.headers_mut().insert(header::LOCATION, v);
    }
}

/// No `.`/`..` or empty segments, and no escaped dot, slash or backslash.
fn clean_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    !(lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || path.contains('\\')
        || path.contains("//")
        || path.split('/').any(|s| s == "." || s == ".."))
}

/// What a project address serves: `/health`, `/v1/…`, `/gate/…` and `/gate/v1/…` (not their
/// admin routes), `/sdk/…`.
fn public_path(path: &str) -> bool {
    let under = |prefix: &str| path == prefix || path.starts_with(&format!("{prefix}/"));
    clean_path(path)
        && !under("/gate/admin")
        && !under("/gate/v1/admin")
        && (path == "/health" || under("/v1") || under("/gate") || under("/sdk"))
}

/// What the in-process admin call ([`super::Compartments::admin`]) may reach: `/admin/…` and
/// the Key Gate's `/gate/admin/…`, by a clean path.
pub(super) fn admin_path(path: &str) -> bool {
    (path.starts_with("/admin/") || path.starts_with("/gate/admin/")) && clean_path(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::response::IntoResponse;

    #[test]
    fn only_project_routes_are_public() {
        for yes in [
            "/health",
            "/v1/rows/notes",
            "/gate/v1/login",
            "/gate/login",
            "/sdk/",
            "/sdk/index.js",
        ] {
            assert!(public_path(yes), "{yes}");
        }
        for no in [
            "/",
            "/admin/overview",
            "/console/",
            "/gate/admin/users",
            "/gate/v1/admin/users",
            "/gate/admin",
            "/v1/../admin/overview",
            "/v1/%2e%2e/admin",
            "/gate//admin/users",
            "/healthz",
            "/journal/",
        ] {
            assert!(!public_path(no), "{no}");
        }
    }

    #[test]
    fn only_admin_routes_are_reached_in_process() {
        for yes in ["/admin/overview", "/gate/admin/users"] {
            assert!(admin_path(yes), "{yes}");
        }
        for no in [
            "/v1/rows/notes",
            "/gate/v1/me",
            "/admin",
            "/admin/../v1/manifest",
            "/admin/%2e%2e/v1",
            "/console/",
        ] {
            assert!(!admin_path(no), "{no}");
        }
    }

    fn req(host: &str) -> Request {
        Request::builder()
            .uri("/v1/x")
            .header("host", host)
            .header("x-forwarded-host", "bbbb.example.com")
            .body(Body::empty())
            .unwrap()
    }

    #[test]
    fn the_host_names_the_project() {
        let d = "example.com";
        assert_eq!(
            ref_from_host(&req("aaaa.example.com"), d).as_deref(),
            Some("aaaa")
        );
        assert_eq!(
            ref_from_host(&req("AAAA.Example.com:443"), d).as_deref(),
            Some("aaaa")
        );
        assert_eq!(
            ref_from_host(&req("aaaa.example.com."), d).as_deref(),
            Some("aaaa")
        );
        for none in [
            "example.com",
            "x.aaaa.example.com",
            "aaaaexample.com",
            "aaaa.other.com",
            "",
        ] {
            assert_eq!(ref_from_host(&req(none), d), None, "{none}");
        }
    }

    #[test]
    fn path_mode_redirects_stay_under_the_project() {
        let mut r = axum::response::Redirect::permanent("/sdk/").into_response();
        under_prefix(&mut r, "/p/aaaa");
        assert_eq!(r.headers()[header::LOCATION], "/p/aaaa/sdk/");
        let mut r = axum::response::Redirect::permanent("//evil.example/").into_response();
        under_prefix(&mut r, "/p/aaaa");
        assert_eq!(r.headers()[header::LOCATION], "//evil.example/");
    }

    #[test]
    fn the_path_names_the_project_and_is_stripped() {
        let u = |s: &str| s.parse::<Uri>().unwrap();
        assert_eq!(
            ref_from_path(&u("/p/aaaa/v1/rows/x?limit=2")),
            Some(("aaaa".into(), "/v1/rows/x?limit=2".into()))
        );
        assert_eq!(ref_from_path(&u("/p/aaaa")), None);
        assert_eq!(ref_from_path(&u("/p/AA/v1")), None);
        assert_eq!(ref_from_path(&u("/v1/rows")), None);
    }

    #[test]
    fn a_target_is_a_public_route_of_one_project() {
        let get = |uri: &str, host: &str| {
            Request::builder()
                .uri(uri)
                .header("host", host)
                .body(Body::empty())
                .unwrap()
        };
        let sub = HostMode::Subdomain {
            domain: "example.com".into(),
        };
        let (r, uri) = project_target(&sub, &get("/v1/rows/x?a=1", "aaaa.example.com")).unwrap();
        assert_eq!(
            (r.as_str(), uri.to_string().as_str()),
            ("aaaa", "/v1/rows/x?a=1")
        );
        assert!(project_target(&sub, &get("/admin/overview", "aaaa.example.com")).is_none());
        let (r, uri) =
            project_target(&HostMode::Path, &get("/p/bbbb/health", "aaaa.example.com")).unwrap();
        assert_eq!((r.as_str(), uri.to_string().as_str()), ("bbbb", "/health"));
        assert!(project_target(&HostMode::Path, &get("/p/bbbb/console/", "x")).is_none());
    }
}
