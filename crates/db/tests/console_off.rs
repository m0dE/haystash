//! `HAYSTASH_CONSOLE=0`: the console is not served; the rest of the server is.

mod common;

use common::{send, start_configured, TestDb};

#[tokio::test]
async fn console_off_serves_404() {
    let s = start_configured(TestDb::create(), |c| c.console = false).await;
    for path in ["/console/", "/console", "/console/index.html", "/"] {
        let r = send(s.http.get(format!("{}{path}", s.base))).await;
        assert_eq!(r.status, 404, "{path}");
    }
    let r = s.admin("GET", "/admin/overview", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = send(s.http.get(format!("{}/sdk/db.js", s.base))).await;
    assert_eq!(r.status, 200, "the SDK files are still served");
    let r = send(s.http.get(format!("{}/health", s.base))).await;
    assert_eq!(r.status, 200);
}
