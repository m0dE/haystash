//! The startup warning about a connection to Postgres that is not encrypted and leaves this
//! machine and its private network (§1).

use super::{host_ports, parsed};
use crate::tls;
use std::net::IpAddr;

/// Whether `ip` is on this machine or a private network: loopback, private and shared
/// (100.64/10) IPv4 ranges, link-local, IPv6 unique-local.
fn on_local_network(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (a == 100 && (b & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| on_local_network(IpAddr::V4(v4)))
        }
    }
}

/// The first host (`host:port`, never more of the string) that `database_url` reaches without
/// TLS beyond this machine and its private network, if any; `None` with TLS, for a Unix
/// socket, or for names that resolve only to local or private addresses. Names that do not
/// resolve are left to the connection to report.
async fn plain_and_remote(database_url: &str) -> Option<String> {
    use tokio_postgres::config::Host;
    let (mode, cfg) = parsed(database_url).ok()?;
    if mode != tls::Mode::Plain {
        return None;
    }
    for (host, port) in host_ports(&cfg) {
        let Host::Tcp(name) = host else { continue };
        let addrs: Vec<IpAddr> = match name.parse() {
            Ok(ip) => vec![ip],
            Err(_) => tokio::net::lookup_host((name.as_str(), port))
                .await
                .map(|a| a.map(|a| a.ip()).collect())
                .unwrap_or_default(),
        };
        if addrs.into_iter().any(|ip| !on_local_network(ip)) {
            return Some(format!("{name}:{port}"));
        }
    }
    None
}

/// At startup (§1): say so when the connection to Postgres is not encrypted and leaves this
/// machine and its private network.
pub async fn warn_if_plain_and_remote(database_url: &str) {
    if let Some(host) = plain_and_remote(database_url).await {
        tracing::warn!(
            "the connection to Postgres at {host} is not encrypted, and that address is not on \
             this machine or a private network: anyone on the way can read and change the data. \
             Add sslmode=verify-full (or require) to DATABASE_URL"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::plain_and_remote;

    #[tokio::test]
    async fn plain_connections_beyond_the_local_network_are_named() {
        for local in [
            "postgres://u:p@127.0.0.1/db",
            "postgres://u:p@[::1]:5432/db",
            "postgres://u:p@localhost/db",
            "postgres://u:p@10.1.2.3/db",
            "postgres://u:p@172.20.0.5/db?sslmode=prefer",
            "postgres://u:p@192.168.1.9/db",
            "postgres://u:p@[fd12::1]/db",
            "host=/var/run/postgresql dbname=db",
            "postgres://u:p@203.0.113.7/db?sslmode=require",
            "postgres://u:p@db.example.com/db?sslmode=verify-full",
        ] {
            assert_eq!(plain_and_remote(local).await, None, "{local}");
        }
        for remote in [
            "postgres://u:s3cret@203.0.113.7/db",
            "postgres://u:s3cret@203.0.113.7:6543/db?sslmode=disable",
            "postgres://u:s3cret@[2001:db8::1]/db",
            "host=10.0.0.1,198.51.100.2 user=u password=s3cret",
        ] {
            let host = plain_and_remote(remote).await.expect(remote);
            assert!(!host.contains("s3cret"), "{host}");
        }
    }
}
