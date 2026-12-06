//! The TLS handshake of one listener.
//!
//! The configuration is made with the crypto provider named outright, TLS 1.3 and, if the listener allows it, TLS
//! 1.2, the suites and key exchanges the provider has by default, no client certificate, no early data, tickets from
//! the provider's ticketer (its keys change as the provider says), and the session cache that rustls has by default.
//! The protocols of ALPN are `http/1.1`, and `h2` before it if the listener has `http2` in its settings: a client
//! that offers protocols and none of these is refused, and a client that offers none is taken to speak HTTP/1.1.
//! A client that offers both gets `h2` from a listener that has it.
//!
//! A listener that has `http3` has a second configuration for QUIC, made from the same resolver (so the same names and
//! the same certificates, and a SIGUSR2 replaces them for both): TLS 1.3 only, whatever `min_version` is (QUIC has no
//! other), `h3` as the only protocol, no early data, and tickets from the provider's ticketer. A handshake of QUIC
//! that has finished tells the hosts of the certificate it used in the same way (`accept_quic`).
//!
//! The certificate is chosen by the server name of the client (see `sni`). A client that sends no name, or a name
//! that no host of the listener has, or a name of a certificate with `acme` that has not been issued yet, gets no
//! certificate and the handshake fails: there is no default certificate.
//! The keys come from the material in use when the handshake starts (see `certs`). A handshake that has finished
//! tells which hosts the certificate it used covers.

use std::io;
use std::sync::Arc;

use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
use quinn::{Connecting, ConnectionError};
use rustls::crypto::aws_lc_rs::{Ticketer, default_provider};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, SupportedProtocolVersion, version};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use super::certs::{Fault, Store};
use super::sni::{Hosts, Names};
use super::table::Entry;
use crate::config::{MinVersion, TlsConfig};

const ALPN: &[u8] = b"http/1.1";
const ALPN_H2: &[u8] = b"h2";
const ALPN_H3: &[u8] = b"h3";

/// The certificate for a handshake: the one the name of the client finds among the hosts of the list of the listener.
#[derive(Debug)]
struct Resolver {
    list: usize,
    names: Arc<Names>,
    store: Arc<Store>,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let index = self.names.find(hello.server_name()?)?;
        self.store.current().get(self.list)?.get(index)?.clone()
    }
}

/// The configuration of the handshakes with `resolver`, for `versions` and the protocols `alpn`: no client
/// certificate, no early data, and tickets from the ticketer of the provider.
fn config(
    versions: &[&'static SupportedProtocolVersion],
    resolver: Arc<Resolver>,
    alpn: Vec<Vec<u8>>,
) -> Result<ServerConfig, Fault> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(versions)
        .map_err(|_| Fault::Build)?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = alpn;
    config.max_early_data_size = 0;
    config.ticketer = Ticketer::new().map_err(|_| Fault::Build)?;
    Ok(config)
}

/// Why the handshake of QUIC gave no connection.
#[derive(Debug, PartialEq, Eq)]
pub enum Unshaken {
    /// The endpoint was closed while the handshake was under way: the listener left the file, or the proxy stops.
    Closed,
    /// The handshake failed.
    Failed,
}

/// The handshake of one TLS listener.
pub struct Handshake {
    acceptor: TlsAcceptor,
    /// The configuration of the handshakes of QUIC, if the listener has `http3`.
    quic: Option<Arc<QuicServerConfig>>,
    names: Arc<Names>,
}

impl Handshake {
    /// `list` is where the certificates of the listener, `entries`, are in the material (see `table`); `tls` gives the
    /// rest of the settings.
    pub(super) fn new(
        list: usize,
        entries: &[Entry],
        tls: &TlsConfig,
        store: Arc<Store>,
    ) -> Result<Handshake, Fault> {
        let names = Arc::new(Names::of(entries));
        let resolver = Arc::new(Resolver {
            list,
            names: names.clone(),
            store,
        });
        let versions: &[&SupportedProtocolVersion] = match tls.min_version {
            MinVersion::Tls12 => &[&version::TLS13, &version::TLS12],
            MinVersion::Tls13 => &[&version::TLS13],
        };
        let alpn = if tls.http2.is_some() {
            vec![ALPN_H2.to_vec(), ALPN.to_vec()]
        } else {
            vec![ALPN.to_vec()]
        };
        let quic = tls
            .http3
            .map(|_| {
                let config = config(&[&version::TLS13], resolver.clone(), vec![ALPN_H3.to_vec()])?;
                QuicServerConfig::try_from(config)
                    .map(Arc::new)
                    .map_err(|_| Fault::Build)
            })
            .transpose()?;
        Ok(Handshake {
            acceptor: TlsAcceptor::from(Arc::new(config(versions, resolver, alpn)?)),
            quic,
            names,
        })
    }

    /// The hosts of the certificates of the listener.
    pub fn names(&self) -> &Names {
        &self.names
    }

    /// The configuration of the handshakes of QUIC, if the listener has `http3`.
    pub fn quic(&self) -> Option<&Arc<QuicServerConfig>> {
        self.quic.as_ref()
    }

    /// The hosts of the certificate that the server name `name` chose.
    fn hosts_of(&self, name: &str) -> Option<Arc<Hosts>> {
        self.names
            .find(name)
            .and_then(|index| self.names.hosts(index))
            .cloned()
    }

    /// Runs the handshake on `sock`. The caller bounds its time. On success: the stream, and the hosts of the
    /// certificate that the handshake used.
    pub async fn accept(&self, sock: TcpStream) -> io::Result<(TlsStream<TcpStream>, Arc<Hosts>)> {
        let stream = self.acceptor.accept(sock).await?;
        let hosts = stream
            .get_ref()
            .1
            .server_name()
            .and_then(|name| self.hosts_of(name))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "no certificate was chosen")
            })?;
        Ok((stream, hosts))
    }

    /// Runs the handshake of QUIC of `connecting` to its end. The caller bounds its time. On success: the connection,
    /// and the hosts of the certificate that the handshake used. A client that did not choose `h3` is refused by
    /// the handshake itself; it is checked all the same.
    pub async fn accept_quic(
        &self,
        connecting: Connecting,
    ) -> Result<(quinn::Connection, Arc<Hosts>), Unshaken> {
        let connection = connecting.await.map_err(|e| match e {
            ConnectionError::LocallyClosed => Unshaken::Closed,
            _ => Unshaken::Failed,
        })?;
        let data = connection
            .handshake_data()
            .and_then(|data| data.downcast::<HandshakeData>().ok())
            .ok_or(Unshaken::Failed)?;
        if data.protocol.as_deref() != Some(ALPN_H3) {
            return Err(Unshaken::Failed);
        }
        let hosts = data
            .server_name
            .and_then(|name| self.hosts_of(&name))
            .ok_or(Unshaken::Failed)?;
        Ok((connection, hosts))
    }
}
