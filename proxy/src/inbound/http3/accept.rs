//! The accept side of QUIC: one quinn `Endpoint` for each listener that has `http3`, on a UDP socket that is bound at
//! the address of the listener, and the decision about every connection attempt that arrives.
//!
//! The decision is made here, for one attempt at a time and in this order, and it needs no wait:
//! 1. An attempt whose sender has not been verified (its first packet carries no token that this endpoint issued) takes
//!    a permit of the listener for the handshakes of such senders (`max_unvalidated_handshakes`). If there is none,
//!    the sender is sent a Retry, and has to come again with the token that the Retry gives it, which proves that it
//!    receives at its address. With 0 permits every such sender is sent a Retry.
//! 2. Every attempt takes a permit of the connections (`max_conns`, the same permits that TCP takes). If there is
//!    none, the attempt is refused (CONNECTION_REFUSED). The accept side of TCP lets a connection wait for a permit
//!    and tells the connections that wait for a request to close (`Ingress::drain`); this one does not, because a
//!    sender that is not verified could make the proxy close connections of others with packets that it sends from
//!    addresses of its choice, and a client that is refused opens TCP, which does wait.
//! 3. The attempt is accepted: the handshake starts, and the connection is handed on with its permits. The permit of
//!    the handshakes of senders that are not verified goes back when the handshake ends (see `drive`).
//!
//! A Retry and a refusal are only counted, and no record is written: the address of a packet can be made up, so a
//! record for each would let anybody fill the record file. A handshake that fails is recorded, as a handshake of TLS
//! is; the permit of the handshakes bounds their number. The handshake can also fail in the step that accepts the
//! attempt, when the first packet already shows it (a server name that no certificate has, for one): that failure is
//! counted, and it is recorded only when the sender was verified, for the same reason as above.
//!
//! The Retry token is made by the endpoint with a key that it makes when it is created and keeps while it lives,
//! through the readings of the configuration file: a token that was made with another key cannot be read, so it is
//! taken for no token, the sender is sent a Retry again, and a client that has taken one Retry does not take a
//! second one, so its handshake does not end. The key of the stateless resets is made the same way. Both come from the
//! random numbers of the crypto provider, and an endpoint is not made without them.
//!
//! The listeners are bound after those of TCP, in the order of the configuration, and the first one that cannot be
//! bound ends the start: the ones bound before it are closed. When the configuration file is read again, the addresses
//! that no endpoint has are bound the same way (`bind_new`) before anything is replaced, and then the endpoints are put
//! in the order of the new file (`arrange`): an endpoint whose address is still there is kept, with its sockets and
//! its connections, and is given the new TLS and the new values for the connections that start from then on; the
//! endpoints of the addresses that are gone, or that have no `http3` any more, leave. An address is the same only when
//! it is equal as written.
//!
//! An endpoint that leaves (also when the proxy stops: all of them) is not closed: its connections go on to their end,
//! each wound down by its own task (see `drive`), a handshake that is under way goes on with the setup that it began
//! with, and every attempt that arrives from then on is turned away with a refusal (CONNECTION_REFUSED), which is not
//! counted (that count is of the attempts that had no permit). The endpoint is dropped when its connections are over
//! and drained, which closes it, and quinn's task for it ends and frees the socket. An address that comes back with
//! `http3` while the endpoint is still there gets that endpoint back, with the new TLS and values (its old connections
//! keep their old setup), and nothing is bound. Only once the endpoint is gone is a socket bound again.
//!
//! An endpoint is closed (`H3_NO_ERROR`) when it is dropped, and so are its connections, if it has any. quinn's task
//! for the endpoint ends once every handle of the endpoint is dropped and its connections are closed, so the accept
//! future, which holds a handle, is dropped with it. An endpoint whose accept ends without having been closed, because
//! its task has ended (the socket failed), is dropped and said so; the next reading of the configuration file binds its
//! address again.

use std::future::Future;
use std::mem;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use aws_lc_rs::{hkdf, hmac};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{
    Connecting, Endpoint, EndpointConfig, IdleTimeout, Incoming, ServerConfig, TransportConfig,
    ValidationTokenConfig, VarInt,
};
use rustls::crypto::aws_lc_rs::default_provider;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroize;

use super::runtime::Spawner;
use super::wire::code::H3_NO_ERROR;
use crate::config::{Http3Config, ListenerConfig, ListenerKind, TlsConfig};
use crate::inbound::transport::tls::Tls;

/// The version 1 of QUIC (RFC 9000) is the only one that is spoken. quinn also speaks drafts of it.
const VERSION_1: u32 = 1;
/// The connection attempts that wait to be decided, at most, and the bytes that each and all of them may hold. quinn
/// has 65536, 10 MiB and 100 MiB. The loop decides at once, so few attempts wait, and the values bound what they hold.
const MAX_INCOMING: usize = 4096;
const INCOMING_BUFFER: u64 = 16 * 1024;
const INCOMING_BUFFER_TOTAL: u64 = 4 << 20;
/// The unidirectional streams that a client may open: the control stream and the two of QPACK (RFC 9114, 6.2).
const UNI_STREAMS: u32 = 3;
/// The bytes of the keys that are made at random.
const KEY_BYTES: usize = 64;

type Accepting = Pin<Box<dyn Future<Output = Option<Incoming>>>>;
type Waiting = Pin<Box<dyn Future<Output = ()>>>;

/// A connection attempt that was accepted, with the permits it lives under, and the position of the listener it came
/// in on.
pub struct Arrival {
    pub connecting: Connecting,
    pub peer: SocketAddr,
    pub permit: OwnedSemaphorePermit,
    /// The permit of the handshakes of senders that are not verified, if the sender was not.
    pub unvalidated: Option<OwnedSemaphorePermit>,
    pub listener: usize,
}

/// An attempt that could not be accepted: where it came from, and whether the sender was verified.
pub struct Failure {
    pub peer: SocketAddr,
    pub listener: usize,
    pub verified: bool,
}

/// What one wait of the accept side ended with.
pub enum Accepted {
    Conn(Arrival),
    /// A sender that is not verified was sent a Retry.
    Retried,
    /// An attempt was refused for want of a permit of the connections.
    Refused,
    /// An attempt was turned away because its endpoint leaves.
    Leaving,
    /// An attempt could not be accepted.
    Failed(Failure),
    /// The endpoint at this address ended on its own and is dropped.
    Lost(SocketAddr),
}

/// Why endpoints could not be made.
#[derive(Debug, PartialEq, Eq)]
pub enum Fault {
    /// The socket of the listener at this place (from 0) could not be bound or made an endpoint.
    Bind(usize),
    /// The crypto provider has no random numbers for the keys.
    Random,
}

/// The endpoint of one listener.
pub struct Slot {
    address: SocketAddr,
    /// The place of the listener among the listeners of the configuration.
    listener: usize,
    endpoint: Endpoint,
    accept: Accepting,
    /// The key of the Retry tokens, kept for as long as the endpoint lives.
    token_key: Arc<hkdf::Prk>,
    /// The permits of the handshakes of senders that are not verified, and how many there are.
    unvalidated: Arc<Semaphore>,
    limit: u16,
    /// The endpoint leaves, and this is done when it has no connection any more.
    idle: Option<Waiting>,
}

impl Slot {
    /// The endpoint leaves: it turns attempts away, and it is dropped once its connections are over and drained.
    fn leave(&mut self) {
        if self.idle.is_none() {
            let endpoint = self.endpoint.clone();
            self.idle = Some(Box::pin(async move { endpoint.wait_idle().await }));
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.endpoint.close(VarInt::from_u32(H3_NO_ERROR), b"");
    }
}

/// The accept side of QUIC.
pub struct Endpoints {
    slots: Vec<Slot>,
    /// Where the next look starts.
    start: usize,
    permits: Arc<Semaphore>,
    spawner: Arc<Spawner>,
}

impl Endpoints {
    /// No endpoint yet. `permits` are the permits of the connections, `spawner` takes the tasks of quinn.
    pub fn new(permits: Arc<Semaphore>, spawner: Arc<Spawner>) -> Endpoints {
        Endpoints {
            slots: Vec::new(),
            start: 0,
            permits,
            spawner,
        }
    }

    /// Binds, in order, the address of every listener of `listeners` that has `http3` and that no endpoint has. The
    /// first failure is the result, and the endpoints made before it are closed. What is made takes no connection
    /// until `arrange` has given it its TLS.
    pub fn bind_new(&self, listeners: &[ListenerConfig]) -> Result<Vec<Slot>, Fault> {
        let mut opened = Vec::new();
        for (at, listener) in listeners.iter().enumerate() {
            let ListenerKind::Tls(TlsConfig {
                http3: Some(http3), ..
            }) = &listener.kind
            else {
                continue;
            };
            if self
                .slots
                .iter()
                .any(|slot| slot.address == listener.address)
            {
                continue;
            }
            let socket = UdpSocket::bind(listener.address).map_err(|_| Fault::Bind(at))?;
            let (reset_key, token_key) = make_keys().ok_or(Fault::Random)?;
            let mut config = EndpointConfig::new(Arc::new(reset_key));
            config.supported_versions(vec![VERSION_1]);
            let endpoint = Endpoint::new(config, None, socket, self.spawner.clone())
                .map_err(|_| Fault::Bind(at))?;
            opened.push(Slot {
                address: listener.address,
                listener: at,
                accept: accepting(&endpoint),
                endpoint,
                token_key: Arc::new(token_key),
                unvalidated: Arc::new(Semaphore::new(usize::from(
                    http3.max_unvalidated_handshakes,
                ))),
                limit: http3.max_unvalidated_handshakes,
                idle: None,
            });
        }
        Ok(opened)
    }

    /// Puts the endpoints in the order of `listeners`, whose TLS is `tls`. An endpoint whose address is still there is
    /// kept, and so are its connections, and it is given the TLS and the values of its listener for the connections
    /// that start from now on (the key of the Retry tokens stays); one whose `max_unvalidated_handshakes` changed has
    /// new permits for the handshakes of senders that are not verified (a handshake that is under way gives its permit
    /// back to the old ones). `opened` (from `bind_new`) are the endpoints of the addresses that are new. The endpoints
    /// of the addresses that are gone, or that have no `http3` any more, leave (see the module documentation), and one
    /// that left and whose address is there again with `http3` is taken back.
    pub fn arrange(&mut self, listeners: &[ListenerConfig], tls: &Tls, opened: Vec<Slot>) {
        let mut kept = Vec::new();
        for mut slot in mem::take(&mut self.slots).into_iter().chain(opened) {
            let Some((at, http3, quic)) = place(listeners, tls, slot.address) else {
                slot.leave();
                kept.push(slot);
                continue;
            };
            slot.idle = None;
            slot.listener = at;
            slot.endpoint
                .set_server_config(Some(server_config(quic, &slot.token_key, http3)));
            if slot.limit != http3.max_unvalidated_handshakes {
                slot.limit = http3.max_unvalidated_handshakes;
                slot.unvalidated = Arc::new(Semaphore::new(usize::from(slot.limit)));
            }
            kept.push(slot);
        }
        kept.sort_by_key(|slot| (slot.idle.is_some(), slot.listener));
        self.slots = kept;
        self.start %= self.slots.len().max(1);
    }

    /// Every endpoint leaves (the proxy stops).
    pub fn leave(&mut self) {
        for slot in &mut self.slots {
            slot.leave();
        }
    }

    /// The next thing the endpoints have for the loop: one connection attempt is decided at each call that is ready.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Accepted> {
        // An endpoint that leaves and has no connection left is dropped, which closes it.
        let before = self.slots.len();
        self.slots.retain_mut(|slot| {
            slot.idle
                .as_mut()
                .is_none_or(|idle| idle.as_mut().poll(cx).is_pending())
        });
        if self.slots.len() != before {
            self.start %= self.slots.len().max(1);
        }
        let count = self.slots.len();
        for step in 0..count {
            let at = (self.start + step) % count;
            match self.slots[at].accept.as_mut().poll(cx) {
                Poll::Pending => {}
                Poll::Ready(None) => {
                    let lost = self.slots.remove(at);
                    self.start %= self.slots.len().max(1);
                    return Poll::Ready(Accepted::Lost(lost.address));
                }
                Poll::Ready(Some(incoming)) => {
                    self.start = (at + 1) % count;
                    let next = accepting(&self.slots[at].endpoint);
                    self.slots[at].accept = next;
                    return Poll::Ready(self.decide(at, incoming));
                }
            }
        }
        Poll::Pending
    }

    /// Decides what comes of the attempt `incoming` of the endpoint at `at` (see the module documentation).
    fn decide(&self, at: usize, incoming: Incoming) -> Accepted {
        let slot = &self.slots[at];
        if slot.idle.is_some() {
            incoming.refuse();
            return Accepted::Leaving;
        }
        let unvalidated = if incoming.remote_address_validated() {
            None
        } else {
            match slot.unvalidated.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                // `may_retry` holds for a sender that is not verified; if the attempt cannot be answered with a Retry
                // it is refused.
                Err(_) => {
                    return match incoming.retry() {
                        Ok(()) => Accepted::Retried,
                        Err(refused) => {
                            refused.into_incoming().refuse();
                            Accepted::Refused
                        }
                    };
                }
            }
        };
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            incoming.refuse();
            return Accepted::Refused;
        };
        let peer = incoming.remote_address();
        match incoming.accept() {
            Ok(connecting) => Accepted::Conn(Arrival {
                connecting,
                peer,
                permit,
                unvalidated,
                listener: slot.listener,
            }),
            Err(_) => Accepted::Failed(Failure {
                peer,
                listener: slot.listener,
                verified: unvalidated.is_none(),
            }),
        }
    }
}

/// Where the listener at `address` is among `listeners`, with its `http3` and the configuration of QUIC of its TLS.
/// None: there is no such listener, or it has no `http3`.
fn place<'a>(
    listeners: &'a [ListenerConfig],
    tls: &'a Tls,
    address: SocketAddr,
) -> Option<(usize, &'a Http3Config, &'a Arc<QuicServerConfig>)> {
    let (at, listener) = listeners
        .iter()
        .enumerate()
        .find(|(_, listener)| listener.address == address)?;
    let ListenerKind::Tls(TlsConfig {
        http3: Some(http3), ..
    }) = &listener.kind
    else {
        return None;
    };
    Some((at, http3, tls.handshake(at)?.quic()?))
}

/// The future of the next attempt at `endpoint`. It holds a handle of the endpoint of its own.
fn accepting(endpoint: &Endpoint) -> Accepting {
    let endpoint = endpoint.clone();
    Box::pin(async move { endpoint.accept().await })
}

/// The key of the stateless resets and the key of the Retry tokens of one endpoint, from random numbers of the crypto
/// provider, the way `Secret::random` makes the key of the cookies. None: it has none.
fn make_keys() -> Option<(hmac::Key, hkdf::Prk)> {
    let mut reset = [0u8; KEY_BYTES];
    let mut token = [0u8; KEY_BYTES];
    let provider = default_provider();
    let drawn = provider.secure_random.fill(&mut reset).is_ok()
        && provider.secure_random.fill(&mut token).is_ok();
    let keys = drawn.then(|| {
        (
            hmac::Key::new(hmac::HMAC_SHA256, &reset),
            hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(&token),
        )
    });
    reset.zeroize();
    token.zeroize();
    keys
}

/// What quinn is given for the connections that start from now on: the TLS of the listener, the key of the Retry
/// tokens of the endpoint, and the values of `http3`.
fn server_config(
    quic: &Arc<QuicServerConfig>,
    token_key: &Arc<hkdf::Prk>,
    http3: &Http3Config,
) -> ServerConfig {
    let mut config = ServerConfig::new(quic.clone(), token_key.clone());
    config
        .transport_config(Arc::new(transport(http3)))
        .migration(true)
        .max_incoming(MAX_INCOMING)
        .incoming_buffer_size(INCOMING_BUFFER)
        .incoming_buffer_size_total(INCOMING_BUFFER_TOTAL);
    // No address is validated for later: a token that a connection is given for it is not sent (quinn's default
    // without its `bloom` feature, which is not used), so every new connection of an address that is not verified
    // has the Retry.
    let mut validation = ValidationTokenConfig::default();
    validation.sent(0);
    config.validation_token_config(validation);
    config
}

/// The values of `http3` for quinn, the rest as quinn has it: no datagrams, no keep-alive, and the window of the
/// bytes that wait to be sent is the buffer of each of the streams together.
fn transport(http3: &Http3Config) -> TransportConfig {
    let mut transport = TransportConfig::default();
    let send_window = u64::try_from(http3.send_buffer)
        .unwrap_or(u64::MAX)
        .saturating_mul(u64::from(http3.max_streams));
    transport
        .max_concurrent_bidi_streams(VarInt::from(http3.max_streams))
        .max_concurrent_uni_streams(VarInt::from_u32(UNI_STREAMS))
        .stream_receive_window(VarInt::from(http3.stream_window))
        .receive_window(VarInt::from(http3.connection_window))
        .send_window(send_window)
        .datagram_receive_buffer_size(None)
        .keep_alive_interval(None)
        .max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(
            http3.idle_timeout_ms,
        ))));
    transport
}
