use std::net::SocketAddr;
use std::time::Instant as StdInstant;

use bytes::Bytes;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::*;
use crate::forward::origin::tests::{Seen, config, ctx, next_request, pull, put, run};

/// A body of no bytes, with a permit of 0 of a semaphore that has none.
fn empty() -> Arc<BodyHold> {
    let permit = Arc::new(Semaphore::new(0))
        .try_acquire_many_owned(0)
        .expect("a permit of 0 of a semaphore with no permit");
    Arc::new(BodyHold::new(Bytes::new(), permit))
}

/// What a server did with the one connection it took: the request it read, and whether the client then closed.
type Done = (Seen, bool);

/// A server that takes one connection, reads its request and sends `reply`, which may be nothing. It then lets the
/// connection go at once (`close`), or waits for the client to close it.
async fn serve(reply: &[u8], close: bool) -> (SocketAddr, JoinHandle<Done>) {
    let reply = reply.to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let seen = next_request(&sock).await.expect("a request");
        if !reply.is_empty() {
            put(&sock, &reply).await.unwrap();
        }
        if close {
            return (seen, false);
        }
        let mut buf = [0u8; 64];
        let closed = timeout(Duration::from_secs(5), async {
            while let Ok(n) = pull(&sock, &mut buf).await {
                if n == 0 {
                    return;
                }
            }
        })
        .await
        .is_ok();
        (seen, closed)
    });
    (address, task)
}

/// One check of the server at `address` for the path `/status`, naming the host `example.test`.
async fn check(address: SocketAddr, within: Duration) -> Result<u16, OriginError> {
    let ctx = ctx(address, config());
    let server = ctx.setup.upstreams.group(0).server(0);
    let ask = Ask::new("/status", "example.test").unwrap();
    probe(server, &ctx.setup.cfg, &ask, &empty(), within).await
}

#[test]
fn a_check_sends_one_request_that_names_the_host_and_asks_to_close_and_reads_no_more_than_the_head()
{
    run(async {
        // The head says a body of a megabyte and none comes: the status is all that is looked at.
        let (address, server) = serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nbody",
            false,
        )
        .await;
        assert_eq!(check(address, Duration::from_secs(5)).await, Ok(200));
        let (seen, closed) = server.await.unwrap();
        assert_eq!(seen.line, "GET /status HTTP/1.1");
        let mut names: Vec<String> = seen
            .fields
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect();
        names.sort();
        assert_eq!(names, ["connection", "host"]);
        assert_eq!(seen.all("host"), ["example.test"]);
        assert_eq!(seen.all("connection"), ["close"]);
        assert!(seen.body.is_empty());
        // The check ended the connection: it did not wait for the body.
        assert!(closed);
    });
}

#[test]
fn an_informational_answer_is_read_over_and_the_status_after_it_is_the_one_of_the_check() {
    run(async {
        let (address, _server) = serve(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n",
            false,
        )
        .await;
        assert_eq!(check(address, Duration::from_secs(5)).await, Ok(204));
        let (address, _server) = serve(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            false,
        )
        .await;
        assert_eq!(check(address, Duration::from_secs(5)).await, Ok(101));
    });
}

#[test]
fn a_check_does_not_follow_a_redirect_and_tells_where_a_failure_belongs() {
    run(async {
        // A redirect is the status that it is, and what it points at is not asked.
        let elsewhere = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reply = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{}/moved\r\nContent-Length: 0\r\n\r\n",
            elsewhere.local_addr().unwrap()
        );
        let (address, _server) = serve(reply.as_bytes(), false).await;
        assert_eq!(check(address, Duration::from_secs(5)).await, Ok(302));
        assert!(
            timeout(Duration::from_millis(300), elsewhere.accept())
                .await
                .is_err(),
            "the redirect was followed"
        );

        // A server that closes without a word, one that is cut off in its head, one whose head is no head.
        for (reply, error) in [
            (&b""[..], OriginError::Send),
            (&b"HTTP/1.1 200 OK\r\nContent-"[..], OriginError::Head),
            (&b"NOT HTTP\r\n\r\n"[..], OriginError::Invalid),
        ] {
            let (address, _server) = serve(reply, true).await;
            assert_eq!(
                check(address, Duration::from_secs(5)).await,
                Err(error),
                "{reply:?}"
            );
        }

        // One that does not answer is `Late` when the time of the check is over, and then not before.
        let (address, _server) = serve(b"", false).await;
        let began = StdInstant::now();
        assert_eq!(
            check(address, Duration::from_millis(200)).await,
            Err(OriginError::Late)
        );
        assert!(began.elapsed() >= Duration::from_millis(200));
        // One that refuses the connection.
        let gone = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = gone.local_addr().unwrap();
        drop(gone);
        assert_eq!(
            check(address, Duration::from_secs(5)).await,
            Err(OriginError::Connect)
        );
    });
}
