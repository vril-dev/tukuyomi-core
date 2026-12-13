use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::time::Instant;

use super::*;
use crate::run::signals::tests::runtime;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn parsed(text: &str) -> Endpoint {
    Endpoint::parse(text.as_bytes()).unwrap_or_else(|_| panic!("{text}"))
}

/// A time that is far away: the test does not wait for it.
fn later() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

#[test]
fn a_url_is_https_at_the_port_443_and_is_read_into_one_authority_and_one_target() {
    for (text, authority, target) in [
        ("https://example.com", "example.com", "/"),
        ("https://example.com/", "example.com", "/"),
        (
            "https://Example.COM:443/hook?x=1",
            "example.com:443",
            "/hook?x=1",
        ),
        ("https://example.com?x=1", "example.com", "/?x=1"),
        (
            "https://hooks.example.com/services/T0/B0/X%2Fy",
            "hooks.example.com",
            "/services/T0/B0/X%2Fy",
        ),
        ("https://8.8.8.8/x", "8.8.8.8", "/x"),
        (
            "https://[2606:4700::1111]:443/x",
            "[2606:4700::1111]:443",
            "/x",
        ),
        ("https://[2606:4700:0:0::1111]/x", "[2606:4700::1111]", "/x"),
        (
            "https://a.b.c.example.net.x1/p",
            "a.b.c.example.net.x1",
            "/p",
        ),
    ] {
        let endpoint = parsed(text);
        assert_eq!(endpoint.authority(), authority, "{text}");
        assert_eq!(endpoint.target(), target, "{text}");
    }
    assert_eq!(parsed("https://8.8.8.8").literal(), Some(ip("8.8.8.8")));
    // An IPv4-mapped address is the IPv4 address: the check, the connection, the `Host` and the name for the
    // certificate are made of the same one.
    let mapped = parsed("https://[::ffff:8.8.8.8]:443/x");
    assert_eq!(mapped.literal(), Some(ip("8.8.8.8")));
    assert_eq!(mapped.authority(), "8.8.8.8:443");
    assert!(matches!(
        mapped.name(),
        ServerName::IpAddress(rustls::pki_types::IpAddr::V4(_))
    ));
    assert_eq!(
        parsed("https://[::ffff:10.0.0.1]/x").literal(),
        Some(ip("10.0.0.1"))
    );
    assert_eq!(
        runtime().block_on(parsed("https://[::ffff:8.8.8.8]/x").address(
            &Lookup::new(failing),
            &[],
            later()
        )),
        Ok("8.8.8.8:443".parse().unwrap())
    );
    assert_eq!(
        runtime().block_on(parsed("https://[::ffff:10.0.0.1]/x").address(
            &Lookup::new(failing),
            &[],
            later()
        )),
        Err(Fault::Address)
    );
    assert_eq!(
        parsed("https://[2606:4700::1111]").literal(),
        Some(ip("2606:4700::1111"))
    );
    assert_eq!(parsed("https://example.com").literal(), None);
    // The certificate is checked for the name of the URL, or for its address.
    assert_eq!(
        format!("{:?}", parsed("https://Example.com").name()),
        format!("{:?}", dns_name("example.com").unwrap())
    );
    assert!(matches!(
        parsed("https://8.8.8.8").name(),
        ServerName::IpAddress(_)
    ));
}

#[test]
fn a_url_that_is_not_one_of_these_is_invalid_and_is_not_shown() {
    let label = "a".repeat(63);
    let name253 = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    assert_eq!(name253.len(), 253);
    assert!(Endpoint::parse(format!("https://{name253}/").as_bytes()).is_ok());
    assert!(Endpoint::parse(format!("https://{label}.example/").as_bytes()).is_ok());
    let bad = vec![
        "".to_owned(),
        "https://".to_owned(),
        "http://example.com".to_owned(),
        "HTTPS://example.com".to_owned(),
        "https:/example.com".to_owned(),
        "https://example.com#frag".to_owned(),
        "https://example.com/a\\b".to_owned(),
        "https://user@example.com".to_owned(),
        "https://user:pass@example.com".to_owned(),
        "https://example.com:8443/".to_owned(),
        "https://example.com:/".to_owned(),
        "https://example.com:0443/".to_owned(),
        "https://example.com:44/".to_owned(),
        "https://example.com:443:443/".to_owned(),
        "https://example.com/ x".to_owned(),
        "https://example.com/\u{7f}".to_owned(),
        "https://exa mple.com".to_owned(),
        "https://example.com/%zz".to_owned(),
        "https://example.com/%4".to_owned(),
        "https://example.com/%".to_owned(),
        // A number that the system could read as an address, or a part of one.
        "https://127.1/".to_owned(),
        "https://1.2.3/".to_owned(),
        "https://01.2.3.4/".to_owned(),
        "https://1.2.3.4.5/".to_owned(),
        "https://256.1.1.1/".to_owned(),
        "https://2130706433/".to_owned(),
        "https://0x7f.0.0.1/".to_owned(),
        "https://127.0.0.0x1/".to_owned(),
        "https://example.123/".to_owned(),
        "https://example.1e3/".to_owned(),
        // An IPv6 address needs its brackets, has no zone, and is closed.
        "https://::1/".to_owned(),
        "https://[::1/".to_owned(),
        "https://[::1%25eth0]/".to_owned(),
        "https://[::1%eth0]/".to_owned(),
        "https://[::1]x/".to_owned(),
        "https://[::g]/".to_owned(),
        "https://[]/".to_owned(),
        // A name is made of labels of letters, digits and hyphens.
        "https://exa_mple.com/".to_owned(),
        "https://*.example.com/".to_owned(),
        "https://-a.example.com/".to_owned(),
        "https://a-.example.com/".to_owned(),
        "https://example.com./".to_owned(),
        "https://a..b.example/".to_owned(),
        "https://.example.com/".to_owned(),
        format!("https://{}.example/", "a".repeat(64)),
        format!("https://{name253}a/"),
        "https://exämple.com/".to_owned(),
        format!("https://example.com/{}", "a".repeat(2048)),
    ];
    for text in &bad {
        assert!(Endpoint::parse(text.as_bytes()).is_err(), "{text:.80}");
    }
    // The limit of the whole URL: 2048 bytes are taken, 2049 are not.
    let head = "https://example.com/";
    assert!(Endpoint::parse(format!("{head}{}", "a".repeat(2048 - head.len())).as_bytes()).is_ok());
    assert!(
        Endpoint::parse(format!("{head}{}", "a".repeat(2049 - head.len())).as_bytes()).is_err()
    );
    // Nothing of the URL is in what the type shows.
    assert_eq!(
        format!("{:?}", parsed("https://secret.example/token")),
        "Endpoint(..)"
    );
}

#[test]
fn the_addresses_that_are_not_sent_to_are_refused_at_their_first_and_last() {
    let public = [
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.0.1.0",
        "192.0.3.0",
        "192.88.98.255",
        "192.88.100.0",
        "192.167.255.255",
        "192.169.0.0",
        "198.17.255.255",
        "198.20.0.0",
        "198.51.99.255",
        "198.51.101.0",
        "203.0.112.255",
        "203.0.114.0",
        "223.255.255.255",
        "8.8.8.8",
        "1.1.1.1",
        "2606:4700::1111",
        "2001:4860:4860::8888",
        "2001:200::1",
        "3000::1",
        "2003::1",
        "2a00:1450::1",
        "3ffe::1",
        "::ffff:8.8.8.8",
    ];
    for text in public {
        assert!(!refused(ip(text), &[]), "{text}");
    }
    let not = [
        "0.0.0.0",
        "0.255.255.255",
        "10.0.0.0",
        "10.255.255.255",
        "100.64.0.0",
        "100.127.255.255",
        "127.0.0.1",
        "127.255.255.255",
        "169.254.0.0",
        "169.254.169.254",
        "169.254.255.255",
        "172.16.0.0",
        "172.31.255.255",
        "192.0.0.0",
        "192.0.0.255",
        "192.0.2.0",
        "192.0.2.255",
        "192.88.99.0",
        "192.88.99.255",
        "192.168.0.0",
        "192.168.255.255",
        "198.18.0.0",
        "198.19.255.255",
        "198.51.100.0",
        "198.51.100.255",
        "203.0.113.0",
        "203.0.113.255",
        "224.0.0.0",
        "239.255.255.255",
        "240.0.0.0",
        "255.255.255.255",
        "::",
        "::1",
        "::2",
        "fe80::1",
        "febf::1",
        "fc00::1",
        "fdff::1",
        "fec0::1",
        "ff02::1",
        "2001::1",
        "2001:1ff:ffff::1",
        "2001:db8::1",
        "2002::1",
        "2002:808:808::1",
        "3fff::1",
        "3fff:fff:ffff::1",
        "4000::1",
        "1000::1",
        "64:ff9b:1::1",
        "100::1",
        "100:0:0:1::1",
        "5f00::1",
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ];
    for text in not {
        assert!(refused(ip(text), &[]), "{text}");
    }
    // The address of the proxy itself: a listener at the port that is sent to.
    let own = [
        "8.8.4.4:443".parse().unwrap(),
        "[2606:4700::1]:443".parse().unwrap(),
    ];
    assert!(refused(ip("8.8.4.4"), &own));
    assert!(refused(ip("::ffff:8.8.4.4"), &own));
    assert!(refused(ip("2606:4700::1"), &own));
    assert!(!refused(ip("8.8.4.5"), &own));
    // Another port is another service; an unspecified address says nothing of the addresses of the host.
    assert!(!refused(ip("8.8.4.4"), &["8.8.4.4:8443".parse().unwrap()]));
    assert!(!refused(ip("8.8.4.4"), &["0.0.0.0:443".parse().unwrap()]));
}

static ONCE: AtomicUsize = AtomicUsize::new(0);

fn two_public(_: &str) -> io::Result<Vec<SocketAddr>> {
    ONCE.fetch_add(1, Ordering::SeqCst);
    Ok(vec![
        "8.8.8.8:443".parse().unwrap(),
        "[2606:4700::1111]:443".parse().unwrap(),
    ])
}

#[test]
fn a_name_is_looked_up_once_and_the_first_address_is_the_one_that_is_connected_to() {
    let endpoint = parsed("https://hooks.example.com/x");
    let lookup = Lookup::new(two_public);
    let address = runtime().block_on(endpoint.address(&lookup, &[], later()));
    assert_eq!(address, Ok("8.8.8.8:443".parse().unwrap()));
    assert_eq!(ONCE.load(Ordering::SeqCst), 1);
    // An address that is written is not looked up.
    let literal = parsed("https://8.8.4.4/x");
    let address = runtime().block_on(literal.address(&lookup, &[], later()));
    assert_eq!(address, Ok("8.8.4.4:443".parse().unwrap()));
    assert_eq!(ONCE.load(Ordering::SeqCst), 1);
    let refused = runtime().block_on(parsed("https://10.0.0.1/x").address(&lookup, &[], later()));
    assert_eq!(refused, Err(Fault::Address));
    assert_eq!(ONCE.load(Ordering::SeqCst), 1);
}

fn mixed(_: &str) -> io::Result<Vec<SocketAddr>> {
    Ok(vec![
        "8.8.8.8:443".parse().unwrap(),
        "[::ffff:10.0.0.1]:443".parse().unwrap(),
    ])
}

fn crowded(name: &str) -> io::Result<Vec<SocketAddr>> {
    let n: usize = name
        .split('.')
        .next()
        .unwrap()
        .trim_start_matches('n')
        .parse()
        .unwrap();
    Ok((1..=n)
        .map(|i| SocketAddr::new(ip(&format!("8.8.{}.{}", i / 256, i % 256)), 443))
        .collect())
}

fn nothing(_: &str) -> io::Result<Vec<SocketAddr>> {
    Ok(Vec::new())
}

fn failing(_: &str) -> io::Result<Vec<SocketAddr>> {
    Err(io::Error::other("no such host"))
}

fn zoned(_: &str) -> io::Result<Vec<SocketAddr>> {
    let zoned = SocketAddrV6::new("fe80::1".parse::<Ipv6Addr>().unwrap(), 443, 0, 2);
    Ok(vec![SocketAddr::V6(zoned)])
}

#[test]
fn one_address_that_is_not_sent_to_ends_the_attempt_before_any_connection() {
    let at = |resolve: Resolve, url: &str| {
        runtime().block_on(parsed(url).address(&Lookup::new(resolve), &[], later()))
    };
    assert_eq!(at(mixed, "https://a.example.com/"), Err(Fault::Address));
    assert_eq!(at(zoned, "https://a.example.com/"), Err(Fault::Address));
    // A name has at most 16 addresses: the 16th is taken and the 17th is too many.
    assert_eq!(
        at(crowded, "https://n16.example.com/"),
        Ok("8.8.0.1:443".parse().unwrap())
    );
    assert_eq!(at(crowded, "https://n17.example.com/"), Err(Fault::Address));
    assert_eq!(
        at(crowded, "https://n300.example.com/"),
        Err(Fault::Address)
    );
    assert_eq!(at(nothing, "https://a.example.com/"), Err(Fault::Dns));
    assert_eq!(at(failing, "https://a.example.com/"), Err(Fault::Dns));
}

static RELEASE: AtomicBool = AtomicBool::new(false);
static SLOW_CALLS: AtomicUsize = AtomicUsize::new(0);

/// Lets the lookup of the test go when it is dropped, whatever ends the test, so that a failed test ends.
struct Release;

impl Drop for Release {
    fn drop(&mut self) {
        RELEASE.store(true, Ordering::SeqCst);
    }
}

fn slow(_: &str) -> io::Result<Vec<SocketAddr>> {
    SLOW_CALLS.fetch_add(1, Ordering::SeqCst);
    // The wait has a limit of its own, so that no failure of the test leaves a thread that waits for ever.
    let begun = std::time::Instant::now();
    while !RELEASE.load(Ordering::SeqCst) && begun.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(vec!["8.8.8.8:443".parse().unwrap()])
}

#[test]
fn the_slot_of_the_lookup_stays_taken_while_the_system_looks_and_a_late_answer_is_not_used() {
    // The runtime comes first, so that it goes last: the guard lets the thread of the lookup go before the runtime
    // waits for it, also when an assertion below fails.
    let runtime = runtime();
    let _release = Release;
    let endpoint = parsed("https://slow.example.com/x");
    let lookup = Lookup::new(slow);
    runtime.block_on(async {
        // The system does not answer: the attempt is over at its time, and the lookup goes on in its thread.
        let end = Instant::now() + Duration::from_millis(50);
        assert_eq!(
            endpoint.address(&lookup, &[], end).await,
            Err(Fault::Timeout)
        );
        // The next attempt finds the slot taken and is over at once, without another call.
        let before = Instant::now();
        assert_eq!(
            endpoint.address(&lookup, &[], later()).await,
            Err(Fault::Dns)
        );
        assert!(before.elapsed() < Duration::from_secs(5));
        assert_eq!(SLOW_CALLS.load(Ordering::SeqCst), 1);
        // The system answers late: the answer is dropped, and the attempt after it looks up again.
        RELEASE.store(true, Ordering::SeqCst);
        let mut taken = false;
        for _ in 0..200 {
            if lookup.slot.available_permits() == 1 {
                taken = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(taken, "the slot is given back when the system has answered");
        assert_eq!(
            endpoint.address(&lookup, &[], later()).await,
            Ok("8.8.8.8:443".parse().unwrap())
        );
        assert_eq!(SLOW_CALLS.load(Ordering::SeqCst), 2);
    });
}
