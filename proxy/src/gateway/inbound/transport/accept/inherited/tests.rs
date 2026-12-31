use super::*;

fn socket(address: &str) -> (SocketAddr, TcpListener) {
    let listener = TcpListener::bind(address).unwrap();
    (listener.local_addr().unwrap(), listener)
}

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

#[test]
fn each_listener_gets_the_socket_of_its_address_in_the_order_of_the_listeners() {
    let (a, first) = socket("127.0.0.1:0");
    let (b, second) = socket("[::1]:0");
    let matched = match_listeners(&[b, a], vec![(a, first), (b, second)]).unwrap();
    assert_eq!(
        matched
            .iter()
            .map(|(address, _)| *address)
            .collect::<Vec<_>>(),
        vec![b, a]
    );
    assert_eq!(matched[0].1.local_addr().unwrap(), b);
}

#[test]
fn a_socket_without_a_listener_a_listener_without_a_socket_and_one_address_twice_are_refused() {
    let (a, first) = socket("127.0.0.1:0");
    let (b, second) = socket("[::1]:0");
    let a_alone = || vec![(a, first.try_clone().unwrap())];
    assert_eq!(
        match_listeners(&[a], vec![(a, first.try_clone().unwrap()), (b, second)]).map(drop),
        Err(Mismatch::Unknown(b))
    );
    assert_eq!(
        match_listeners(&[a, b], a_alone()).map(drop),
        Err(Mismatch::Missing(b))
    );
    assert_eq!(
        match_listeners(&[a], vec![(a, first.try_clone().unwrap()), (a, first)]).map(drop),
        Err(Mismatch::Twice(a))
    );
}

#[test]
fn a_wider_socket_or_another_spelling_of_the_address_does_not_match() {
    let (a, socket) = socket("127.0.0.1:0");
    let port = a.port();
    let wider = addr(&format!("0.0.0.0:{port}"));
    let mapped = addr(&format!("[::ffff:127.0.0.1]:{port}"));
    assert_eq!(
        match_listeners(&[wider], vec![(a, socket.try_clone().unwrap())]).map(drop),
        Err(Mismatch::Unknown(a))
    );
    assert_eq!(
        match_listeners(&[mapped], vec![(a, socket)]).map(drop),
        Err(Mismatch::Unknown(a))
    );
}

#[test]
fn the_scope_of_an_ipv6_address_is_not_compared() {
    let (local, socket) = socket("[::1]:0");
    let mut scoped = match local {
        SocketAddr::V6(v6) => v6,
        SocketAddr::V4(_) => unreachable!(),
    };
    scoped.set_scope_id(2);
    assert!(match_listeners(&[local], vec![(SocketAddr::V6(scoped), socket)]).is_ok());
}
