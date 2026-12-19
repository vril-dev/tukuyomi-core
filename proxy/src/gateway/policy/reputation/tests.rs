use super::store::Chosen;
use super::*;
use crate::rules::bundle::sha256;

/// The list in use `text`, whose store (`/nonexistent`, never looked at) has the networks `exempt` for exceptions and
/// the age `max_age`, checked at `checked`.
pub(crate) fn reputation_of(
    text: &str,
    exempt: &[&str],
    max_age: Duration,
    checked: SystemTime,
) -> Reputation {
    let (table, counts) = Table::parse(text.as_bytes()).unwrap();
    let settings = ReputationStore {
        dir: PathBuf::from("/nonexistent"),
        max_age,
        exempt_cidrs: exempt.iter().map(|net| Cidr::parse(net).unwrap()).collect(),
        feed: None,
    };
    Reputation::new(
        &settings,
        Selection::Chosen(Chosen {
            sha256: sha256(text.as_bytes()),
            checked,
            table,
            counts,
        }),
    )
}

fn blocks(reputation: &Reputation, ip: &str) -> bool {
    reputation.blocks(ip.parse().unwrap())
}

#[test]
fn an_address_in_the_list_is_turned_away_unless_it_is_an_exception_or_not_reachable_from_the_internet()
 {
    let list = "20.0.0.0/8\n2001:db8::/32\n10.0.0.0/8\n2600::/16\n198.51.100.0/24\n";
    let reputation = reputation_of(
        list,
        &["20.1.0.0/16", "2600:1::/32"],
        DAY,
        SystemTime::now(),
    );
    assert!(blocks(&reputation, "20.2.3.4"));
    assert!(blocks(&reputation, "2600:2::1"));
    assert!(!blocks(&reputation, "21.0.0.1"));
    // An exception is let through though the list has it; the network next to it is not.
    assert!(!blocks(&reputation, "20.1.2.3"));
    assert!(!blocks(&reputation, "2600:1::1"));
    assert!(blocks(&reputation, "20.0.2.3"));
    // The exception is for IPv4 in either form; an address of a range that is not reachable is never turned away.
    assert!(!blocks(&reputation, "::ffff:20.1.2.3"));
    assert!(blocks(&reputation, "::ffff:20.2.3.4"));
    assert!(!blocks(&reputation, "10.1.1.1"));
    assert!(!blocks(&reputation, "2001:db8::1"));
    assert!(!blocks(&reputation, "198.51.100.1"));
    // No list in use turns nobody away.
    let none = Reputation::new(
        &ReputationStore {
            dir: PathBuf::from("/nonexistent"),
            max_age: DAY,
            exempt_cidrs: Vec::new(),
            feed: None,
        },
        Selection::Unchosen,
    );
    assert!(!blocks(&none, "20.2.3.4"));
    assert_eq!(none.applied_standing(SystemTime::now()).0, None);
    assert_eq!(
        none.standing(SystemTime::now()),
        Standing {
            loaded: false,
            age: None,
            stale: None,
            reload_errors: 0
        }
    );
}

const DAY: Duration = Duration::from_secs(86_400);

#[test]
fn the_age_of_the_list_is_told_from_its_check_and_is_old_from_the_limit_on_and_unknown_before_the_check()
 {
    let checked = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let limit = Duration::from_secs(60);
    let reputation = reputation_of("20.0.0.0/8\n", &[], limit, checked);
    let at = |after: Duration| reputation.standing(checked + after);
    let new = at(Duration::from_millis(59_999));
    assert_eq!(
        (new.loaded, new.age, new.stale),
        (true, Some(Duration::from_millis(59_999)), Some(false))
    );
    assert_eq!(at(limit).stale, Some(true));
    assert_eq!(at(Duration::ZERO).age, Some(Duration::ZERO));
    // A clock that is before the check tells no age, and no list is old by it; the list is still used.
    let before = reputation.standing(checked - Duration::from_secs(1));
    assert_eq!(
        (before.loaded, before.age, before.stale),
        (true, None, None)
    );
    assert!(blocks(&reputation, "20.1.1.1"));
}

#[test]
fn a_list_that_replaces_the_one_in_use_is_seen_whole_and_a_check_of_another_list_changes_nothing() {
    let checked = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let reputation = reputation_of("20.0.0.0/8\n", &[], DAY, checked);
    let first = sha256(b"20.0.0.0/8\n");
    let (table, _) = Table::parse(b"21.0.0.0/8\n").unwrap();
    let later = checked + Duration::from_secs(10);
    reputation.replace(sha256(b"21.0.0.0/8\n"), table, later);
    assert!(!blocks(&reputation, "20.1.1.1") && blocks(&reputation, "21.1.1.1"));
    assert_eq!(reputation.standing(later).age, Some(Duration::ZERO));
    // The record of the old list says nothing of the one in use.
    reputation.confirm(first, later + Duration::from_secs(100));
    assert_eq!(reputation.standing(later).age, Some(Duration::ZERO));
    reputation.confirm(sha256(b"21.0.0.0/8\n"), later + Duration::from_secs(100));
    assert_eq!(reputation.standing(later).age, None);
}

#[test]
fn the_digest_of_the_list_in_use_is_read_with_its_standing_and_follows_the_list_that_replaces_it() {
    let checked = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let limit = Duration::from_secs(60);
    let reputation = reputation_of("20.0.0.0/8\n", &[], limit, checked);
    // The age is told at the time asked for, as `standing` tells it, and is old from the limit on.
    let just_before = checked + limit - Duration::from_millis(1);
    let (sha256_in_use, standing) = reputation.applied_standing(just_before);
    assert_eq!(sha256_in_use, Some(sha256(b"20.0.0.0/8\n")));
    assert_eq!(standing, reputation.standing(just_before));
    assert_eq!(standing.stale, Some(false));
    assert_eq!(
        reputation.applied_standing(checked + limit).1.stale,
        Some(true)
    );
    // A list that replaces it is the digest at once, and the age is that of the new one.
    let (table, _) = Table::parse(b"21.0.0.0/8\n").unwrap();
    let later = checked + Duration::from_secs(1_000);
    reputation.replace(sha256(b"21.0.0.0/8\n"), table, later);
    let (digest, standing) = reputation.applied_standing(later);
    assert_eq!(digest, Some(sha256(b"21.0.0.0/8\n")));
    assert_eq!(standing.age, Some(Duration::ZERO));
}
