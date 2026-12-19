use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

use serde_json::{Value, json};

use super::*;
use crate::admin::file_store::tests::scratch;
use crate::config::{self, tests::BASE};
use crate::forward::tls::tests::Pki;

/// A word of the URL that no sentence may hold.
const SECRET: &str = "secret-path-of-the-list";

/// The files of one fetch in a directory of the test, and the main file that names them.
struct Rig {
    dir: crate::admin::file_store::tests::TestDir,
    pki: Pki,
}

impl Rig {
    fn new(url: &str) -> Rig {
        let rig = Rig {
            dir: scratch(),
            pki: Pki::new(),
        };
        rig.private("url", format!("{url}\n").as_bytes());
        fs::copy(rig.pki.ca(), rig.path("roots.pem")).unwrap();
        rig.config();
        rig
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// A file of the mode 0600 with these bytes, in place of one that is there.
    fn private(&self, name: &str, bytes: &[u8]) {
        let path = self.path(name);
        let _ = fs::remove_file(&path);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn config(&self) {
        let mut value: Value = serde_json::from_str(BASE).unwrap();
        value["reputation_store"] = json!({
            "dir": "/var/lib/tukuyomi-reputation",
            "feed": {"url_file": self.path("url"), "ca_file": self.path("roots.pem")},
        });
        fs::write(self.path("config.json"), value.to_string()).unwrap();
    }

    /// What the fetch says, as the sentence of its refusal.
    fn fetch(&self) -> String {
        let main = config::load_main(&self.path("config.json")).unwrap();
        let feed = main
            .reputation_store
            .as_ref()
            .unwrap()
            .feed
            .as_ref()
            .unwrap();
        let refused = fetch(&main, feed, 1000).expect_err("a refusal");
        let sentence = refused.to_string();
        // Nothing of the URL, whichever way the refusal is shown.
        for shown in [sentence.clone(), format!("{refused:?}")] {
            assert!(
                !shown.contains(SECRET) && !shown.contains("localhost"),
                "{shown}"
            );
        }
        sentence
    }
}

#[test]
fn a_file_that_cannot_be_used_and_a_url_that_is_not_one_are_a_sentence_that_says_which_and_nothing_of_it()
 {
    let rig = Rig::new(&format!("http://lists.example/{SECRET}"));
    // Plain HTTP is not a URL that is sent to; the file of the URL is looked at before the file of authorities.
    assert_eq!(rig.fetch(), "the reputation URL is invalid");
    rig.private("roots.pem", b"not a certificate\n");
    assert_eq!(rig.fetch(), "the reputation URL is invalid");
    for url in [
        // A user, a port, an address that is not sent to (the loopback address), and nothing after the scheme.
        format!("https://user@lists.example/{SECRET}"),
        format!("https://lists.example:8443/{SECRET}"),
        format!("https://127.0.0.1/{SECRET}"),
        format!("https://[::1]/{SECRET}"),
        "https://".to_owned(),
    ] {
        rig.private("url", format!("{url}\n").as_bytes());
        assert_eq!(rig.fetch(), "the reputation URL is invalid", "{url}");
    }
    // A URL that is good, and authorities that are not: junk, and none.
    rig.private(
        "url",
        format!("https://lists.example/{SECRET}\n").as_bytes(),
    );
    assert_eq!(rig.fetch(), "the reputation ca_file cannot be used");
    fs::remove_file(rig.path("roots.pem")).unwrap();
    assert_eq!(rig.fetch(), "the reputation ca_file cannot be used");
    // The file of the URL: open to others, empty, longer than a URL may be (the length itself is tried in `files`), and
    // missing.
    fs::copy(rig.pki.ca(), rig.path("roots.pem")).unwrap();
    for bytes in [
        Some((format!("https://lists.example/{SECRET}\n"), 0o644)),
        Some((String::new(), 0o600)),
        Some((
            format!("https://lists.example/{}\n", "a".repeat(2048)),
            0o600,
        )),
        None,
    ] {
        match bytes {
            Some((text, mode)) => {
                rig.private("url", text.as_bytes());
                fs::set_permissions(rig.path("url"), fs::Permissions::from_mode(mode)).unwrap();
            }
            None => fs::remove_file(rig.path("url")).unwrap(),
        }
        assert_eq!(rig.fetch(), "the reputation url_file cannot be used");
    }
}

#[test]
fn a_name_that_leads_to_an_address_that_is_not_sent_to_ends_by_the_kind_address_and_a_fault_is_said_by_its_kind()
 {
    // `localhost` is the loopback address, which is not sent to: no connection is made.
    let rig = Rig::new(&format!("https://localhost/{SECRET}"));
    assert_eq!(rig.fetch(), "the fetch failed: address");
    for (fault, said) in [
        (Fault::Http(403), "the fetch failed: http 403"),
        (Fault::Timeout, "the fetch failed: timeout"),
        (Fault::InvalidResponse, "the fetch failed: invalid_response"),
        (Fault::Dns, "the fetch failed: dns"),
        (Fault::Tls, "the fetch failed: tls"),
    ] {
        assert_eq!(Refused(Cause::Fault(fault)).to_string(), said);
    }
}
