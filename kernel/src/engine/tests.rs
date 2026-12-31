use super::*;

#[test]
fn an_engine_is_read_by_its_lowercase_name_only_and_gives_that_name_back() {
    for engine in [Engine::Coraza, Engine::ModSecurity] {
        assert_eq!(Engine::parse(engine.name()), Some(engine));
    }
    for bad in [
        "",
        "Coraza",
        "MODSECURITY",
        "mod_security",
        "modsecurity ",
        " coraza",
        "coraza\0",
        "libmodsecurity",
    ] {
        assert_eq!(Engine::parse(bad), None, "{bad:?}");
    }
    assert_eq!(Engine::default(), Engine::Coraza);
}

#[test]
fn each_engine_has_the_pinned_build_of_its_inspector() {
    assert_eq!(
        Engine::Coraza.pinned(),
        &Build {
            toolchain: b"go1.27.2",
            version: b"v3.9.0",
            source: b"h1:sIWqjwdm2WIAOa/+dODN4NpbgFri6phjbVeVARfnStc=",
        }
    );
    assert_eq!(
        Engine::ModSecurity.pinned(),
        &Build {
            toolchain: b"rustc 1.94.1",
            version: b"v3.0.19",
            source: b"4e8f62b55980e8fc922750878105be7720a8f3286faafa57a2bf8c3f5a68dc81",
        }
    );
}
