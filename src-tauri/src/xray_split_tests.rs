//! Regression tests shared with the Android config generator.
use super::*;

// Loopback-only integration check against the bundled core. No TUN, root,
// provider credentials or external network is involved.
#[test]
fn bundled_core_routes_site_patterns_with_real_http_sniffing() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use std::time::{Duration, Instant};

    let binary = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("cores/xray");
    if !binary.is_file() {
        eprintln!(
            "skipping bundled-core routing test: {} not installed",
            binary.display()
        );
        return;
    }
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = http.local_addr().unwrap().port();
    http.set_nonblocking(true).unwrap();
    let stopping = Arc::new(AtomicBool::new(false));
    struct Server(Arc<AtomicBool>);
    impl Drop for Server {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let server = Server(stopping.clone());
    let worker = std::thread::spawn(move || {
        while !stopping.load(Ordering::Relaxed) {
            if let Ok((mut stream, _)) = http.accept() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut request = [0; 4096];
                let _ = stream.read(&mut request);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    });
    let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserved.local_addr().unwrap().port();
    let rules = split_test_rules(&SplitInput {
        sites_mode: "general".into(),
        sites: vec![
            "example.com".into(),
            "=exact.example.net".into(),
            ".ru".into(),
        ],
        ..Default::default()
    });
    let cfg = json!({
        "log": {"loglevel": "error"},
        "inbounds": [{"tag": "tun-in", "listen": "127.0.0.1", "port": port,
            "protocol": "socks", "settings": {"auth": "noauth"}, "sniffing": split_test_sniffing()}],
        "outbounds": [{"tag": "proxy", "protocol": "blackhole"},
            {"tag": "direct", "protocol": "freedom"}, {"tag": "dns-out", "protocol": "dns"}],
        "routing": {"rules": rules}
    });
    let path = std::env::temp_dir().join(format!(
        "varmlen-site-routing-{}-{port}.json",
        std::process::id()
    ));
    std::fs::write(&path, cfg.to_string()).unwrap();
    struct Core(std::process::Child, std::path::PathBuf);
    impl Drop for Core {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let _ = std::fs::remove_file(&self.1);
        }
    }
    drop(reserved);
    let mut core = Core(
        std::process::Command::new(binary)
            .args(["run", "-c"])
            .arg(&path)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap(),
        path,
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).is_ok() {
            break;
        }
        assert!(
            core.0.try_wait().unwrap().is_none(),
            "Xray exited before listening"
        );
        assert!(Instant::now() < deadline, "Xray did not start listening");
        std::thread::sleep(Duration::from_millis(10));
    }
    for (host, direct) in [
        ("example.com", true),
        ("www.example.com", true),
        ("exact.example.net", true),
        ("site.ru", true),
        ("notexample.com", false),
        ("sub.exact.example.net", false),
    ] {
        let mut stream = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.write_all(&[5, 1, 0]).unwrap();
        let mut hello = [0; 2];
        stream.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 0]);
        let [hi, lo] = http_port.to_be_bytes();
        stream
            .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo])
            .unwrap();
        let mut reply = [0; 10];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(reply[1], 0);
        write!(
            stream,
            "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response);
        assert_eq!(
            response.contains("200 OK"),
            direct,
            "host={host}, response={response:?}"
        );
    }
    drop(core);
    drop(server);
    worker.join().unwrap();
}

#[test]
fn site_patterns_match_the_ui_notation() {
    for (pattern, expected) in [
        ("example.com", "domain:example.com"),
        ("=example.com", "full:example.com"),
        (".ru", "domain:ru"),
        ("*.example.com", "domain:example.com"),
        (".example.com", "domain:example.com"),
        (" example.com ", "domain:example.com"),
    ] {
        assert_eq!(site_domain_rule(pattern), expected);
    }
}

#[test]
fn website_exceptions_precede_included_applications() {
    let rules = split_test_rules(&SplitInput {
        apps_mode: "selective".into(),
        sites_mode: "general".into(),
        apps: vec!["firefox".into()],
        sites: vec![
            "example.com".into(),
            "=exact.example.net".into(),
            ".ru".into(),
        ],
    });
    let site = rules
        .iter()
        .position(|r| r.get("domain").is_some())
        .unwrap();
    let app = rules
        .iter()
        .position(|r| r.get("process").is_some())
        .unwrap();
    assert!(
        site < app,
        "an included browser must not swallow website exceptions"
    );
    assert_eq!(rules[site]["outboundTag"], "direct");
    assert_eq!(
        rules[site]["domain"],
        json!(["domain:example.com", "full:exact.example.net", "domain:ru"])
    );
    assert_eq!(rules[app]["outboundTag"], "proxy");
    assert_eq!(rules.last().unwrap()["outboundTag"], "direct");
    // DNS interception must still come first, even for an excluded website.
    assert_eq!(rules[0]["outboundTag"], "dns-out");
}

#[test]
fn application_exceptions_precede_included_websites() {
    let rules = split_test_rules(&SplitInput {
        apps_mode: "general".into(),
        sites_mode: "selective".into(),
        apps: vec!["steam".into()],
        sites: vec!["example.com".into()],
    });
    let app = rules
        .iter()
        .position(|r| r.get("process").is_some())
        .unwrap();
    let site = rules
        .iter()
        .position(|r| r.get("domain").is_some())
        .unwrap();
    assert!(
        app < site,
        "a website inclusion must not swallow an app exception"
    );
    assert_eq!(rules[app]["outboundTag"], "direct");
    assert_eq!(rules[site]["outboundTag"], "proxy");
    assert_eq!(rules.last().unwrap()["outboundTag"], "direct");
}

#[test]
fn default_route_respects_both_independent_modes() {
    for apps in ["general", "selective"] {
        for sites in ["general", "selective"] {
            let rules = split_test_rules(&SplitInput {
                apps_mode: apps.into(),
                sites_mode: sites.into(),
                ..Default::default()
            });
            let expected = if apps == "general" && sites == "general" {
                "proxy"
            } else {
                "direct"
            };
            assert_eq!(
                rules.last().unwrap()["outboundTag"],
                expected,
                "apps={apps}, sites={sites}"
            );
        }
    }
}
