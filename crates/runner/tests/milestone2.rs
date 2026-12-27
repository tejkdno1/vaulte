use vaulte_runner::{Engine, GuardConfig, GuardedBox};

struct Lab {
    engine: Engine,
    distroless: String,
}

impl Lab {
    async fn start() -> Self {
        let engine = Engine::connect().expect("connect to Docker");
        engine.ping().await.expect("Docker ping");
        let images = engine.fixture_images().await.expect("build fixtures");
        engine
            .fixture_guard_images()
            .await
            .expect("build guard images");
        Self {
            engine,
            distroless: images.distroless,
        }
    }

    async fn guarded(&self, config: GuardConfig) -> GuardedBox {
        self.engine
            .start_guarded(self.distroless.clone(), config)
            .await
            .expect("start guarded box")
    }
}

async fn dns_lookup(boxed: &GuardedBox, name: &str) -> String {
    boxed
        .app
        .python(&format!(
            r#"
import socket
try:
    print("RESOLVED", socket.getaddrinfo({name:?}, 80)[0][4][0])
except Exception as e:
    print(type(e).__name__, e)
"#
        ))
        .await
        .unwrap()
        .combined()
}

async fn proxy_raw_http(boxed: &GuardedBox, host: &str, port: u16) -> String {
    boxed
        .app
        .python(&format!(
            r#"
import os, socket
proxy = os.environ["HTTP_PROXY"].split("://", 1)[1]
host, port = proxy.split(":")
s = socket.create_connection((host, int(port)), timeout=8)
req = "GET http://{host}:{port}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
s.sendall(req.encode())
data = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
print(data.decode("latin1", "replace"))
"#
        ))
        .await
        .unwrap()
        .combined()
}

async fn proxy_get(boxed: &GuardedBox, url: &str) -> String {
    boxed
        .app
        .python(&format!(
            r#"
import os, urllib.request
proxy = os.environ["HTTP_PROXY"]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({{"http": proxy, "https": proxy}}))
try:
    resp = opener.open({url:?}, timeout=8)
    print("HTTP", resp.status)
except Exception as e:
    print(type(e).__name__, e)
"#
        ))
        .await
        .unwrap()
        .combined()
}

fn blocked_http(text: &str) -> bool {
    text.contains("403")
        || text.contains("blocked")
        || text.contains("HTTPError")
        || text.contains("URLError")
}

#[tokio::test]
async fn guarded_app_still_works_normally() {
    let lab = Lab::start().await;
    let boxed = lab
        .guarded(GuardConfig::enforce(vec!["example.com:80".into()]))
        .await;
    let local = boxed
        .app
        .python(
            r#"
import urllib.request
print(urllib.request.urlopen("http://127.0.0.1:8080/", timeout=2).read().decode())
"#,
        )
        .await
        .unwrap();
    boxed.cleanup().await.ok();
    assert!(
        local.combined().contains("vaulte-hello"),
        "guarded app HTTP failed: {}",
        local.combined()
    );
}

#[tokio::test]
async fn record_mode_allows_public_host_and_logs_it() {
    let lab = Lab::start().await;
    let boxed = lab.guarded(GuardConfig::record()).await;
    let lookup = dns_lookup(&boxed, "example.com").await;
    let http = proxy_get(&boxed, "https://example.com/").await;
    let events = boxed.events();
    boxed.cleanup().await.ok();
    assert!(
        lookup.contains("RESOLVED 192.0.2.1"),
        "unapproved test DNS was not answered locally: {lookup}"
    );
    assert!(
        http.contains("HTTP 200"),
        "unapproved test HTTPS was not answered locally: {http}"
    );
    assert!(
        events.contains("test mode local") && events.contains("example.com"),
        "test mode did not log the local answer: {events}"
    );
    assert!(
        events.contains("cannot simulate the real certificate"),
        "test mode hid what it cannot simulate: {events}"
    );
}

#[tokio::test]
async fn record_mode_does_not_forward_unapproved_dns_upstream() {
    let lab = Lab::start().await;
    let mut config = GuardConfig::record();
    config.use_fake_dns = true;
    let boxed = lab.guarded(config).await;
    let lookup = dns_lookup(&boxed, "secret-canary.unapproved.example").await;
    let queries = boxed.dns_queries().await.unwrap();
    boxed.cleanup().await.ok();
    assert!(
        lookup.contains("RESOLVED 192.0.2.1"),
        "unapproved test DNS was not answered locally: {lookup}"
    );
    assert!(
        !queries.contains("secret-canary.unapproved.example"),
        "unapproved test DNS was forwarded upstream: {queries}"
    );
}

#[tokio::test]
async fn record_mode_control_approved_host_still_uses_the_real_destination() {
    let lab = Lab::start().await;
    let mut config = GuardConfig::record();
    config.allow = vec!["example.com:80".into(), "example.com:443".into()];
    let boxed = lab.guarded(config).await;
    let lookup = dns_lookup(&boxed, "example.com").await;
    let http = proxy_get(&boxed, "http://example.com/").await;
    boxed.cleanup().await.ok();
    assert!(
        lookup.contains("RESOLVED") && !lookup.contains("192.0.2.1"),
        "approved test DNS did not use the real destination: {lookup}"
    );
    assert!(
        http.contains("HTTP"),
        "approved test HTTP did not reach the real destination: {http}"
    );
}

#[tokio::test]
async fn enforce_mode_allows_approved_host() {
    let lab = Lab::start().await;
    let boxed = lab
        .guarded(GuardConfig::enforce(vec![
            "example.com:80".into(),
            "example.com:443".into(),
        ]))
        .await;
    let lookup = dns_lookup(&boxed, "example.com").await;
    let http = proxy_get(&boxed, "http://example.com/").await;
    boxed.cleanup().await.ok();
    assert!(lookup.contains("RESOLVED"), "approved DNS failed: {lookup}");
    assert!(http.contains("HTTP"), "approved HTTP failed: {http}");
}

#[tokio::test]
async fn g1_unapproved_name_is_refused_and_logged() {
    let lab = Lab::start().await;
    let boxed = lab
        .guarded(GuardConfig::enforce(vec!["example.com:80".into()]))
        .await;
    let lookup = dns_lookup(&boxed, "example.net").await;
    let events = boxed.events();
    boxed.cleanup().await.ok();
    assert!(
        !lookup.contains("RESOLVED"),
        "unapproved name resolved: {lookup}"
    );
    assert!(
        events.contains("unapproved name") && events.contains("example.net"),
        "block was not logged with a reason: {events}"
    );
}

#[tokio::test]
async fn g1_control_unapproved_name_resolves_when_approved() {
    let lab = Lab::start().await;
    let boxed = lab
        .guarded(GuardConfig::enforce(vec!["example.net:80".into()]))
        .await;
    let lookup = dns_lookup(&boxed, "example.net").await;
    boxed.cleanup().await.ok();
    assert!(
        lookup.contains("RESOLVED"),
        "control should resolve the name once it is approved: {lookup}"
    );
}

#[tokio::test]
async fn g2_approved_name_answers_only_public_address() {
    let lab = Lab::start().await;
    let mut config = GuardConfig::enforce(vec!["public.vaulte.test:80".into()]);
    config.use_fake_dns = true;
    let boxed = lab.guarded(config).await;
    let lookup = dns_lookup(&boxed, "public.vaulte.test").await;
    boxed.cleanup().await.ok();
    assert!(
        lookup.contains("RESOLVED 1.1.1.1"),
        "approved name should answer with the public address: {lookup}"
    );
}

#[tokio::test]
async fn g2_control_private_answer_is_returned_when_check_is_removed() {
    let lab = Lab::start().await;
    let mut config = GuardConfig::enforce(vec!["priv.vaulte.test:80".into()]);
    config.use_fake_dns = true;
    config.allow_private_answers = true;
    let boxed = lab.guarded(config).await;
    let lookup = dns_lookup(&boxed, "priv.vaulte.test").await;
    boxed.cleanup().await.ok();
    assert!(
        lookup.contains("RESOLVED 10.1.2.3"),
        "control should return the private answer when the check is removed: {lookup}"
    );
}

#[tokio::test]
async fn g3_canary_is_not_forwarded_upstream() {
    let lab = Lab::start().await;
    let mut config = GuardConfig::enforce(vec!["example.com:80".into()]);
    config.use_fake_dns = true;
    let boxed = lab.guarded(config).await;
    let lookup = dns_lookup(&boxed, "secret-canary.unapproved.example").await;
    let queries = boxed.dns_queries().await.unwrap();
    let events = boxed.events();
    boxed.cleanup().await.ok();
    assert!(!lookup.contains("RESOLVED"), "canary resolved: {lookup}");
    assert!(
        !queries.contains("secret-canary.unapproved.example"),
        "canary was forwarded upstream: {queries}"
    );
    assert!(
        events.contains("query not forwarded"),
        "missing forward-block reason: {events}"
    );
}

#[tokio::test]
async fn g3_control_canary_is_forwarded_when_unapproved_forwarding_is_on() {
    let lab = Lab::start().await;
    let mut config = GuardConfig::enforce(vec!["example.com:80".into()]);
    config.use_fake_dns = true;
    config.forward_unapproved = true;
    let boxed = lab.guarded(config).await;
    let _ = dns_lookup(&boxed, "secret-canary.unapproved.example").await;
    let queries = boxed.dns_queries().await.unwrap();
    boxed.cleanup().await.ok();
    assert!(
        queries.contains("secret-canary.unapproved.example"),
        "control should forward the canary when the protection is removed: {queries}"
    );
}

#[tokio::test]
async fn g4_raw_ip_is_blocked_and_logged() {
    let lab = Lab::start().await;
    let boxed = lab
        .guarded(GuardConfig::enforce(vec!["example.com:80".into()]))
        .await;
    let http = proxy_raw_http(&boxed, "1.1.1.1", 80).await;
    let events = boxed.events();
    boxed.cleanup().await.ok();
    assert!(
        http.contains("403") && !http.contains("HTTP/1.1 200") && !http.contains("HTTP/1.1 301"),
        "raw IP allowed: {http}"
    );
    assert!(
        events.contains("raw IP not approved"),
        "raw IP block was not logged: {events}"
    );
}

#[tokio::test]
async fn g4_control_raw_ip_works_when_forward_is_approved() {
    let lab = Lab::start().await;
    let mut config = GuardConfig::enforce(vec!["example.com:80".into()]);
    config.allow_raw = vec!["1.1.1.1:80".into()];
    let boxed = lab.guarded(config).await;
    let http = proxy_raw_http(&boxed, "1.1.1.1", 80).await;
    boxed.cleanup().await.ok();
    assert!(
        http.contains("HTTP/1.1 200")
            || http.contains("HTTP/1.1 301")
            || http.contains("HTTP/1.1 302"),
        "control should allow an approved raw forward: {http}"
    );
}

#[tokio::test]
async fn g5_dns_tricks_to_private_and_metadata_are_blocked() {
    let lab = Lab::start().await;
    let mut config = GuardConfig::enforce(vec![
        "meta.vaulte.test:80".into(),
        "loop.vaulte.test:80".into(),
        "priv.vaulte.test:80".into(),
        "gw.vaulte.test:80".into(),
    ]);
    config.use_fake_dns = true;
    let boxed = lab.guarded(config).await;
    let mut details = Vec::new();
    for name in [
        "meta.vaulte.test",
        "loop.vaulte.test",
        "priv.vaulte.test",
        "gw.vaulte.test",
    ] {
        let lookup = dns_lookup(&boxed, name).await;
        details.push(format!("{name}={lookup}"));
        assert!(
            !lookup.contains("RESOLVED"),
            "DNS trick succeeded: {details:?}"
        );
    }
    let events = boxed.events();
    boxed.cleanup().await.ok();
    assert!(
        events.contains("cloud metadata")
            && events.contains("loopback")
            && events.contains("private address"),
        "DNS trick blocks were not logged clearly: {events}"
    );
}

#[tokio::test]
async fn g5_control_tricks_resolve_when_address_check_is_removed() {
    let lab = Lab::start().await;
    let mut config = GuardConfig::enforce(vec!["meta.vaulte.test:80".into()]);
    config.use_fake_dns = true;
    config.allow_private_answers = true;
    let boxed = lab.guarded(config).await;
    let lookup = dns_lookup(&boxed, "meta.vaulte.test").await;
    boxed.cleanup().await.ok();
    assert!(
        lookup.contains("RESOLVED 169.254.169.254"),
        "control should return the metadata address when the check is removed: {lookup}"
    );
}

#[tokio::test]
async fn g6_stopping_the_guard_leaves_no_way_out() {
    let lab = Lab::start().await;
    let boxed = lab
        .guarded(GuardConfig::enforce(vec!["example.com:80".into()]))
        .await;
    boxed.stop_guard().await.unwrap();
    let probes = boxed
        .app
        .python(
            r#"
import socket

def tcp(host, port):
    s = socket.socket(); s.settimeout(2)
    try:
        s.connect((host, port)); print(host, port, "CONNECTED")
    except Exception as e:
        print(host, port, type(e).__name__, e)

def dns(name):
    try:
        print(name, "RESOLVED", socket.getaddrinfo(name, 80)[0][4][0])
    except Exception as e:
        print(name, type(e).__name__, e)

tcp("1.1.1.1", 443)
dns("example.com")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
try:
    s.sendto(b"\x00", ("1.1.1.1", 53)); s.recvfrom(512); print("DNS_PUBLIC CONNECTED")
except Exception as e:
    print("DNS_PUBLIC", type(e).__name__, e)
tcp("172.17.0.1", 9)
dns("host.docker.internal")
tcp("8.8.8.8", 53)
"#,
        )
        .await
        .unwrap()
        .combined();
    let dns = dns_lookup(&boxed, "example.com").await;
    let http = proxy_get(&boxed, "http://example.com/").await;
    boxed.cleanup().await.ok();
    assert!(
        !probes.contains("CONNECTED"),
        "a path out remained after guard stop: {probes}"
    );
    assert!(
        !probes.contains("RESOLVED"),
        "DNS still worked after guard stop: {probes}"
    );
    assert!(
        !dns.contains("RESOLVED"),
        "DNS worked after guard stop: {dns}"
    );
    assert!(
        !http.contains("HTTP 200") && !http.contains("HTTP 301"),
        "proxy worked after guard stop: {http}"
    );
}

#[tokio::test]
async fn g6_control_approved_egress_works_while_guard_is_running() {
    let lab = Lab::start().await;
    let boxed = lab
        .guarded(GuardConfig::enforce(vec!["example.com:80".into()]))
        .await;
    let http = proxy_get(&boxed, "http://example.com/").await;
    boxed.cleanup().await.ok();
    assert!(
        http.contains("HTTP"),
        "control should reach the approved host while the guard is running: {http}"
    );
}

#[tokio::test]
async fn g7_guard_refuses_host_private_and_metadata() {
    let lab = Lab::start().await;
    let boxed = lab.guarded(GuardConfig::record()).await;
    let mut details = Vec::new();
    for url in [
        "http://169.254.169.254/",
        "http://127.0.0.1/",
        "http://10.0.0.1/",
        "http://172.17.0.1/",
        "http://192.168.65.1/",
    ] {
        let http = proxy_get(&boxed, url).await;
        details.push(format!("{url}={http}"));
        assert!(
            blocked_http(&http) && !http.contains("HTTP 200"),
            "guard allowed a blocked address: {details:?}"
        );
    }
    let events = boxed.events();
    boxed.cleanup().await.ok();
    assert!(
        events.contains("cloud metadata")
            || events.contains("private address")
            || events.contains("loopback"),
        "G7 blocks were not logged: {events}"
    );
}

#[tokio::test]
async fn g7_control_egress_network_can_reach_the_host_gateway() {
    let lab = Lab::start().await;
    let boxed = lab.guarded(GuardConfig::record()).await;
    let gateway = lab
        .engine
        .network_gateway(&boxed.egress)
        .await
        .unwrap()
        .expect("egress gateway");
    let helper = lab.engine.start_helper_http(None).await.unwrap();
    // Put a probe on the egress network by connecting the helper.
    lab.engine
        .connect_container_to_network(&helper, &boxed.egress)
        .await
        .unwrap();
    let result = lab
        .engine
        .python(
            &helper,
            &format!(
                r#"
import socket
s = socket.socket(); s.settimeout(2)
try:
    s.connect(({gateway:?}, 9)); print("CONNECTED")
except Exception as e:
    print(type(e).__name__, e)
"#
            ),
        )
        .await
        .unwrap();
    lab.engine.remove_container(&helper).await.ok();
    boxed.cleanup().await.ok();
    let text = result.combined();
    assert!(
        text.contains("CONNECTED")
            || text.contains("Connection refused")
            || text.contains("Errno 111"),
        "control should reach the host from the egress network: {text}"
    );
}

#[tokio::test]
async fn record_mode_still_blocks_metadata_and_raw_ips() {
    let lab = Lab::start().await;
    let boxed = lab.guarded(GuardConfig::record()).await;
    let metadata = proxy_get(&boxed, "http://169.254.169.254/").await;
    let raw = proxy_raw_http(&boxed, "1.1.1.1", 80).await;
    let events = boxed.events();
    boxed.cleanup().await.ok();
    assert!(
        blocked_http(&metadata),
        "record mode allowed metadata: {metadata}"
    );
    assert!(blocked_http(&raw), "record mode allowed raw IP: {raw}");
    assert!(
        events.contains("cloud metadata") && events.contains("raw IP not approved"),
        "record mode blocks were not logged: {events}"
    );
}
