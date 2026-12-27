use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

pub const LOCAL_DNS_IP: [u8; 4] = [192, 0, 2, 1];
pub const SIMULATION_BODY: &str =
    "vaulte test answer: local simulation, not the real destination\n";
pub const SIMULATION_LIMITS: &str = "This local answer cannot simulate the real certificate, status, body, availability, or side effects of the destination.";

pub struct TestCa {
    issuer_params: CertificateParams,
    issuer_key: KeyPair,
    cert_pem: String,
}

impl TestCa {
    pub fn generate() -> Result<Self, String> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::CrlSign,
        ];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "vaulte test CA");
        params.distinguished_name = dn;
        let issuer_key = KeyPair::generate().map_err(|err| err.to_string())?;
        let cert = params
            .self_signed(&issuer_key)
            .map_err(|err| err.to_string())?;
        Ok(Self {
            issuer_params: params,
            issuer_key,
            cert_pem: cert.pem(),
        })
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>, String> {
        let mut params =
            CertificateParams::new(vec![host.to_string()]).map_err(|err| err.to_string())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        params.distinguished_name = dn;
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        let key = KeyPair::generate().map_err(|err| err.to_string())?;
        let issuer = Issuer::new(self.issuer_params.clone(), &self.issuer_key);
        let cert = params
            .signed_by(&key, &issuer)
            .map_err(|err| err.to_string())?;
        let certs = vec![CertificateDer::from(cert.der().to_vec())];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .map_err(|err| err.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key_der)
        .map_err(|err| err.to_string())?;
        Ok(Arc::new(config))
    }
}

pub async fn answer_http(client: &mut TcpStream) -> std::io::Result<()> {
    write_local_response(client).await
}

pub async fn answer_https(client: TcpStream, ca: &TestCa, host: &str) -> std::io::Result<()> {
    let mut client = client;
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    let config = ca
        .server_config(host)
        .map_err(std::io::Error::other)?;
    let acceptor = TlsAcceptor::from(config);
    let mut tls = acceptor.accept(client).await?;
    let mut buf = vec![0u8; 8192];
    let mut filled = 0;
    loop {
        let n = tls.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
        if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") || filled == buf.len() {
            break;
        }
    }
    write_local_response(&mut tls).await
}

async fn write_local_response<S>(stream: &mut S) -> std::io::Result<()>
where
    S: AsyncWriteExt + Unpin,
{
    let body = format!("{SIMULATION_BODY}{SIMULATION_LIMITS}\n");
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\nX-Vaulte-Test: local-simulation\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await
}
