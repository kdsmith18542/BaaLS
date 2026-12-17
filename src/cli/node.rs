use base64::Engine;
use clap::Subcommand;
use hmac::{Hmac, Mac};
use log::{error, info};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use sysinfo::{Pid, ProcessesToUpdate, System};
use tiny_http::{Header, Method, Response, Server, StatusCode};

#[cfg(feature = "rocks")]
use crate::rocksdb_storage::RocksDbStorage;
use crate::{
    config::{Config, NodeStatus, StorageBackend},
    Account, AnyStorage, BaaLSContractEngine, CustomSync, FeePolicy, Keystore, Ledger, NoopSync,
    PoAConsensus, PublicKey, RedbStorage, Runtime, SledStorage, Storage, SyncLayer, SyncWrapper,
    TlsConfig, Transaction,
};

use crate::cli::{parse_pubkey, text_or_json};

#[derive(Subcommand)]
pub enum NodeCommands {
    Start {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(short, long, default_value = "./data")]
        data_dir: PathBuf,
        /// API listen port. Precedence, highest first: explicit --port flag, BAALS_PORT env,
        /// config file `node.port`, default 18080. Omit the flag to honor the env/file chain;
        /// passing it always wins. (Health endpoint port is separate: BAALS_HEALTH_PORT env /
        /// `node.health_port`, 18080.)
        #[arg(short, long)]
        port: Option<u16>,
        #[arg(long, default_value_t = false)]
        daemon: bool,
        #[arg(long, hide = true, default_value_t = false)]
        foreground_internal: bool,
        #[arg(long)]
        peer: Vec<String>,
        #[arg(long, default_value = "0.0.0.0:9070")]
        listen: String,
        #[arg(long)]
        mdns: bool,
    },
    Stop {
        #[arg(short, long, default_value = "./data")]
        data_dir: PathBuf,
    },
    Status {
        #[arg(short, long, default_value = "./data")]
        data_dir: PathBuf,
    },
    Config {
        #[command(subcommand)]
        action: ConfigCommands,
    },
    Backup {
        #[arg(short, long, default_value = "./data")]
        data_dir: PathBuf,
        #[arg(short, long, default_value = "backup.baals")]
        output: PathBuf,
    },
    Restore {
        #[arg(short, long, default_value = "./data")]
        data_dir: PathBuf,
        #[arg(short, long)]
        input: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum ConfigCommands {
    Init {
        #[arg(short, long, default_value = "config.toml")]
        output: PathBuf,
    },
    Set {
        key: String,
        value: String,
    },
}

pub type BaaLSRuntime = Runtime<AnyStorage, PoAConsensus, SyncWrapper>;

const NODE_STOP_FILENAME: &str = "baals.stop";

fn node_pid_path(data_dir: &Path) -> PathBuf {
    data_dir.join("baals.pid")
}

fn node_stop_path(data_dir: &Path) -> PathBuf {
    data_dir.join(NODE_STOP_FILENAME)
}

#[derive(Debug, Clone)]
struct NodePidInfo {
    pid: u32,
    started_at: Option<u64>,
}

fn is_pid_running(pid: u32) -> bool {
    let mut system = System::new();
    system.refresh_processes(ProcessesToUpdate::All, true);
    system.process(Pid::from_u32(pid)).is_some()
}

fn read_pid_info(pid_path: &PathBuf) -> Result<Option<NodePidInfo>, Box<dyn std::error::Error>> {
    if !pid_path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(pid_path)?;
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let mut parts = raw.split(':');
    let pid = parts
        .next()
        .ok_or("Missing pid value")?
        .parse::<u32>()
        .map_err(|_| "Invalid pid format")?;
    let started_at = parts.next().and_then(|v| v.parse::<u64>().ok());
    Ok(Some(NodePidInfo { pid, started_at }))
}

fn write_pid_info(
    pid_path: &PathBuf,
    pid: u32,
    started_at: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(libc::O_EXCL)
            .open(pid_path)
        {
            file.write_all(format!("{}:{}", pid, started_at).as_bytes())?;
            file.sync_all()?;
        } else {
            if let Ok(Some(info)) = read_pid_info(pid_path) {
                if is_pid_running(info.pid) {
                    return Err(
                        "Another BaaLS instance appears to be running (PID file locked)".into()
                    );
                }
                std::fs::write(pid_path, format!("{}:{}", pid, started_at))?;
            } else {
                std::fs::write(pid_path, format!("{}:{}", pid, started_at))?;
            }
        }
    }
    #[cfg(not(unix))]
    {
        std::fs::write(pid_path, format!("{}:{}", pid, started_at))?;
    }
    Ok(())
}

fn wait_for_pid_file(
    pid_path: &PathBuf,
    timeout: std::time::Duration,
) -> Result<Option<NodePidInfo>, Box<dyn std::error::Error>> {
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if let Some(pid_info) = read_pid_info(pid_path)? {
            return Ok(Some(pid_info));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Ok(None)
}

fn parse_pubkey_hex(hex_str: &str) -> Result<PublicKey, Box<dyn std::error::Error>> {
    let bytes = hex::decode(hex_str)?;
    if bytes.len() != 32 {
        return Err(format!("expected 32-byte public key, got {} bytes", bytes.len()).into());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(PublicKey::from_bytes(&arr)?)
}

pub fn build_runtime(
    data_dir: &PathBuf,
    config: &Config,
    peers: &[String],
    listen_addr: &str,
    mdns: bool,
) -> Result<(BaaLSRuntime, PublicKey, ed25519_dalek::SigningKey), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(data_dir)?;
    log::warn!(
        "BaaLS stores ledger data in cleartext at {:?}. \
         In production, ensure this path resides on an encrypted volume \
         (e.g. LUKS, BitLocker, or cloud KMS-backed storage).",
        data_dir
    );
    let storage: AnyStorage = match config.storage.backend {
        StorageBackend::Redb => {
            AnyStorage::Redb(RedbStorage::new(data_dir).map_err(|e| e.to_string())?)
        }
        #[cfg(feature = "rocks")]
        StorageBackend::Rocks => {
            AnyStorage::Rocks(RocksDbStorage::new(data_dir).map_err(|e| e.to_string())?)
        }
        _ => AnyStorage::Sled(SledStorage::new(data_dir)?),
    };

    let (public_key, consensus, signing_key) = {
        let signing_key: ed25519_dalek::SigningKey;
        if let Ok(raw_hex) = std::env::var("BAALS_CONSENSUS_KEY") {
            let raw_hex = raw_hex.trim().to_string();
            if raw_hex.is_empty() {
                return Err("BAALS_CONSENSUS_KEY env var is set but empty".into());
            }
            let key_bytes = hex::decode(&raw_hex)
                .map_err(|_| "BAALS_CONSENSUS_KEY: invalid hex encoding".to_string())?;
            if key_bytes.len() != 32 {
                return Err("BAALS_CONSENSUS_KEY: must be 32 bytes (64 hex chars)".into());
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&key_bytes);
            signing_key = ed25519_dalek::SigningKey::from_bytes(&arr);
            info!("Loaded consensus key from BAALS_CONSENSUS_KEY environment variable");
        } else if let Ok(password) = std::env::var("BAALS_CONSENSUS_PASSWORD") {
            let enc_path = Keystore::consensus_key_path(data_dir);
            if enc_path.exists() {
                let sk = Keystore::load_consensus_key(data_dir, &password)
                    .map_err(|e| format!("Failed to load encrypted consensus key: {}", e))?;
                signing_key = sk;
            } else {
                let sk = Keystore::generate_consensus_key(data_dir, &password)
                    .map_err(|e| format!("Failed to generate encrypted consensus key: {}", e))?;
                signing_key = sk;
            }
        } else {
            let key_path = data_dir.join("consensus.key");
            if key_path.exists() {
                let key_bytes = std::fs::read(&key_path)?;
                if key_bytes.len() != 32 {
                    return Err("Invalid consensus key length".into());
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&key_bytes);
                signing_key = ed25519_dalek::SigningKey::from_bytes(&arr);
                log::warn!(
                    "Consensus key loaded in cleartext from {:?}. \
                     Set BAALS_CONSENSUS_PASSWORD env var and delete this file \
                     to use encrypted key storage (AES-256-GCM + Argon2id).",
                    key_path
                );
            } else {
                let mut sk_bytes = [0u8; 32];
                rand::rng().fill_bytes(&mut sk_bytes);
                signing_key = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
                let mut file = std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&key_path)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                }
                file.write_all(&sk_bytes)?;
                log::warn!(
                    "Generated new UNENCRYPTED consensus key at {:?}. \
                     Set BAALS_CONSENSUS_PASSWORD env var and delete this file \
                     to use encrypted key storage (AES-256-GCM + Argon2id).",
                    key_path
                );
            }
        }
        let pk = PublicKey::from(signing_key.verifying_key());
        let consensus = PoAConsensus::new(pk, config.consensus.block_time_ms)
            .with_signing_key(signing_key.clone())
            .with_quorum_threshold(config.consensus.quorum_threshold)
            .with_round_robin(config.consensus.round_robin);
        (pk, consensus, signing_key)
    };

    consensus.load_authorized_signers_from_storage(&storage)?;
    storage.set_storage_metadata("primary_signer", &hex::encode(public_key.to_bytes()))?;

    let contract_engine = BaaLSContractEngine::new(storage.clone())?;

    // Seed the genesis state with genesis_alloc if configured
    if !config.consensus.genesis_alloc.is_empty() {
        let mut parsed_alloc = std::collections::HashMap::new();
        for (pk_hex, balance) in &config.consensus.genesis_alloc {
            let pk = parse_pubkey_hex(pk_hex)
                .map_err(|e| format!("Invalid genesis_alloc key '{}': {}", pk_hex, e))?;
            parsed_alloc.insert(pk, *balance);
        }
        let temp_contract_engine = BaaLSContractEngine::new(storage.clone())?;
        let temp_ledger = Ledger::new(
            std::sync::Arc::new(storage.clone()),
            std::sync::Arc::new(temp_contract_engine),
        );
        temp_ledger.initialize_chain_with_alloc(&parsed_alloc)?;
    }

    let listen_socket: std::net::SocketAddr =
        listen_addr.parse().unwrap_or_else(|_| "0.0.0.0:9070".parse().unwrap());
    let sync_layer = if peers.is_empty() && !mdns {
        SyncWrapper::Noop(NoopSync)
    } else {
        let mut cs = CustomSync::new(public_key, listen_socket, config.consensus.chain_id)
            .with_signing_key(signing_key.clone())
            .with_storage(storage.clone_storage())
            .with_snapshots_dir(data_dir.join("snapshots"))
            .with_connection_timeout(std::time::Duration::from_millis(
                config.network.connection_timeout_ms,
            ));
        if config.network.tls_enabled {
            let tls = TlsConfig::load(
                &config.network.tls_cert_path,
                &config.network.tls_key_path,
                Some(config.network.tls_ca_cert_path.as_str()).filter(|s| !s.is_empty()),
            )?;
            cs = cs.with_tls(tls);
        }
        if !config.network.allowed_peers.is_empty() {
            use std::collections::HashSet;
            let mut peers_set = HashSet::new();
            for peer_hex in &config.network.allowed_peers {
                let bytes = hex::decode(peer_hex)?;
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                peers_set.insert(PublicKey::from_bytes(&arr)?);
            }
            cs = cs.with_authorized_peers(peers_set);
        }
        for peer_addr in peers {
            if let Err(e) = cs.add_peer_by_address(peer_addr) {
                log::warn!("Failed to add peer '{}': {}", peer_addr, e);
            }
        }
        SyncWrapper::Custom(Box::new(cs))
    };

    let mut runtime = Runtime::new(storage, consensus, contract_engine, sync_layer)?;
    runtime.auto_block_interval_ms = config.consensus.block_time_ms;
    runtime.auto_block_mempool_threshold = 1;
    runtime.min_gas_price = config.consensus.min_gas_price;
    runtime.chain_id = config.consensus.chain_id;
    runtime.finality_depth = config.consensus.finality_depth;
    runtime.max_reorg_depth = config.consensus.max_reorg_depth;
    runtime.produce_empty_blocks = config.consensus.produce_empty_blocks;
    runtime.round_robin_enabled = config.consensus.round_robin;
    runtime.consensus_quorum_threshold = config.consensus.quorum_threshold;
    let treasury_address =
        match config.fees.treasury_address.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(addr_hex) => Some(
                parse_pubkey_hex(addr_hex)
                    .map_err(|e| format!("Invalid fees.treasury_address '{}': {}", addr_hex, e))?,
            ),
            None => None,
        };
    let fee_policy = FeePolicy {
        mode: config.fees.mode,
        base_fee: config.fees.base_fee,
        operator_percent: config.fees.operator_percent,
        treasury_percent: config.fees.treasury_percent,
        burn_percent: config.fees.burn_percent,
        treasury_address,
    };
    runtime
        .set_fee_policy(fee_policy.clone())
        .map_err(|e| format!("Failed to apply fee policy: {}", e))?;
    info!(
        "Fee policy: mode={:?}, base_fee={}, split={}/{}/{} (operator/treasury/burn), treasury={}",
        fee_policy.mode,
        fee_policy.base_fee,
        fee_policy.operator_percent,
        fee_policy.treasury_percent,
        fee_policy.burn_percent,
        fee_policy
            .treasury_address
            .map(|pk| hex::encode(pk.to_bytes()))
            .unwrap_or_else(|| "none".to_string())
    );
    runtime.start()?;
    Ok((runtime, public_key, signing_key))
}

struct RateLimiter {
    requests: std::collections::HashMap<String, Vec<std::time::Instant>>,
    max_requests: usize,
    window_secs: u64,
}

impl RateLimiter {
    fn new(max_requests: usize, window_secs: u64) -> Self {
        Self { requests: std::collections::HashMap::new(), max_requests, window_secs }
    }

    fn check_and_record(&mut self, ip: &str) -> bool {
        let now = std::time::Instant::now();
        let window = std::time::Duration::from_secs(self.window_secs);
        let entries = self.requests.entry(ip.to_string()).or_default();
        entries.retain(|t| now.duration_since(*t) < window);
        if entries.len() >= self.max_requests {
            false
        } else {
            entries.push(now);
            true
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct JwtClaims {
    sub: String,
    iss: String,
    iat: u64,
    exp: u64,
    jti: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct AuthTokenRequest {
    timestamp: u64,
    nonce: String,
    ttl_seconds: Option<u64>,
    public_key: String,
    signature: String,
}

type HmacSha256 = Hmac<Sha256>;

fn base64url_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn base64url_decode(input: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(input).map_err(|e| e.to_string())
}

fn derive_admin_jwt_secret(signing_key: &ed25519_dalek::SigningKey) -> [u8; 32] {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(b"baals-admin-jwt-v1");
    hasher.update(signing_key.to_bytes());
    hasher.finalize().into()
}

fn sign_hs256(input: &str, secret: &[u8]) -> Result<String, String> {
    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|e| format!("HMAC init failed: {}", e))?;
    mac.update(input.as_bytes());
    let sig = mac.finalize().into_bytes();
    Ok(base64url_encode(&sig))
}

fn issue_admin_jwt(secret: &[u8], ttl_seconds: u64) -> Result<(String, u64), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before UNIX_EPOCH".to_string())?
        .as_secs();
    let ttl = ttl_seconds.clamp(60, 900);
    let exp = now.saturating_add(ttl);
    let mut jti_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut jti_bytes);
    let claims = JwtClaims {
        sub: "admin".to_string(),
        iss: "baalsd".to_string(),
        iat: now,
        exp,
        jti: hex::encode(jti_bytes),
    };
    let header = JwtHeader { alg: "HS256".to_string(), typ: "JWT".to_string() };

    let header_b64 = base64url_encode(
        serde_json::to_string(&header)
            .map_err(|e| format!("header serialization failed: {}", e))?
            .as_bytes(),
    );
    let claims_b64 = base64url_encode(
        serde_json::to_string(&claims)
            .map_err(|e| format!("claims serialization failed: {}", e))?
            .as_bytes(),
    );
    let signing_input = format!("{}.{}", header_b64, claims_b64);
    let sig_b64 = sign_hs256(&signing_input, secret)?;
    Ok((format!("{}.{}", signing_input, sig_b64), exp))
}

fn verify_admin_jwt(token: &str, secret: &[u8]) -> Result<JwtClaims, String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err("malformed JWT".to_string());
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let expected_sig = sign_hs256(&signing_input, secret)?;
    if expected_sig != parts[2] {
        return Err("invalid JWT signature".to_string());
    }

    let header_bytes = base64url_decode(parts[0])?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|e| format!("invalid JWT header: {}", e))?;
    if header.alg != "HS256" {
        return Err("unsupported JWT algorithm".to_string());
    }

    let claims_bytes = base64url_decode(parts[1])?;
    let claims: JwtClaims =
        serde_json::from_slice(&claims_bytes).map_err(|e| format!("invalid JWT claims: {}", e))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before UNIX_EPOCH".to_string())?
        .as_secs();
    if claims.exp <= now {
        return Err("JWT expired".to_string());
    }
    if claims.iat > now.saturating_add(60) {
        return Err("JWT iat too far in the future".to_string());
    }
    Ok(claims)
}

fn extract_bearer_token(request: &tiny_http::Request) -> Option<String> {
    request
        .headers()
        .iter()
        .find(|h| h.field.equiv("Authorization"))
        .and_then(|h| h.value.as_str().strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn load_oracle_signer_allowlist(cfg: &Config) -> Result<Vec<String>, String> {
    let entries: Vec<String> = match std::env::var("BAALS_ORACLE_SIGNER_PUBKEYS") {
        Ok(raw) => {
            raw.split(',').map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned).collect()
        }
        Err(_) => cfg.oracle.oracle_signer_pubkeys.clone(),
    };
    entries.iter().map(|key| crate::oracle::normalize_operator_pubkey(key)).collect()
}

#[allow(clippy::too_many_arguments)]
fn spawn_health_server(
    runtime: BaaLSRuntime,
    bind_addr: String,
    node_public_key: PublicKey,
    node_signing_key: ed25519_dalek::SigningKey,
    tls: Option<tiny_http::SslConfig>,
    health_only: bool,
    ws_port: u16,
    allowed_oracle_signers: Vec<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let server = if let Some(ssl_cfg) = tls {
        Server::https(&bind_addr, ssl_cfg).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("failed to bind HTTPS endpoint on {}: {}", bind_addr, e),
            )
        })?
    } else {
        Server::http(&bind_addr).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("failed to bind HTTP endpoint on {}: {}", bind_addr, e),
            )
        })?
    };

    std::thread::spawn(move || {
        let jwt_secret = derive_admin_jwt_secret(&node_signing_key);
        let node_public_key_hex = hex::encode(node_public_key.to_bytes());

        fn respond_json(request: tiny_http::Request, status: u16, body: String) {
            let mut response = Response::from_string(body).with_status_code(StatusCode(status));
            if let Ok(header) =
                Header::from_bytes(b"Content-Type".as_slice(), b"application/json".as_slice())
            {
                response = response.with_header(header);
            }
            let _ = request.respond(response);
        }

        fn respond_text(request: tiny_http::Request, status: u16, body: String) {
            let mut response = Response::from_string(body).with_status_code(StatusCode(status));
            if let Ok(header) =
                Header::from_bytes(b"Content-Type".as_slice(), b"text/plain".as_slice())
            {
                response = response.with_header(header);
            }
            let _ = request.respond(response);
        }

        let mut rate_limiter = RateLimiter::new(50, 1);
        if health_only {
            info!("HTTP health endpoint listening on http://{}/health", bind_addr);
        } else {
            info!("API endpoint listener active on {}", bind_addr);
        }
        while runtime.is_running() {
            match server.recv_timeout(std::time::Duration::from_millis(250)) {
                Ok(Some(mut request)) => {
                    let request_url = request.url().to_string();
                    let request_url_str = request_url.as_str();
                    let is_health = request.method() == &Method::Get
                        && matches!(request_url_str, "/health" | "/api/v1/health");
                    let client_ip =
                        request.remote_addr().map(|a| a.ip().to_string()).unwrap_or_default();
                    if !rate_limiter.check_and_record(&client_ip) {
                        let _ = request.respond(
                            Response::from_string("Too Many Requests")
                                .with_status_code(StatusCode(429)),
                        );
                        continue;
                    }
                    // Refuse a declared body over this URL's limit before any routing or auth.
                    // Handlers read bodies through `read_request_body`, which enforces the
                    // same limit on bodies without a (truthful) Content-Length.
                    let body_limit = max_body_bytes(request_url_str);
                    if request.body_length().is_some_and(|len| len > body_limit) {
                        respond_json(
                            request,
                            413,
                            serde_json::json!({
                                "error": BodyReadError::TooLarge { limit: body_limit }.to_string()
                            })
                            .to_string(),
                        );
                        continue;
                    }

                    if health_only {
                        if is_health {
                            match runtime.get_health_status() {
                                Ok(health) => {
                                    let mut body = serde_json::to_value(&health).unwrap_or_else(
                                        |_| serde_json::json!({"status":"unhealthy"}),
                                    );
                                    if let Some(obj) = body.as_object_mut() {
                                        obj.insert(
                                            "ws_port".to_string(),
                                            serde_json::json!(ws_port),
                                        );
                                    }
                                    respond_json(request, 200, body.to_string());
                                }
                                Err(e) => {
                                    let body = serde_json::json!({
                                        "status": "unhealthy",
                                        "error": e.to_string()
                                    })
                                    .to_string();
                                    respond_json(request, 500, body);
                                }
                            }
                        } else {
                            let _ = request.respond(
                                Response::from_string("Not Found")
                                    .with_status_code(StatusCode(404)),
                            );
                        }
                        continue;
                    }

                    let is_loopback =
                        request.remote_addr().map(|addr| addr.ip().is_loopback()).unwrap_or(false);
                    let is_auth_token_endpoint = request.method() == &Method::Post
                        && matches!(request_url_str, "/auth/token" | "/api/v1/auth/token");
                    let is_oracle_endpoint = request.method() == &Method::Post
                        && request_url_str == "/api/v1/oracle/attest";
                    let is_checkpoint_endpoint = request.method() == &Method::Post
                        && request_url_str == "/api/v1/oracle/checkpoint";
                    let is_mutating_endpoint = request.method() == &Method::Post
                        && matches!(
                            request_url_str,
                            "/account"
                                | "/api/v1/accounts"
                                | "/contract/deploy"
                                | "/api/v1/contracts/deploy"
                                | "/contract/call"
                                | "/api/v1/contracts/invoke"
                        );
                    let is_admin_endpoint = matches!(request_url_str, "/api/v1/admin/signers")
                        || request_url_str.starts_with("/api/v1/admin/signers/");
                    if (is_mutating_endpoint
                        || is_auth_token_endpoint
                        || is_admin_endpoint
                        || is_oracle_endpoint
                        || is_checkpoint_endpoint)
                        && !is_loopback
                    {
                        respond_json(
                            request,
                            403,
                            serde_json::json!({
                                "error": "auth and mutating endpoints are restricted to loopback clients"
                            })
                            .to_string(),
                        );
                        continue;
                    }
                    let is_admin_write = is_admin_endpoint
                        && matches!(*request.method(), Method::Post | Method::Delete);
                    if is_mutating_endpoint || is_admin_write {
                        let Some(token) = extract_bearer_token(&request) else {
                            respond_json(
                                request,
                                401,
                                serde_json::json!({
                                    "error": "missing or invalid Authorization header"
                                })
                                .to_string(),
                            );
                            continue;
                        };
                        if verify_admin_jwt(&token, &jwt_secret).is_err() {
                            respond_json(
                                request,
                                401,
                                serde_json::json!({
                                    "error": "invalid or expired JWT"
                                })
                                .to_string(),
                            );
                            continue;
                        }
                    }

                    if is_auth_token_endpoint {
                        let body = match read_request_body(&mut request) {
                            Ok(body) => body,
                            Err(e) => {
                                respond_json(
                                    request,
                                    e.status(),
                                    serde_json::json!({"error": e.to_string()}).to_string(),
                                );
                                continue;
                            }
                        };
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let token_req: AuthTokenRequest = serde_json::from_str(&body)?;
                                if token_req.public_key != node_public_key_hex {
                                    return Err("public_key does not match this node".into());
                                }

                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map_err(|_| "system clock before UNIX_EPOCH")?
                                    .as_secs();
                                let skew = now.abs_diff(token_req.timestamp);
                                if skew > 60 {
                                    return Err("timestamp outside allowed skew window".into());
                                }

                                let sig_bytes = hex::decode(&token_req.signature)
                                    .map_err(|_| "signature must be hex")?;
                                if sig_bytes.len() != 64 {
                                    return Err("signature must be 64 bytes".into());
                                }
                                let mut sig_arr = [0u8; 64];
                                sig_arr.copy_from_slice(&sig_bytes);
                                let signature = ed25519_dalek::Signature::from_bytes(&sig_arr);

                                let challenge = format!(
                                    "baals-auth-token:{}:{}",
                                    token_req.timestamp, token_req.nonce
                                );
                                node_public_key
                                    .verify(challenge.as_bytes(), &signature)
                                    .map_err(|_| "signature verification failed")?;

                                let ttl = token_req.ttl_seconds.unwrap_or(900);
                                let (token, expires_at) = issue_admin_jwt(&jwt_secret, ttl)
                                    .map_err(|e| format!("token issuance failed: {}", e))?;

                                Ok(serde_json::json!({
                                    "token_type": "Bearer",
                                    "token": token,
                                    "expires_at": expires_at,
                                    "ttl_seconds": ttl.clamp(60, 900),
                                }))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (401, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                        continue;
                    }

                    if is_health {
                        match runtime.get_health_status() {
                            Ok(health) => {
                                let mut body = serde_json::to_value(&health)
                                    .unwrap_or_else(|_| serde_json::json!({"status":"unhealthy"}));
                                if let Some(obj) = body.as_object_mut() {
                                    obj.insert("ws_port".to_string(), serde_json::json!(ws_port));
                                }
                                respond_json(request, 200, body.to_string());
                            }
                            Err(e) => {
                                let body = serde_json::json!({
                                    "status": "unhealthy",
                                    "error": e.to_string()
                                })
                                .to_string();
                                respond_json(request, 500, body);
                            }
                        }
                    } else if request.method() == &Method::Get
                        && (request_url_str.starts_with("/proof/account/")
                            || request_url_str.starts_with("/api/v1/proofs/account/"))
                    {
                        let addr_hex = request_url_str
                            .strip_prefix("/api/v1/proofs/account/")
                            .or_else(|| request_url_str.strip_prefix("/proof/account/"))
                            .unwrap_or_default();
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let pk = parse_pubkey(addr_hex)?;
                                let _account =
                                    runtime.get_account(&pk)?.ok_or("Account not found")?;
                                let mut smt = crate::SparseMerkleTree::new();
                                let all_accounts = runtime.storage().get_all_accounts()?;
                                for (addr, acct) in &all_accounts {
                                    let bytes = bincode::serialize(acct)?;
                                    smt.insert(addr.to_bytes(), bytes);
                                }
                                let chain_state = runtime.get_chain_state()?;
                                if smt.root() != chain_state.accounts_root_hash {
                                    log::warn!(
                                        "Account SMT root mismatch: computed={}, stored={}",
                                        hex::encode(smt.root()),
                                        hex::encode(chain_state.accounts_root_hash)
                                    );
                                }
                                let proof = smt.generate_proof(pk.to_bytes());
                                Ok(serde_json::json!({
                                    "root": hex::encode(proof.root),
                                    "proof": proof.proof.iter().map(hex::encode).collect::<Vec<_>>(),
                                    "key": hex::encode(proof.key),
                                    "value_hex": hex::encode(&proof.value),
                                }))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (404, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && (request_url_str.starts_with("/proof/contract/")
                            || request_url_str.starts_with("/api/v1/proofs/contract/"))
                    {
                        let path = request_url_str
                            .strip_prefix("/api/v1/proofs/contract/")
                            .or_else(|| request_url_str.strip_prefix("/proof/contract/"))
                            .unwrap_or_default();
                        let parts: Vec<&str> = path.split("/storage/").collect();
                        if parts.len() == 2 {
                            let cid_hex = parts[0];
                            let key_hex = parts[1];
                            let response_json =
                                (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                    let mut smt = crate::SparseMerkleTree::new();
                                    let cid_bytes = hex::decode(cid_hex)
                                        .map_err(|e| format!("Invalid contract ID hex: {}", e))?;
                                    let cid_arr: [u8; 32] = cid_bytes
                                        .try_into()
                                        .map_err(|_| "Contract ID must be 32 bytes")?;
                                    let all_storage = runtime
                                        .storage()
                                        .contract_storage_read_all(&crate::ContractId::from_bytes(
                                            &cid_arr,
                                        ))
                                        .map_err(|e| {
                                            format!("Failed to read contract storage: {}", e)
                                        })?;
                                    for (k, v) in all_storage {
                                        let mut k_arr = [0u8; 32];
                                        let len = k.len().min(32);
                                        k_arr[..len].copy_from_slice(&k[..len]);
                                        smt.insert(k_arr, v);
                                    }
                                    let mut key_arr = [0u8; 32];
                                    let decoded_key = hex::decode(key_hex).unwrap_or_default();
                                    let copy_len = decoded_key.len().min(32);
                                    key_arr[..copy_len].copy_from_slice(&decoded_key[..copy_len]);
                                    let proof = smt.generate_proof(key_arr);
                                    Ok(serde_json::json!({
                                        "root": hex::encode(proof.root),
                                        "proof": proof.proof.iter().map(hex::encode).collect::<Vec<_>>(),
                                        "key": hex::encode(proof.key),
                                        "value_hex": hex::encode(&proof.value),
                                    }))
                                })();
                            let (status, body) = match response_json {
                                Ok(json) => (200, json.to_string()),
                                Err(e) => {
                                    (404, serde_json::json!({"error": e.to_string()}).to_string())
                                }
                            };
                            respond_json(request, status, body);
                        } else {
                            let _ = request.respond(
                                Response::from_string("Not Found")
                                    .with_status_code(StatusCode(404)),
                            );
                        }
                    } else if request.method() == &Method::Post
                        && matches!(request_url_str, "/tx/submit" | "/api/v1/transactions")
                    {
                        let body = match read_request_body(&mut request) {
                            Ok(body) => body,
                            Err(e) => {
                                respond_json(
                                    request,
                                    e.status(),
                                    serde_json::json!({"error": e.to_string()}).to_string(),
                                );
                                continue;
                            }
                        };
                        // Signed transactions are open to any client: the
                        // runtime checks signature, chain id, nonce, gas and
                        // balance. Validator-set changes stay operator-only.
                        let operator = is_loopback
                            && extract_bearer_token(&request)
                                .is_some_and(|token| verify_admin_jwt(&token, &jwt_secret).is_ok());
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let tx: Transaction = serde_json::from_str(&body)?;
                                if matches!(
                                    tx.payload,
                                    crate::types::TransactionPayload::ValidatorSetChange { .. }
                                ) && !operator
                                {
                                    return Err("validator-set changes need the operator's \
                                         loopback admin token"
                                        .into());
                                }
                                let hash = hex::encode(tx.hash);
                                runtime.submit_transaction(tx)?;
                                Ok(serde_json::json!({"status": "ok", "tx_hash": hash}))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (400, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Post
                        && matches!(request_url_str, "/account" | "/api/v1/accounts")
                    {
                        let body = match read_request_body(&mut request) {
                            Ok(body) => body,
                            Err(e) => {
                                respond_json(
                                    request,
                                    e.status(),
                                    serde_json::json!({"error": e.to_string()}).to_string(),
                                );
                                continue;
                            }
                        };
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let v: serde_json::Value = serde_json::from_str(&body)?;
                                let pubkey_hex =
                                    v["pubkey"].as_str().ok_or("Missing 'pubkey' field")?;
                                let balance = v["balance"].as_u64().unwrap_or(0);
                                let pk = parse_pubkey(pubkey_hex)?;
                                let account = Account::Wallet { balance, nonce: 0 };
                                runtime.create_account(&pk, account)?;
                                Ok(serde_json::json!({"status": "ok"}))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (400, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Post
                        && matches!(
                            request_url_str,
                            "/contract/deploy" | "/api/v1/contracts/deploy"
                        )
                    {
                        let body = match read_request_body(&mut request) {
                            Ok(body) => body,
                            Err(e) => {
                                respond_json(
                                    request,
                                    e.status(),
                                    serde_json::json!({"error": e.to_string()}).to_string(),
                                );
                                continue;
                            }
                        };
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let v: serde_json::Value = serde_json::from_str(&body)?;
                                let deployer_hex =
                                    v["deployer_hex"].as_str().ok_or("Missing 'deployer_hex'")?;
                                let wasm_hex =
                                    v["wasm_hex"].as_str().ok_or("Missing 'wasm_hex'")?;
                                let init_hex = v["init_hex"].as_str().unwrap_or("");
                                let gas_limit = v["gas_limit"].as_u64().unwrap_or(1_000_000);
                                let deployer = parse_pubkey(deployer_hex)?;
                                let wasm_bytes = hex::decode(wasm_hex)
                                    .map_err(|e| format!("Invalid wasm hex: {}", e))?;
                                let init_payload: Option<Vec<u8>> = if init_hex.is_empty() {
                                    None
                                } else {
                                    Some(
                                        hex::decode(init_hex)
                                            .map_err(|e| format!("Invalid init hex: {}", e))?,
                                    )
                                };
                                let cid = runtime.deploy_contract(
                                    &deployer,
                                    &wasm_bytes,
                                    init_payload.as_deref(),
                                    gas_limit,
                                )?;
                                Ok(serde_json::json!({"contract_id": hex::encode(cid.to_bytes())}))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (400, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Post
                        && matches!(request_url_str, "/contract/call" | "/api/v1/contracts/invoke")
                    {
                        let body = match read_request_body(&mut request) {
                            Ok(body) => body,
                            Err(e) => {
                                respond_json(
                                    request,
                                    e.status(),
                                    serde_json::json!({"error": e.to_string()}).to_string(),
                                );
                                continue;
                            }
                        };
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let v: serde_json::Value = serde_json::from_str(&body)?;
                                let caller_hex =
                                    v["caller_hex"].as_str().ok_or("Missing 'caller_hex'")?;
                                let cid_hex =
                                    v["contract_id"].as_str().ok_or("Missing 'contract_id'")?;
                                let method = v["method"].as_str().ok_or("Missing 'method'")?;
                                let value = v["value"].as_u64();
                                let caller = parse_pubkey(caller_hex)?;
                                let cid_bytes = hex::decode(cid_hex)
                                    .map_err(|e| format!("Invalid contract id: {}", e))?;
                                if cid_bytes.len() != 32 {
                                    return Err("Contract id must be 32 bytes".into());
                                }
                                let mut cid_arr = [0u8; 32];
                                cid_arr.copy_from_slice(&cid_bytes);
                                let cid = crate::ContractId::from_bytes(&cid_arr);

                                let args: Vec<Vec<u8>> = if let Some(arr) = v["args"].as_array() {
                                    arr.iter()
                                        .map(|a| {
                                            hex::decode(a.as_str().unwrap_or(""))
                                                .map_err(|e| format!("Invalid arg hex: {}", e))
                                        })
                                        .collect::<Result<_, _>>()?
                                } else {
                                    Vec::new()
                                };

                                let wrapped_value = value.filter(|&val| val > 0);
                                let gas_limit = v["gas_limit"].as_u64().unwrap_or(1_000_000);
                                let result = runtime.call_contract(
                                    &caller,
                                    &cid,
                                    method,
                                    &args,
                                    wrapped_value,
                                    gas_limit,
                                )?;
                                Ok(serde_json::json!({
                                    "result_hex": hex::encode(&result),
                                    "result_len": result.len(),
                                }))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (400, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Post
                        && matches!(request_url_str, "/contract/query" | "/api/v1/contracts/call")
                    {
                        let body = match read_request_body(&mut request) {
                            Ok(body) => body,
                            Err(e) => {
                                respond_json(
                                    request,
                                    e.status(),
                                    serde_json::json!({"error": e.to_string()}).to_string(),
                                );
                                continue;
                            }
                        };
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let v: serde_json::Value = serde_json::from_str(&body)?;
                                let cid_hex =
                                    v["contract_id"].as_str().ok_or("Missing 'contract_id'")?;
                                let method = v["method"].as_str().ok_or("Missing 'method'")?;
                                let payload_hex = v["payload_hex"].as_str().unwrap_or("");
                                let cid_bytes = hex::decode(cid_hex)
                                    .map_err(|e| format!("Invalid contract id: {}", e))?;
                                if cid_bytes.len() != 32 {
                                    return Err("Contract id must be 32 bytes".into());
                                }
                                let mut cid_arr = [0u8; 32];
                                cid_arr.copy_from_slice(&cid_bytes);
                                let cid = crate::ContractId::from_bytes(&cid_arr);
                                let payload = if payload_hex.is_empty() {
                                    vec![]
                                } else {
                                    hex::decode(payload_hex)
                                        .map_err(|e| format!("Invalid payload hex: {}", e))?
                                };
                                let result = runtime.query_contract(&cid, method, &payload)?;
                                Ok(serde_json::json!({"result_hex": hex::encode(&result)}))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (400, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Post
                        && matches!(request_url_str, "/api/v1/contracts/estimate-gas")
                    {
                        let body = match read_request_body(&mut request) {
                            Ok(body) => body,
                            Err(e) => {
                                respond_json(
                                    request,
                                    e.status(),
                                    serde_json::json!({"error": e.to_string()}).to_string(),
                                );
                                continue;
                            }
                        };
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let v: serde_json::Value = serde_json::from_str(&body)?;
                                let cid_hex =
                                    v["contract_id"].as_str().ok_or("Missing 'contract_id'")?;
                                let method = v["method"].as_str().ok_or("Missing 'method'")?;
                                let cid_bytes = hex::decode(cid_hex)
                                    .map_err(|e| format!("Invalid contract id: {}", e))?;
                                if cid_bytes.len() != 32 {
                                    return Err("Contract id must be 32 bytes".into());
                                }
                                let mut cid_arr = [0u8; 32];
                                cid_arr.copy_from_slice(&cid_bytes);
                                let cid = crate::ContractId::from_bytes(&cid_arr);
                                let args: Vec<Vec<u8>> = v["args"]
                                    .as_array()
                                    .map(|arr| {
                                        arr.iter()
                                            .filter_map(|a| a.as_str())
                                            .map(|s| s.as_bytes().to_vec())
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                let estimate =
                                    runtime.estimate_contract_gas(&cid, method, &args)?;
                                Ok(serde_json::json!({
                                    "gas_used": estimate.estimated_gas,
                                    "gas_limit_recommended": estimate.estimated_gas.saturating_mul(12) / 10,
                                    "confidence_level": estimate.confidence_level,
                                }))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (400, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && request_url_str.starts_with("/api/v1/contracts/")
                        && request_url_str.ends_with("/state")
                    {
                        let prefix = "/api/v1/contracts/";
                        let suffix = "/state";
                        let cid_hex =
                            &request_url_str[prefix.len()..request_url_str.len() - suffix.len()];
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let cid_bytes = hex::decode(cid_hex)
                                    .map_err(|_| "Invalid contract ID hex".to_string())?;
                                if cid_bytes.len() != 32 {
                                    return Err("Contract ID must be 32 bytes".into());
                                }
                                let mut cid_arr = [0u8; 32];
                                cid_arr.copy_from_slice(&cid_bytes);
                                let contract_id = crate::ContractId::from_bytes(&cid_arr);
                                let code = runtime
                                    .storage()
                                    .get_contract_code(&contract_id)?
                                    .ok_or("Contract not found")?;
                                if code.is_empty() {
                                    return Err("Contract not found".into());
                                }
                                let all_storage =
                                    runtime.storage().contract_storage_read_all(&contract_id)?;
                                let kv: Vec<serde_json::Value> = all_storage
                                    .iter()
                                    .map(|(k, v)| {
                                        serde_json::json!({
                                            "key": hex::encode(k),
                                            "value": hex::encode(v),
                                        })
                                    })
                                    .collect();
                                Ok(serde_json::json!({"storage": kv}))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => (
                                404,
                                serde_json::json!({"error": "not found", "message": e.to_string()})
                                    .to_string(),
                            ),
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && request_url_str.starts_with("/api/v1/contracts/")
                        && request_url_str.ends_with("/abi")
                    {
                        let prefix = "/api/v1/contracts/";
                        let suffix = "/abi";
                        let cid_hex =
                            &request_url_str[prefix.len()..request_url_str.len() - suffix.len()];
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let cid_bytes = hex::decode(cid_hex)
                                    .map_err(|_| "Invalid contract ID hex".to_string())?;
                                if cid_bytes.len() != 32 {
                                    return Err("Contract ID must be 32 bytes".into());
                                }
                                let mut cid_arr = [0u8; 32];
                                cid_arr.copy_from_slice(&cid_bytes);
                                let contract_id = crate::ContractId::from_bytes(&cid_arr);
                                let abi = runtime
                                    .storage()
                                    .get_contract_abi(&contract_id)?
                                    .ok_or("ABI not found")?;
                                let abi_str = String::from_utf8(abi)
                                    .map_err(|_| "ABI is not valid UTF-8".to_string())?;
                                let val: serde_json::Value = serde_json::from_str(&abi_str)
                                    .map_err(|_| "ABI is not valid JSON".to_string())?;
                                Ok(val)
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (404, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && request_url_str.starts_with("/api/v1/transactions/address/")
                    {
                        let path_and_query =
                            &request_url_str["/api/v1/transactions/address/".len()..];
                        let (addr_hex, query) = if let Some(idx) = path_and_query.find('?') {
                            (&path_and_query[..idx], &path_and_query[idx + 1..])
                        } else {
                            (path_and_query, "")
                        };
                        let limit = query
                            .split('&')
                            .find_map(|pair| {
                                let mut parts = pair.splitn(2, '=');
                                if parts.next()? == "limit" {
                                    parts.next()?.parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(100);
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let pk = parse_pubkey(addr_hex)?;
                                let txs =
                                    runtime.storage().get_transactions_by_address(&pk, limit)?;
                                Ok(serde_json::json!({"transactions": txs}))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => (
                                404,
                                serde_json::json!({"error": "not found", "message": e.to_string()})
                                    .to_string(),
                            ),
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && (request_url_str.ends_with("/receipt")
                            && (request_url_str.starts_with("/tx/")
                                || request_url_str.starts_with("/api/v1/transactions/")))
                    {
                        let parsed = request_url_str
                            .strip_prefix("/api/v1/transactions/")
                            .and_then(|rest| rest.strip_suffix("/receipt"))
                            .or_else(|| {
                                let rest = request_url_str.strip_prefix("/tx/")?;
                                rest.strip_suffix("/receipt")
                            });
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let hash_hex = parsed.ok_or("Invalid receipt route")?;
                                if hash_hex.contains('/') || hash_hex.is_empty() {
                                    return Err("Invalid transaction hash path".into());
                                }
                                let hash_bytes = hex::decode(hash_hex)
                                    .map_err(|_| "Invalid transaction hash hex".to_string())?;
                                if hash_bytes.len() != 32 {
                                    return Err("Transaction hash must be 32 bytes".into());
                                }
                                let mut hash_arr = [0u8; 32];
                                hash_arr.copy_from_slice(&hash_bytes);
                                let receipt = runtime
                                    .storage()
                                    .get_receipt(&hash_arr)?
                                    .ok_or("Receipt not found")?;
                                Ok(serde_json::to_value(&receipt)?)
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (404, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && (request_url_str.starts_with("/tx/")
                            || request_url_str.starts_with("/api/v1/transactions/"))
                    {
                        let parsed = if let Some(rest) = request_url_str.strip_prefix("/tx/") {
                            if let Some(hash_hex) = rest.strip_suffix("/finality") {
                                Some((hash_hex, true))
                            } else {
                                Some((rest, false))
                            }
                        } else if let Some(rest) =
                            request_url_str.strip_prefix("/api/v1/transactions/")
                        {
                            if let Some(hash_hex) = rest.strip_suffix("/finality") {
                                Some((hash_hex, true))
                            } else {
                                Some((rest, false))
                            }
                        } else {
                            None
                        };

                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let Some((hash_hex, finality_only)) = parsed else {
                                    return Err("Invalid transaction route".into());
                                };
                                if hash_hex.contains('/') || hash_hex.is_empty() {
                                    return Err("Invalid transaction hash path".into());
                                }
                                let hash_bytes = hex::decode(hash_hex)
                                    .map_err(|_| "Invalid transaction hash hex".to_string())?;
                                if hash_bytes.len() != 32 {
                                    return Err("Transaction hash must be 32 bytes".into());
                                }
                                let mut hash_arr = [0u8; 32];
                                hash_arr.copy_from_slice(&hash_bytes);

                                if finality_only {
                                    let finality = runtime
                                        .get_transaction_finality(&hash_arr)?
                                        .ok_or("Transaction not found")?;
                                    return Ok(serde_json::json!({
                                        "hash": hash_hex,
                                        "finality": finality
                                    }));
                                }

                                let mut tx = runtime.get_transaction(&hash_arr)?;
                                if tx.is_none() {
                                    tx = runtime
                                        .get_pending_transactions()?
                                        .into_iter()
                                        .find(|candidate| candidate.hash == hash_arr);
                                }
                                let tx = tx.ok_or("Transaction not found")?;
                                let status = runtime
                                    .get_transaction_status(&hash_arr)?
                                    .unwrap_or(crate::types::TransactionStatus::Pending);
                                let finality = runtime.get_transaction_finality(&hash_arr)?;

                                Ok(serde_json::json!({
                                    "hash": hash_hex,
                                    "status": status,
                                    "finality": finality,
                                    "transaction": tx
                                }))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (404, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && matches!(request_url_str, "/block/latest" | "/api/v1/blocks/latest")
                    {
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let chain = runtime.get_chain_state()?;
                                let block = runtime
                                    .get_block_by_height(chain.latest_block_index)?
                                    .ok_or("Latest block not found")?;
                                Ok(serde_json::json!({
                                    "height": block.index,
                                    "hash": hex::encode(block.hash),
                                    "timestamp": block.timestamp,
                                    "tx_count": block.transactions.len(),
                                }))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (404, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && (request_url_str.starts_with("/block/by_height/")
                            || (request_url_str.starts_with("/api/v1/blocks/")
                                && request_url_str != "/api/v1/blocks/latest"
                                && !request_url_str.starts_with("/api/v1/blocks/hash/")))
                    {
                        let height_str = if let Some(stripped) =
                            request_url_str.strip_prefix("/block/by_height/")
                        {
                            stripped
                        } else {
                            request_url_str.strip_prefix("/api/v1/blocks/").unwrap_or_default()
                        };
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let height: u64 = height_str
                                    .parse()
                                    .map_err(|_| format!("Invalid height: {}", height_str))?;
                                let block = runtime
                                    .get_block_by_height(height)?
                                    .ok_or(format!("Block not found at height {}", height))?;
                                Ok(crate::cli::block_to_json(&block))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (404, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && (request_url_str.starts_with("/block/by_hash/")
                            || request_url_str.starts_with("/api/v1/blocks/hash/"))
                    {
                        let hash_hex = if let Some(stripped) =
                            request_url_str.strip_prefix("/block/by_hash/")
                        {
                            stripped
                        } else {
                            request_url_str.strip_prefix("/api/v1/blocks/hash/").unwrap_or_default()
                        };
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let hash_bytes = hex::decode(hash_hex)
                                    .map_err(|_| "Invalid block hash hex".to_string())?;
                                if hash_bytes.len() != 32 {
                                    return Err("Block hash must be 32 bytes".into());
                                }
                                let mut hash_arr = [0u8; 32];
                                hash_arr.copy_from_slice(&hash_bytes);
                                let block = runtime
                                    .get_block(&hash_arr)?
                                    .ok_or(format!("Block not found for hash {}", hash_hex))?;
                                Ok(crate::cli::block_to_json(&block))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (404, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && request_url_str.starts_with("/api/v1/accounts/")
                    {
                        let addr_hex = &request_url_str["/api/v1/accounts/".len()..];
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let pk = parse_pubkey(addr_hex)?;
                                let account =
                                    runtime.get_account(&pk)?.ok_or("Account not found")?;
                                Ok(serde_json::json!({
                                    "address": hex::encode(pk.to_bytes()),
                                    "account": account
                                }))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (404, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && matches!(request_url_str, "/supply" | "/api/v1/supply")
                    {
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let chain = runtime.get_chain_state()?;
                                Ok(serde_json::json!({
                                    "total_supply": chain.total_supply,
                                    "height": chain.latest_block_index,
                                    "latest_block_hash": hex::encode(chain.latest_block_hash),
                                }))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (500, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && matches!(request_url_str, "/mempool" | "/api/v1/mempool")
                    {
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                let txs = runtime.get_mempool()?;
                                let list: Vec<serde_json::Value> = txs
                                    .into_iter()
                                    .map(|tx| {
                                        serde_json::json!({
                                            "hash": hex::encode(tx.hash),
                                            "sender": hex::encode(tx.sender.as_bytes()),
                                            "nonce": tx.nonce,
                                            "recipient": format!("{}", tx.recipient),
                                            "payload": format!("{:?}", tx.payload),
                                            "gas_limit": tx.gas_limit,
                                            "gas_price": tx.gas_price,
                                            "priority": tx.priority,
                                            "timestamp": tx.timestamp,
                                        })
                                    })
                                    .collect();
                                Ok(serde_json::json!({"pending": list, "count": list.len()}))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (500, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get && request_url_str == "/metrics" {
                        let response_text = (|| -> Result<String, Box<dyn std::error::Error>> {
                            let health = runtime.get_health_status()?;
                            let (chain_height, failed_txs_per_block, gas_used_per_block) =
                                runtime.get_latest_block_metrics()?;
                            let block_time_ms = runtime.auto_block_interval_ms;
                            let metrics = format!(
                                "# HELP chain_height Current canonical chain height\n\
# TYPE chain_height gauge\n\
chain_height {}\n\
# HELP mempool_size Pending transactions in mempool\n\
# TYPE mempool_size gauge\n\
mempool_size {}\n\
# HELP block_time_ms Configured block production interval in milliseconds\n\
# TYPE block_time_ms gauge\n\
block_time_ms {}\n\
# HELP peer_count Connected peer count\n\
# TYPE peer_count gauge\n\
peer_count {}\n\
# HELP failed_txs_per_block Failed transaction count in latest block\n\
# TYPE failed_txs_per_block gauge\n\
failed_txs_per_block {}\n\
# HELP gas_used_per_block Sum of gas limits included in latest block\n\
# TYPE gas_used_per_block gauge\n\
gas_used_per_block {}\n",
                                chain_height,
                                health.mempool_size,
                                block_time_ms,
                                health.connected_peers,
                                failed_txs_per_block,
                                gas_used_per_block
                            );
                            Ok(metrics)
                        })();
                        match response_text {
                            Ok(text) => respond_text(request, 200, text),
                            Err(e) => respond_text(request, 500, format!("error: {}", e)),
                        }
                    } else if request.method() == &Method::Get
                        && matches!(request_url_str, "/api/v1/peers")
                    {
                        let peers = runtime.get_peers();
                        respond_json(request, 200, serde_json::json!({"peers": peers}).to_string());
                    } else if request.method() == &Method::Post
                        && matches!(request_url_str, "/api/v1/peers")
                    {
                        let body = match read_request_body(&mut request) {
                            Ok(body) => body,
                            Err(e) => {
                                respond_json(
                                    request,
                                    e.status(),
                                    serde_json::json!({"error": e.to_string()}).to_string(),
                                );
                                continue;
                            }
                        };
                        let result: Result<serde_json::Value, _> = serde_json::from_str(&body);
                        match result.and_then(|v| {
                            v["address"]
                                .as_str()
                                .map(|a| a.to_string())
                                .ok_or_else(|| serde_json::from_str::<()>("null").unwrap_err())
                        }) {
                            Ok(addr) => match runtime.add_peer(&addr) {
                                Ok(_) => respond_json(
                                    request,
                                    200,
                                    serde_json::json!({"added": addr}).to_string(),
                                ),
                                Err(e) => respond_json(
                                    request,
                                    500,
                                    serde_json::json!({"error": e.to_string()}).to_string(),
                                ),
                            },
                            Err(_) => respond_json(
                                request,
                                400,
                                serde_json::json!({"error": "missing 'address' field"}).to_string(),
                            ),
                        }
                    } else if request.method() == &Method::Post
                        && matches!(request_url_str, "/api/v1/sync/trigger")
                    {
                        match runtime.trigger_sync() {
                            Ok(_) => respond_json(
                                request,
                                200,
                                serde_json::json!({"status": "sync_triggered"}).to_string(),
                            ),
                            Err(e) => respond_json(
                                request,
                                500,
                                serde_json::json!({"error": e.to_string()}).to_string(),
                            ),
                        }
                    } else if request.method() == &Method::Delete
                        && request_url_str.starts_with("/api/v1/peers/")
                    {
                        let addr = &request_url_str["/api/v1/peers/".len()..];
                        match runtime.remove_peer(addr) {
                            Ok(_) => respond_json(
                                request,
                                200,
                                serde_json::json!({"removed": addr}).to_string(),
                            ),
                            Err(e) => respond_json(
                                request,
                                500,
                                serde_json::json!({"error": e.to_string()}).to_string(),
                            ),
                        }
                    // --- Admin: Authorized Signers ---
                    } else if request.method() == &Method::Get
                        && matches!(request_url_str, "/api/v1/admin/signers")
                    {
                        let signers = runtime.list_authorized_signers();
                        respond_json(
                            request,
                            200,
                            serde_json::json!({
                                "primary": signers.first().cloned().unwrap_or_default(),
                                "additional": &signers[1..],
                                "total": signers.len()
                            })
                            .to_string(),
                        );
                    } else if request.method() == &Method::Post
                        && matches!(request_url_str, "/api/v1/admin/signers")
                    {
                        let body = match read_request_body(&mut request) {
                            Ok(body) => body,
                            Err(e) => {
                                respond_json(
                                    request,
                                    e.status(),
                                    serde_json::json!({"error": e.to_string()}).to_string(),
                                );
                                continue;
                            }
                        };
                        let result: Result<serde_json::Value, _> = serde_json::from_str(&body);
                        match result.and_then(|v| {
                            v["public_key"]
                                .as_str()
                                .map(|s| s.to_string())
                                .ok_or_else(|| serde_json::from_str::<()>("null").unwrap_err())
                        }) {
                            Ok(pk_hex) => {
                                match hex::decode(&pk_hex) {
                                    Ok(bytes) if bytes.len() == 32 => {
                                        let mut arr = [0u8; 32];
                                        arr.copy_from_slice(&bytes);
                                        match crate::types::PublicKey::from_bytes(&arr) {
                                            Ok(pk) => match runtime.add_authorized_signer(pk) {
                                                Ok(true) => respond_json(
                                                    request,
                                                    200,
                                                    serde_json::json!({
                                                        "added": pk_hex,
                                                        "signers": runtime.list_authorized_signers()
                                                    }).to_string(),
                                                ),
                                                Ok(false) => respond_json(
                                                    request,
                                                    200,
                                                    serde_json::json!({
                                                        "already_exists": pk_hex,
                                                        "signers": runtime.list_authorized_signers()
                                                    }).to_string(),
                                                ),
                                                Err(e) => respond_json(
                                                    request,
                                                    500,
                                                    serde_json::json!({"error": e.to_string()}).to_string(),
                                                ),
                                            },
                                            Err(e) => respond_json(
                                                request,
                                                400,
                                                serde_json::json!({"error": format!("Invalid public key: {}", e)}).to_string(),
                                            ),
                                        }
                                    }
                                    Ok(_) => respond_json(
                                        request,
                                        400,
                                        serde_json::json!({"error": "public_key must be 32 bytes (64 hex chars)"}).to_string(),
                                    ),
                                    Err(e) => respond_json(
                                        request,
                                        400,
                                        serde_json::json!({"error": format!("Invalid hex: {}", e)}).to_string(),
                                    ),
                                }
                            }
                            Err(_) => respond_json(
                                request,
                                400,
                                serde_json::json!({"error": "missing 'public_key' field"}).to_string(),
                            ),
                        }
                    } else if request.method() == &Method::Delete
                        && request_url_str.starts_with("/api/v1/admin/signers/")
                    {
                        let pk_hex = &request_url_str["/api/v1/admin/signers/".len()..];
                        match hex::decode(pk_hex) {
                            Ok(bytes) if bytes.len() == 32 => {
                                let mut arr = [0u8; 32];
                                arr.copy_from_slice(&bytes);
                                match crate::types::PublicKey::from_bytes(&arr) {
                                    Ok(pk) => match runtime.remove_authorized_signer(pk) {
                                        Ok(true) => respond_json(
                                            request,
                                            200,
                                            serde_json::json!({
                                                "removed": pk_hex,
                                                "signers": runtime.list_authorized_signers()
                                            })
                                            .to_string(),
                                        ),
                                        Ok(false) => respond_json(
                                            request,
                                            404,
                                            serde_json::json!({"error": "signer not found"})
                                                .to_string(),
                                        ),
                                        Err(e) => respond_json(
                                            request,
                                            500,
                                            serde_json::json!({"error": e.to_string()}).to_string(),
                                        ),
                                    },
                                    Err(e) => respond_json(
                                        request,
                                        400,
                                        serde_json::json!({"error": format!("Invalid key: {}", e)})
                                            .to_string(),
                                    ),
                                }
                            }
                            _ => respond_json(
                                request,
                                400,
                                serde_json::json!({"error": "Invalid hex public key"}).to_string(),
                            ),
                        }
                    } else if is_checkpoint_endpoint {
                        // POST /api/v1/oracle/checkpoint
                        // ChronoNode submits tip/coverage/root; BaaLS assigns the timestamp and
                        // monotonic nonce, signs the EIP-712 checkpoint with the separate
                        // checkpoint key, persists the feed, and returns the signature.
                        let body = match read_request_body(&mut request) {
                            Ok(body) => body,
                            Err(e) => {
                                respond_json(
                                    request,
                                    e.status(),
                                    serde_json::json!({"error": e.to_string()}).to_string(),
                                );
                                continue;
                            }
                        };
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                use crate::checkpoint::{
                                    checkpoint_digest, checkpoint_domain_from_env,
                                    checkpoint_safe_signer_from_env,
                                    checkpoint_signing_key_from_env, checkpoint_storage_key,
                                    latest_checkpoint_storage_key, sign_checkpoint,
                                    sign_checkpoint_safe, signer_address, StoredCheckpoint,
                                    ZkCheckpoint,
                                };
                                use crate::oracle::oracle_namespace_id;
                                use crate::ContractId;

                                let mut checkpoint: ZkCheckpoint = serde_json::from_str(&body)
                                    .map_err(|e| format!("invalid checkpoint JSON: {}", e))?;
                                if checkpoint.source_chain_id.is_empty() {
                                    return Err("missing source_chain_id".into());
                                }
                                if checkpoint.source_chain_id.len() > 32 {
                                    return Err("source_chain_id is longer than 32 bytes".into());
                                }
                                if checkpoint.tip_height != checkpoint.indexed_height {
                                    return Err(
                                        "tip_height must equal indexed_height in v2.0".into()
                                    );
                                }
                                if checkpoint.indexed_from_height > checkpoint.indexed_height {
                                    return Err(
                                        "indexed_from_height is after indexed_height".into()
                                    );
                                }
                                // Validates the 32-byte tip/root hex and non-zero values.
                                checkpoint.checkpoint_time = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);

                                let ns_id = ContractId::from_bytes(&oracle_namespace_id());
                                let latest_key =
                                    latest_checkpoint_storage_key(&checkpoint.source_chain_id);
                                let latest_nonce = runtime
                                    .storage()
                                    .contract_storage_read(&ns_id, &latest_key)?
                                    .and_then(|raw| {
                                        serde_json::from_slice::<StoredCheckpoint>(&raw).ok()
                                    })
                                    .map(|stored| stored.checkpoint.nonce)
                                    .unwrap_or(0);
                                checkpoint.nonce = latest_nonce.saturating_add(1);

                                let domain = checkpoint_domain_from_env()?;
                                let digest = checkpoint_digest(&domain, &checkpoint)?;
                                let (signature_bytes, signer_hex) =
                                    if let Some(safe) = checkpoint_safe_signer_from_env()? {
                                        (
                                            sign_checkpoint_safe(&safe, domain.chain_id, &digest)?,
                                            safe.address_hex(),
                                        )
                                    } else {
                                        let signing_key = checkpoint_signing_key_from_env()?;
                                        let signature = sign_checkpoint(&signing_key, &digest)?;
                                        (signature.to_vec(), signer_address(&signing_key))
                                    };
                                let stored = StoredCheckpoint {
                                    checkpoint: checkpoint.clone(),
                                    signature: format!("0x{}", hex::encode(signature_bytes)),
                                    signer: signer_hex,
                                    digest: format!("0x{}", hex::encode(digest)),
                                };

                                let value = serde_json::to_vec(&stored)?;
                                runtime.storage().contract_storage_write(
                                    &ns_id,
                                    &checkpoint_storage_key(
                                        &checkpoint.source_chain_id,
                                        checkpoint.nonce,
                                    ),
                                    &value,
                                )?;
                                runtime.storage().contract_storage_write(
                                    &ns_id,
                                    &latest_key,
                                    &value,
                                )?;

                                Ok(serde_json::json!({
                                    "checkpoint": stored.checkpoint,
                                    "signature": stored.signature,
                                    "signer": stored.signer,
                                    "digest": stored.digest,
                                }))
                            })();
                        match response_json {
                            Ok(value) => respond_json(request, 200, value.to_string()),
                            Err(e) => respond_json(
                                request,
                                400,
                                serde_json::json!({"error": e.to_string()}).to_string(),
                            ),
                        }
                    } else if request.method() == &Method::Get
                        && request_url_str.starts_with("/api/v1/oracle/checkpoint/latest/")
                    {
                        // GET /api/v1/oracle/checkpoint/latest/{chain}
                        // Read-only feed for monitors and independent-indexer evidence collectors.
                        let chain = &request_url_str["/api/v1/oracle/checkpoint/latest/".len()..];
                        let response_json =
                            (|| -> Result<Option<serde_json::Value>, Box<dyn std::error::Error>> {
                                use crate::checkpoint::{
                                    latest_checkpoint_storage_key, StoredCheckpoint,
                                };
                                use crate::oracle::oracle_namespace_id;
                                use crate::ContractId;

                                if chain.is_empty()
                                    || chain.len() > 32
                                    || !chain.is_ascii()
                                    || chain.contains('/')
                                {
                                    return Err("invalid chain id".into());
                                }
                                let ns_id = ContractId::from_bytes(&oracle_namespace_id());
                                let key = latest_checkpoint_storage_key(chain);
                                match runtime.storage().contract_storage_read(&ns_id, &key)? {
                                    Some(raw) => {
                                        let stored: StoredCheckpoint = serde_json::from_slice(&raw)?;
                                        Ok(Some(serde_json::to_value(&stored)?))
                                    }
                                    None => Ok(None),
                                }
                            })();
                        match response_json {
                            Ok(Some(value)) => respond_json(request, 200, value.to_string()),
                            Ok(None) => respond_json(
                                request,
                                404,
                                serde_json::json!({"error": "checkpoint not found"}).to_string(),
                            ),
                            Err(e) => respond_json(
                                request,
                                400,
                                serde_json::json!({"error": e.to_string()}).to_string(),
                            ),
                        }
                    } else if is_oracle_endpoint {
                        // K.2 — POST /api/v1/oracle/attest
                        // ChronoNode submits a DormancyProof; BaaLS verifies the ChronoNode
                        // ed25519 signature, counter-signs with the node key, stores in the
                        // oracle namespace, and returns the OracleAttestation.
                        let body = match read_request_body(&mut request) {
                            Ok(body) => body,
                            Err(e) => {
                                respond_json(
                                    request,
                                    e.status(),
                                    serde_json::json!({"error": e.to_string()}).to_string(),
                                );
                                continue;
                            }
                        };
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                use crate::oracle::{
                                    attestation_storage_key, chain_index_key, chains_storage_key,
                                    oracle_namespace_id, sign_attestation, DormancyProof,
                                };
                                use crate::ContractId;

                                let proof: DormancyProof = serde_json::from_str(&body)
                                    .map_err(|e| format!("invalid proof JSON: {}", e))?;

                                if proof.version.is_empty() {
                                    return Err("missing version".into());
                                }
                                if proof.chain_id.is_empty() {
                                    return Err("missing chain_id".into());
                                }
                                if proof.address.is_empty() {
                                    return Err("missing address".into());
                                }

                                // Verify ChronoNode's signature on the proof (required) and
                                // require the signer to be in the configured operator allowlist.
                                proof
                                    .verify_chrononode_signature_with_allowlist(
                                        &allowed_oracle_signers,
                                    )
                                    .map_err(|e| format!("ChronoNode signature invalid: {}", e))?;

                                proof
                                    .validate_dormancy_threshold()
                                    .map_err(|e| format!("dormancy threshold invalid: {}", e))?;

                                proof
                                    .validate_zk_v2()
                                    .map_err(|e| format!("zk v2 proof invalid: {}", e))?;

                                let ns_id = ContractId::from_bytes(&oracle_namespace_id());
                                let storage_key =
                                    attestation_storage_key(&proof.chain_id, &proof.address);
                                if let Some(existing_raw) =
                                    runtime.storage().contract_storage_read(&ns_id, &storage_key)?
                                {
                                    if let Ok(existing) =
                                        serde_json::from_slice::<crate::oracle::OracleAttestation>(
                                            &existing_raw,
                                        )
                                    {
                                        if existing.proof.current_block >= proof.current_block {
                                            return Err(format!(
                                                "attestation already exists for {}:{} at block {}",
                                                proof.chain_id,
                                                proof.address,
                                                existing.proof.current_block
                                            )
                                            .into());
                                        }
                                    }
                                }

                                // Get current BaaLS chain anchor
                                let (block_index, block_hash) = runtime
                                    .storage()
                                    .get_latest_block()?
                                    .map(|b| (b.index, b.hash))
                                    .unwrap_or((0, [0u8; 32]));

                                // Sign with BaaLS node key
                                let attestation = sign_attestation(
                                    proof.clone(),
                                    &node_signing_key,
                                    block_index,
                                    block_hash,
                                );

                                // Persist in oracle namespace (contract storage)
                                let ns_id = ContractId::from_bytes(&oracle_namespace_id());
                                let storage_key =
                                    attestation_storage_key(&proof.chain_id, &proof.address);
                                let storage_val = serde_json::to_vec(&attestation)?;
                                runtime.storage().contract_storage_write(
                                    &ns_id,
                                    &storage_key,
                                    &storage_val,
                                )?;

                                // Update chain address index (append-only list of attested addresses)
                                let index_key = chain_index_key(&proof.chain_id);
                                let existing = runtime
                                    .storage()
                                    .contract_storage_read(&ns_id, &index_key)?
                                    .unwrap_or_default();
                                let mut addresses: Vec<String> = if existing.is_empty() {
                                    vec![]
                                } else {
                                    serde_json::from_slice(&existing).unwrap_or_default()
                                };
                                if !addresses.contains(&proof.address) {
                                    addresses.push(proof.address.clone());
                                    runtime.storage().contract_storage_write(
                                        &ns_id,
                                        &index_key,
                                        &serde_json::to_vec(&addresses)?,
                                    )?;
                                }

                                // Update global chain registry for submitter discovery.
                                let chains_key = chains_storage_key();
                                let existing_chains = runtime
                                    .storage()
                                    .contract_storage_read(&ns_id, &chains_key)?
                                    .unwrap_or_default();
                                let mut chains: Vec<String> = if existing_chains.is_empty() {
                                    vec![]
                                } else {
                                    serde_json::from_slice(&existing_chains).unwrap_or_default()
                                };
                                if !chains.contains(&proof.chain_id) {
                                    chains.push(proof.chain_id.clone());
                                    runtime.storage().contract_storage_write(
                                        &ns_id,
                                        &chains_key,
                                        &serde_json::to_vec(&chains)?,
                                    )?;
                                }

                                info!(
                                "[ORACLE] Attested dormancy: chain={} addr={} since_block={} at_baals_block={}",
                                proof.chain_id, proof.address, proof.dormant_since_block, block_index
                            );

                                Ok(serde_json::json!({
                                    "status": "ok",
                                    "attestation": serde_json::to_value(&attestation)?,
                                }))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (400, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && request_url_str.starts_with("/api/v1/oracle/attestations/")
                    {
                        // K.3 — GET /api/v1/oracle/attestations/{chain_id}/{address}
                        // OR    GET /api/v1/oracle/attestations/{chain_id}  (list all for chain)
                        let suffix = &request_url_str["/api/v1/oracle/attestations/".len()..];
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                use crate::oracle::{
                                    attestation_storage_key, chain_index_key, oracle_namespace_id,
                                    OracleAttestation,
                                };
                                use crate::ContractId;

                                let ns_id = ContractId::from_bytes(&oracle_namespace_id());

                                // suffix is either "chain_id/address" or just "chain_id"
                                if let Some(slash) = suffix.find('/') {
                                    let chain_id = &suffix[..slash];
                                    let address = &suffix[slash + 1..];
                                    let key = attestation_storage_key(chain_id, address);
                                    let raw = runtime
                                        .storage()
                                        .contract_storage_read(&ns_id, &key)?
                                        .ok_or("attestation not found")?;
                                    let attestation: OracleAttestation =
                                        serde_json::from_slice(&raw)?;
                                    Ok(serde_json::json!({ "attestation": attestation }))
                                } else {
                                    // List all attested addresses for this chain
                                    let chain_id = suffix;
                                    let index_key = chain_index_key(chain_id);
                                    let existing = runtime
                                        .storage()
                                        .contract_storage_read(&ns_id, &index_key)?
                                        .unwrap_or_default();
                                    let addresses: Vec<String> = if existing.is_empty() {
                                        vec![]
                                    } else {
                                        serde_json::from_slice(&existing).unwrap_or_default()
                                    };
                                    let mut attestations = Vec::new();
                                    for addr in &addresses {
                                        let key = attestation_storage_key(chain_id, addr);
                                        if let Some(raw) =
                                            runtime.storage().contract_storage_read(&ns_id, &key)?
                                        {
                                            if let Ok(a) =
                                                serde_json::from_slice::<OracleAttestation>(&raw)
                                            {
                                                attestations.push(serde_json::to_value(&a)?);
                                            }
                                        }
                                    }
                                    Ok(serde_json::json!({
                                        "chain_id": chain_id,
                                        "count": attestations.len(),
                                        "attestations": attestations,
                                    }))
                                }
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (404, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && request_url_str.starts_with("/api/v1/oracle/attestations")
                    {
                        // K.4 — GET /api/v1/oracle/attestations?status=pending
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                use crate::oracle::{
                                    attestation_storage_key, chain_index_key, chains_storage_key,
                                    oracle_namespace_id, OracleAttestation,
                                };
                                use crate::ContractId;

                                let ns_id = ContractId::from_bytes(&oracle_namespace_id());

                                let query_string = request_url_str.split('?').nth(1).unwrap_or("");
                                let status_filter = query_string
                                    .split('&')
                                    .find(|p| p.starts_with("status="))
                                    .and_then(|p| p.split('=').nth(1));

                                let chains_raw = runtime
                                    .storage()
                                    .contract_storage_read(&ns_id, &chains_storage_key())?;
                                let chain_ids: Vec<String> = chains_raw
                                    .map(|r| serde_json::from_slice(&r).unwrap_or_default())
                                    .unwrap_or_default();

                                let mut all_attestations = Vec::new();
                                for chain_id in chain_ids {
                                    let index_key = chain_index_key(&chain_id);
                                    let existing = runtime
                                        .storage()
                                        .contract_storage_read(&ns_id, &index_key)?
                                        .unwrap_or_default();
                                    let addresses: Vec<String> = if existing.is_empty() {
                                        vec![]
                                    } else {
                                        serde_json::from_slice(&existing).unwrap_or_default()
                                    };
                                    for addr in &addresses {
                                        let key = attestation_storage_key(&chain_id, addr);
                                        if let Some(raw) =
                                            runtime.storage().contract_storage_read(&ns_id, &key)?
                                        {
                                            if let Ok(a) =
                                                serde_json::from_slice::<OracleAttestation>(&raw)
                                            {
                                                if let Some(filter) = status_filter {
                                                    let attestation_status = a
                                                        .error
                                                        .as_ref()
                                                        .map(|_| "failed")
                                                        .unwrap_or("confirmed");
                                                    if attestation_status != filter {
                                                        continue;
                                                    }
                                                }
                                                all_attestations.push(serde_json::to_value(&a)?);
                                            }
                                        }
                                    }
                                }
                                Ok(serde_json::json!({
                                    "count": all_attestations.len(),
                                    "attestations": all_attestations,
                                }))
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (400, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Get
                        && request_url_str.starts_with("/api/v1/oracle/claims/")
                    {
                        // K.5 — GET /api/v1/oracle/claims/{claim_id}
                        let claim_id = &request_url_str["/api/v1/oracle/claims/".len()..];
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                use crate::oracle::{
                                    attestation_storage_key, chain_index_key, chains_storage_key,
                                    oracle_namespace_id, OracleAttestation,
                                };
                                use crate::ContractId;

                                let ns_id = ContractId::from_bytes(&oracle_namespace_id());
                                let chains_raw = runtime
                                    .storage()
                                    .contract_storage_read(&ns_id, &chains_storage_key())?;
                                let chain_ids: Vec<String> = chains_raw
                                    .map(|r| serde_json::from_slice(&r).unwrap_or_default())
                                    .unwrap_or_default();

                                for chain_id in chain_ids {
                                    let index_key = chain_index_key(&chain_id);
                                    let existing = runtime
                                        .storage()
                                        .contract_storage_read(&ns_id, &index_key)?
                                        .unwrap_or_default();
                                    let addresses: Vec<String> = if existing.is_empty() {
                                        vec![]
                                    } else {
                                        serde_json::from_slice(&existing).unwrap_or_default()
                                    };
                                    for addr in &addresses {
                                        let key = attestation_storage_key(&chain_id, addr);
                                        if let Some(raw) =
                                            runtime.storage().contract_storage_read(&ns_id, &key)?
                                        {
                                            if let Ok(a) =
                                                serde_json::from_slice::<OracleAttestation>(&raw)
                                            {
                                                if a.claim_id.as_deref() == Some(claim_id)
                                                    || a.attestation_id == claim_id
                                                {
                                                    return Ok(
                                                        serde_json::json!({ "attestation": a }),
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                                Err("claim not found".into())
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (404, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else if request.method() == &Method::Post
                        && request_url_str.starts_with("/api/v1/oracle/claims/")
                        && request_url_str.ends_with("/retry")
                    {
                        // K.6 — POST /api/v1/oracle/claims/{claim_id}/retry
                        let claim_id = &request_url_str["/api/v1/oracle/claims/".len()..];
                        let claim_id = claim_id.trim_end_matches("/retry");
                        let response_json =
                            (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
                                use crate::oracle::{
                                    attestation_storage_key, chain_index_key, chains_storage_key,
                                    oracle_namespace_id, OracleAttestation,
                                };
                                use crate::ContractId;

                                let ns_id = ContractId::from_bytes(&oracle_namespace_id());
                                let chains_raw = runtime
                                    .storage()
                                    .contract_storage_read(&ns_id, &chains_storage_key())?;
                                let chain_ids: Vec<String> = chains_raw
                                    .map(|r| serde_json::from_slice(&r).unwrap_or_default())
                                    .unwrap_or_default();

                                for chain_id in chain_ids {
                                    let index_key = chain_index_key(&chain_id);
                                    let existing = runtime
                                        .storage()
                                        .contract_storage_read(&ns_id, &index_key)?
                                        .unwrap_or_default();
                                    let addresses: Vec<String> = if existing.is_empty() {
                                        vec![]
                                    } else {
                                        serde_json::from_slice(&existing).unwrap_or_default()
                                    };
                                    for addr in &addresses {
                                        let key = attestation_storage_key(&chain_id, addr);
                                        if let Some(raw) =
                                            runtime.storage().contract_storage_read(&ns_id, &key)?
                                        {
                                            if let Ok(mut a) =
                                                serde_json::from_slice::<OracleAttestation>(&raw)
                                            {
                                                if a.claim_id.as_deref() == Some(claim_id)
                                                    || a.attestation_id == claim_id
                                                {
                                                    a.error = None;
                                                    a.evm_tx_hash = None;
                                                    let storage_val = serde_json::to_vec(&a)?;
                                                    runtime.storage().contract_storage_write(
                                                        &ns_id,
                                                        &key,
                                                        &storage_val,
                                                    )?;
                                                    return Ok(serde_json::json!({
                                                        "status": "queued_for_retry",
                                                        "claim_id": claim_id,
                                                    }));
                                                }
                                            }
                                        }
                                    }
                                }
                                Err("claim not found".into())
                            })();
                        let (status, body) = match response_json {
                            Ok(json) => (200, json.to_string()),
                            Err(e) => {
                                (404, serde_json::json!({"error": e.to_string()}).to_string())
                            }
                        };
                        respond_json(request, status, body);
                    } else {
                        let _ = request.respond(
                            Response::from_string("Not Found").with_status_code(StatusCode(404)),
                        );
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    error!("Health endpoint receive error: {}", e);
                    break;
                }
            }
        }
    });

    Ok(())
}

pub fn handle_node(
    action: NodeCommands,
    json: bool,
    backend: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    match action {
        NodeCommands::Start {
            config,
            data_dir,
            port,
            daemon,
            foreground_internal,
            peer,
            listen,
            mdns: _mdns,
        } => {
            if daemon && !foreground_internal {
                #[cfg(windows)]
                {
                    #[link(name = "kernel32")]
                    extern "system" {
                        fn GetStdHandle(nStdHandle: i32) -> *mut std::ffi::c_void;
                        fn SetHandleInformation(
                            hObject: *mut std::ffi::c_void,
                            dwMask: u32,
                            dwFlags: u32,
                        ) -> i32;
                    }
                    const STD_OUTPUT_HANDLE: i32 = -11;
                    const STD_ERROR_HANDLE: i32 = -12;
                    const HANDLE_FLAG_INHERIT: u32 = 1;
                    unsafe {
                        let stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);
                        if !stdout_handle.is_null()
                            && stdout_handle != -1isize as *mut std::ffi::c_void
                        {
                            SetHandleInformation(stdout_handle, HANDLE_FLAG_INHERIT, 0);
                        }
                        let stderr_handle = GetStdHandle(STD_ERROR_HANDLE);
                        if !stderr_handle.is_null()
                            && stderr_handle != -1isize as *mut std::ffi::c_void
                        {
                            SetHandleInformation(stderr_handle, HANDLE_FLAG_INHERIT, 0);
                        }
                    }
                }
                std::fs::create_dir_all(&data_dir)?;
                let exe = std::env::current_exe()?;
                let mut cmd = std::process::Command::new(exe);
                cmd.arg("node")
                    .arg("start")
                    .arg("--data-dir")
                    .arg(&data_dir)
                    .arg("--storage-backend")
                    .arg(backend)
                    .arg("--listen")
                    .arg(&listen)
                    .arg("--foreground-internal");
                // Forward an explicit --port only; otherwise the child
                // re-resolves the same precedence chain (flag > BAALS_PORT
                // env > config file > 18080) on its own.
                if let Some(p) = port {
                    cmd.arg("--port").arg(p.to_string());
                }
                if let Some(cfg) = &config {
                    cmd.arg("--config").arg(cfg);
                }
                for p in &peer {
                    cmd.arg("--peer").arg(p);
                }
                if _mdns {
                    cmd.arg("--mdns");
                }

                let stdout_file = std::fs::File::create(data_dir.join("node-out.txt"))?;
                let stderr_file = std::fs::File::create(data_dir.join("node-err.txt"))?;
                let child = cmd
                    .stdin(std::process::Stdio::null())
                    .stdout(stdout_file)
                    .stderr(stderr_file)
                    .spawn()?;

                let pid_path = node_pid_path(&data_dir);
                let pid_info = wait_for_pid_file(&pid_path, std::time::Duration::from_secs(5))?;
                let daemon_pid = pid_info.as_ref().map(|p| p.pid);

                return Ok(text_or_json(
                    json,
                    &format!(
                        "Node daemon start requested (launcher pid {}, node pid {:?})",
                        child.id(),
                        daemon_pid
                    ),
                    serde_json::json!({
                        "status": "daemon_start_requested",
                        "launcher_pid": child.id(),
                        "node_pid": daemon_pid,
                        "data_dir": data_dir
                    }),
                ));
            }

            let cfg = Config::load(config.as_deref())
                .map_err(|e| format!("Failed to load config: {}", e))?;
            // Port precedence: explicit --port flag > BAALS_PORT env >
            // config file `node.port` > default 18080. The env/file/default
            // tail is already folded into cfg.node.port by default_node_port,
            // so an absent flag simply honors the loaded config.
            let port = port.unwrap_or(cfg.node.port);
            info!("Starting BaaLS node on port {} data={:?}", port, data_dir);
            if !cfg.network.tls_enabled && (!peer.is_empty() || _mdns) {
                log::warn!(
                    "Plain (non-TLS) P2P networking is insecure. \
                     Configure network.tls_enabled=true and provide TLS certs \
                     for production deployments."
                );
            }
            std::fs::create_dir_all(&data_dir)?;
            let pid_path = node_pid_path(&data_dir);
            let stop_path = node_stop_path(&data_dir);

            if let Some(pid_info) = read_pid_info(&pid_path)? {
                if is_pid_running(pid_info.pid) {
                    return Err(format!(
                        "Node already running (pid {}) for data dir {:?}",
                        pid_info.pid, data_dir
                    )
                    .into());
                }
                let _ = std::fs::remove_file(&pid_path);
            }
            if stop_path.exists() {
                std::fs::remove_file(&stop_path)?;
            }
            let started_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            write_pid_info(&pid_path, std::process::id(), started_at)?;

            #[allow(unused_variables)]
            let (runtime, node_public_key, node_signing_key) =
                build_runtime(&data_dir, &cfg, &peer, &listen, _mdns)?;

            #[cfg(not(feature = "mdns"))]
            if _mdns {
                log::warn!("--mdns flag was used but the 'mdns' cargo feature is not enabled; mDNS discovery will not work");
            }

            #[cfg(feature = "mdns")]
            if _mdns {
                use crate::sync::discovery::MdnsDiscovery;
                let p2p_port =
                    listen.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()).unwrap_or(9070);
                let discovery = MdnsDiscovery::new(node_public_key, p2p_port)
                    .map_err(|e| format!("mDNS discovery init: {}", e))?;
                discovery.start_announcing().map_err(|e| format!("mDNS announce: {}", e))?;
                if let Ok(discovered) = discovery.browse() {
                    for (addr_str, peer_port) in discovered {
                        let peer_addr = format!("{}:{}", addr_str, peer_port);
                        let _ = runtime.add_peer(&peer_addr);
                    }
                }
                let runtime_for_mdns = runtime.clone();
                std::thread::spawn(move || loop {
                    std::thread::sleep(std::time::Duration::from_secs(30));
                    if let Ok(discovered) = discovery.browse() {
                        for (addr_str, peer_port) in discovered {
                            let peer_addr = format!("{}:{}", addr_str, peer_port);
                            let _ = runtime_for_mdns.add_peer(&peer_addr);
                        }
                    }
                });
            }

            let (ws_tx, ws_rx) = crate::ws_server::create_event_bus();
            runtime.set_event_sender(ws_tx);
            let ws_bind = format!("127.0.0.1:{}", cfg.node.ws_port);
            crate::ws_server::start_ws_server(ws_bind, ws_rx, runtime.is_running_handle());
            info!("WebSocket server started on ws://127.0.0.1:{}", cfg.node.ws_port);

            // K.5 — EVMSubmitter background task
            if let Some(submitter) = crate::evm_submitter::EVMSubmitter::new(cfg.oracle.clone()) {
                let storage_for_evm = runtime.storage().clone();
                std::thread::spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("failed to build tokio runtime for EVMSubmitter");
                    rt.block_on(submitter.run(&storage_for_evm));
                });
                info!("[EVM] EVMSubmitter background task started");
            } else if cfg.oracle.enabled {
                log::warn!(
                    "[EVM] Oracle enabled but {} env var not set — EVMSubmitter disabled",
                    cfg.oracle.evm_private_key_env
                );
            }

            // L.1-L.4 — RelayWatcher background task (BaaLS relay bridge)
            if let Some(watcher) =
                crate::evm_submitter::RelayWatcher::new(cfg.relay.clone(), cfg.oracle.clone())
            {
                std::thread::spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("failed to build tokio runtime for RelayWatcher");
                    rt.block_on(watcher.run());
                });
                info!("[Relay] BridgeClaimWatcher background task started");
            } else if cfg.relay.enabled {
                log::warn!("[Relay] relay.enabled=true but watcher is misconfigured — RelayWatcher disabled");
            }

            let allowed_oracle_signers = load_oracle_signer_allowlist(&cfg)
                .map_err(|e| format!("Invalid oracle signer allowlist: {}", e))?;
            if cfg.oracle.enabled && allowed_oracle_signers.is_empty() {
                log::warn!(
                    "Oracle operator allowlist is empty: /api/v1/oracle/attest accepts any valid proof-internal ed25519 signer. Set BAALS_ORACLE_SIGNER_PUBKEYS or [oracle].oracle_signer_pubkeys."
                );
            }
            let health_bind = format!("127.0.0.1:{}", cfg.node.health_port);
            // BAALS_API_HOST lets an operator behind a reverse proxy keep the API on loopback.
            // Default stays 0.0.0.0 so existing deployments behave the same.
            let api_host = api_bind_host(std::env::var("BAALS_API_HOST").ok())?;
            let api_bind = std::net::SocketAddr::new(api_host, port).to_string();
            if cfg.network.tls_enabled {
                if cfg.node.health_port == port {
                    return Err(
                        "When TLS is enabled, node.port and node.health_port must differ so HTTP /health can remain separate from HTTPS API".into()
                    );
                }

                let cert_bytes = std::fs::read(&cfg.network.tls_cert_path).map_err(|e| {
                    format!(
                        "Failed to read TLS certificate at {}: {}",
                        cfg.network.tls_cert_path, e
                    )
                })?;
                let key_bytes = std::fs::read(&cfg.network.tls_key_path).map_err(|e| {
                    format!("Failed to read TLS private key at {}: {}", cfg.network.tls_key_path, e)
                })?;

                spawn_health_server(
                    runtime.clone(),
                    health_bind,
                    node_public_key,
                    node_signing_key.clone(),
                    None,
                    true,
                    cfg.node.ws_port,
                    allowed_oracle_signers.clone(),
                )?;
                spawn_health_server(
                    runtime.clone(),
                    api_bind.clone(),
                    node_public_key,
                    node_signing_key,
                    Some(tiny_http::SslConfig { certificate: cert_bytes, private_key: key_bytes }),
                    false,
                    cfg.node.ws_port,
                    allowed_oracle_signers,
                )?;
                info!("HTTPS API endpoint listening on https://{}", api_bind);
            } else {
                spawn_health_server(
                    runtime.clone(),
                    api_bind.clone(),
                    node_public_key,
                    node_signing_key,
                    None,
                    false,
                    cfg.node.ws_port,
                    allowed_oracle_signers,
                )?;
                info!("HTTP API endpoint listening on http://{}", api_bind);
            }
            info!("Node started. Press Ctrl+C to stop.");
            let pc_file = data_dir.join("peer_count");
            let mut heartbeat = 0u64;
            loop {
                if heartbeat.is_multiple_of(10) {
                    let _ = std::fs::write(&pc_file, runtime.sync_layer().peer_count().to_string());
                }
                if stop_path.exists() {
                    info!("Stop signal file detected at {:?}", stop_path);
                    if let Err(e) = runtime.stop() {
                        info!("Runtime stop returned: {}", e);
                    }
                    let _ = std::fs::remove_file(&stop_path);
                    let _ = std::fs::remove_file(&pid_path);
                    return Ok(text_or_json(
                        json,
                        "Node stopped by signal file",
                        serde_json::json!({"status": "stopped", "reason": "signal_file"}),
                    ));
                }

                std::thread::sleep(std::time::Duration::from_secs(1));
                heartbeat += 1;

                if heartbeat.is_multiple_of(10) {
                    let state = runtime.get_chain_state()?;
                    info!(
                        "Block height: {}, mempool: {}",
                        state.latest_block_index,
                        runtime.get_pending_transactions()?.len()
                    );
                }
            }
        }
        NodeCommands::Stop { data_dir } => {
            let stop_path = node_stop_path(&data_dir);
            let pid_path = node_pid_path(&data_dir);
            std::fs::create_dir_all(&data_dir)?;
            let pid_info = read_pid_info(&pid_path)?;
            let pid = pid_info.as_ref().map(|p| p.pid.to_string());
            if let Some(pid_info) = &pid_info {
                if !is_pid_running(pid_info.pid) {
                    let _ = std::fs::remove_file(&pid_path);
                    let _ = std::fs::remove_file(&stop_path);
                    return Ok(text_or_json(
                        json,
                        "Node already stopped (cleaned stale pid file)",
                        serde_json::json!({
                            "status": "already_stopped",
                            "data_dir": data_dir,
                            "pid_hint": pid,
                        }),
                    ));
                }
            }
            std::fs::write(
                &stop_path,
                format!("{}", SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()),
            )?;
            info!("Stop signal file written to {:?}", stop_path);
            Ok(text_or_json(
                json,
                "Node stop requested",
                serde_json::json!({"status": "stop_requested", "data_dir": data_dir, "pid_hint": pid}),
            ))
        }
        NodeCommands::Status { data_dir } => {
            let pid_path = node_pid_path(&data_dir);
            let pid_info = read_pid_info(&pid_path)?;
            let running = pid_info.as_ref().map(|p| is_pid_running(p.pid)).unwrap_or(false);

            let default_chain = crate::ChainState {
                latest_block_hash: [0u8; 32],
                latest_block_index: 0,
                accounts_root_hash: [0u8; 32],
                total_supply: 0,
            };
            let storage_res: Result<AnyStorage, Box<dyn std::error::Error>> = match backend {
                "redb" => RedbStorage::new(&data_dir).map(AnyStorage::Redb).map_err(|e| e.into()),
                #[cfg(feature = "rocks")]
                "rocks" | "rocksdb" => {
                    RocksDbStorage::new(&data_dir).map(AnyStorage::Rocks).map_err(|e| e.into())
                }
                _ => SledStorage::new(&data_dir).map(AnyStorage::Sled).map_err(|e| e.into()),
            };

            let (chain, mempool, storage_locked) = match storage_res {
                Ok(storage) => {
                    let chain =
                        storage.get_chain_state().ok().flatten().unwrap_or(default_chain.clone());
                    let mempool =
                        storage.get_pending_transactions().map(|txs| txs.len()).unwrap_or(0);
                    (chain, mempool, false)
                }
                Err(_) => (default_chain.clone(), 0, true),
            };
            let uptime_seconds = if running {
                pid_info
                    .as_ref()
                    .and_then(|p| p.started_at)
                    .and_then(|started| {
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .ok()
                            .map(|now| now.as_secs().saturating_sub(started))
                    })
                    .unwrap_or(0)
            } else {
                0
            };
            let status = NodeStatus {
                running,
                chain_height: chain.latest_block_index,
                latest_block_hash: hex::encode(chain.latest_block_hash),
                mempool_size: mempool,
                peer_count: std::fs::read_to_string(data_dir.join("peer_count"))
                    .ok()
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .unwrap_or(0),
                uptime_seconds,
            };
            Ok(text_or_json(
                json,
                &format!(
                    "Height: {} | Mempool: {} | Peers: {} | Uptime: {}s | Latest: {}{}",
                    status.chain_height,
                    status.mempool_size,
                    status.peer_count,
                    status.uptime_seconds,
                    status.latest_block_hash,
                    if storage_locked { " | Storage: locked" } else { "" }
                ),
                if storage_locked {
                    serde_json::json!({
                        "running": status.running,
                        "chain_height": status.chain_height,
                        "latest_block_hash": status.latest_block_hash,
                        "mempool_size": status.mempool_size,
                        "peer_count": status.peer_count,
                        "uptime_seconds": status.uptime_seconds,
                        "storage_locked": true
                    })
                } else {
                    serde_json::to_value(&status)?
                },
            ))
        }
        NodeCommands::Config { action } => handle_config(action, json),
        NodeCommands::Backup { data_dir, output } => {
            let storage: AnyStorage = match backend {
                "redb" => AnyStorage::Redb(RedbStorage::new(&data_dir).map_err(|e| e.to_string())?),
                #[cfg(feature = "rocks")]
                "rocks" | "rocksdb" => {
                    AnyStorage::Rocks(RocksDbStorage::new(&data_dir).map_err(|e| e.to_string())?)
                }
                _ => AnyStorage::Sled(SledStorage::new(&data_dir)?),
            };
            storage.backup_to(&output)?;
            Ok(text_or_json(
                json,
                &format!("Backup saved to {:?}", output),
                serde_json::json!({"status": "backup_complete", "output": output.to_string_lossy()}),
            ))
        }
        NodeCommands::Restore { data_dir, input } => {
            let storage: AnyStorage = match backend {
                "redb" => AnyStorage::Redb(RedbStorage::new(&data_dir).map_err(|e| e.to_string())?),
                #[cfg(feature = "rocks")]
                "rocks" | "rocksdb" => {
                    AnyStorage::Rocks(RocksDbStorage::new(&data_dir).map_err(|e| e.to_string())?)
                }
                _ => AnyStorage::Sled(SledStorage::new(&data_dir)?),
            };
            storage.restore_from(&input)?;
            Ok(text_or_json(
                json,
                &format!("Restored from {:?}", input),
                serde_json::json!({"status": "restore_complete", "input": input.to_string_lossy()}),
            ))
        }
    }
}

fn handle_config(action: ConfigCommands, json: bool) -> Result<String, Box<dyn std::error::Error>> {
    use crate::config::{generate_default_config, Config};
    match action {
        ConfigCommands::Init { output } => {
            let _cfg = generate_default_config(&output)?;
            Ok(text_or_json(
                json,
                &format!("Config written to {:?}", output),
                serde_json::json!({"status": "ok", "path": output.to_string_lossy()}),
            ))
        }
        ConfigCommands::Set { key, value } => {
            let config_path = std::path::PathBuf::from("config.toml");
            let mut cfg = if config_path.exists() {
                Config::from_file(&config_path)?
            } else {
                Config::default()
            };
            cfg.set(&key, &value)?;
            cfg.save(&config_path)?;
            Ok(text_or_json(
                json,
                &format!("Set {} = {}", key, value),
                serde_json::json!({"status": "ok", "key": key, "value": value}),
            ))
        }
    }
}

/// Resolve the API bind host from `BAALS_API_HOST`: unset or empty means `0.0.0.0`; anything
/// else must be an IP address, so a typo fails at startup instead of binding somewhere else.
fn api_bind_host(value: Option<String>) -> Result<std::net::IpAddr, String> {
    match value.as_deref().map(str::trim) {
        None | Some("") => Ok(std::net::IpAddr::from([0, 0, 0, 0])),
        Some(v) => {
            v.parse().map_err(|_| format!("BAALS_API_HOST must be an IP address, got {v:?}"))
        }
    }
}

#[cfg(test)]
mod api_bind_host_tests {
    use super::api_bind_host;

    #[test]
    fn defaults_to_all_interfaces() {
        assert_eq!(api_bind_host(None).unwrap().to_string(), "0.0.0.0");
        assert_eq!(api_bind_host(Some(" ".into())).unwrap().to_string(), "0.0.0.0");
    }

    #[test]
    fn accepts_loopback() {
        assert_eq!(api_bind_host(Some("127.0.0.1".into())).unwrap().to_string(), "127.0.0.1");
        assert_eq!(api_bind_host(Some("::1".into())).unwrap().to_string(), "::1");
    }

    #[test]
    fn rejects_hostnames() {
        assert!(api_bind_host(Some("localhost".into())).is_err());
    }
}

/// Largest POST body for endpoints that carry a signed transaction or contract code. A deploy
/// may carry up to 10 MiB of WASM (`contracts.rs`), and the transaction JSON encodes each byte
/// as a decimal number plus a comma (up to 4 characters), so 40 MiB plus room for the other
/// fields. The API serves one request at a time, so this also bounds the memory a body can use.
const MAX_TX_BODY_BYTES: usize = 42 * 1024 * 1024;

/// Largest POST body for every other endpoint (auth, accounts, peers, admin, oracle).
const MAX_SMALL_BODY_BYTES: usize = 1024 * 1024;

/// The body size limit for a request URL.
fn max_body_bytes(url: &str) -> usize {
    let path = url.split('?').next().unwrap_or(url);
    match path {
        "/tx/submit"
        | "/api/v1/transactions"
        | "/contract/deploy"
        | "/api/v1/contracts/deploy"
        | "/contract/call"
        | "/api/v1/contracts/invoke"
        | "/contract/query"
        | "/api/v1/contracts/call"
        | "/api/v1/contracts/estimate-gas" => MAX_TX_BODY_BYTES,
        _ => MAX_SMALL_BODY_BYTES,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum BodyReadError {
    TooLarge { limit: usize },
    Invalid(String),
}

impl BodyReadError {
    fn status(&self) -> u16 {
        match self {
            BodyReadError::TooLarge { .. } => 413,
            BodyReadError::Invalid(_) => 400,
        }
    }
}

impl std::fmt::Display for BodyReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BodyReadError::TooLarge { limit } => {
                write!(f, "request body too large (limit {limit} bytes)")
            }
            BodyReadError::Invalid(e) => write!(f, "could not read request body: {e}"),
        }
    }
}

/// Read a request body of at most `limit` bytes. A declared `Content-Length` over the limit is
/// refused before anything is read, and the read itself stops one byte past the limit, so a
/// chunked or mislabelled body cannot grow past it either.
fn read_capped_body<R: std::io::Read>(
    reader: R,
    declared_len: Option<usize>,
    limit: usize,
) -> Result<String, BodyReadError> {
    use std::io::Read;
    if declared_len.is_some_and(|len| len > limit) {
        return Err(BodyReadError::TooLarge { limit });
    }
    let mut buf = Vec::with_capacity(declared_len.unwrap_or(0).min(limit));
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| BodyReadError::Invalid(e.to_string()))?;
    if buf.len() > limit {
        return Err(BodyReadError::TooLarge { limit });
    }
    String::from_utf8(buf).map_err(|e| BodyReadError::Invalid(e.to_string()))
}

/// Read a tiny_http request body under the limit for its URL.
fn read_request_body(request: &mut tiny_http::Request) -> Result<String, BodyReadError> {
    let limit = max_body_bytes(request.url());
    let declared = request.body_length();
    read_capped_body(request.as_reader(), declared, limit)
}

#[cfg(test)]
mod body_limit_tests {
    use super::*;

    #[test]
    fn transaction_endpoints_get_the_large_limit() {
        assert_eq!(max_body_bytes("/api/v1/transactions"), MAX_TX_BODY_BYTES);
        assert_eq!(max_body_bytes("/tx/submit?x=1"), MAX_TX_BODY_BYTES);
        assert_eq!(max_body_bytes("/api/v1/contracts/deploy"), MAX_TX_BODY_BYTES);
        assert_eq!(max_body_bytes("/api/v1/auth/token"), MAX_SMALL_BODY_BYTES);
        assert_eq!(max_body_bytes("/api/v1/oracle/attest"), MAX_SMALL_BODY_BYTES);
        assert_eq!(max_body_bytes("/anything-else"), MAX_SMALL_BODY_BYTES);
    }

    #[test]
    fn largest_deploy_transaction_fits_the_limit() {
        // A 10 MiB contract of 0xFF bytes is the worst case for the JSON number encoding.
        let key = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let sender = crate::PublicKey::from(key.verifying_key());
        let mut tx = crate::Transaction {
            hash: [0u8; 32],
            sender,
            nonce: 1,
            timestamp: 1,
            recipient: crate::Address::Wallet(sender),
            payload: crate::TransactionPayload::ContractDeploy {
                wasm_bytes: vec![0xFF; 10 * 1024 * 1024],
                init_payload: None,
            },
            signature: crate::TransactionSignature::from_bytes(&[0u8; 64]).unwrap(),
            gas_limit: 10_000_000,
            gas_price: 1,
            priority: 0,
            metadata: None,
            chain_id: 1,
        };
        tx.hash = tx.calculate_hash().unwrap();
        tx.sign(&key).unwrap();
        let json = serde_json::to_string(&tx).unwrap();
        assert!(json.len() <= MAX_TX_BODY_BYTES, "{} > {}", json.len(), MAX_TX_BODY_BYTES);
    }

    #[test]
    fn body_at_the_limit_is_read() {
        let body = "a".repeat(64);
        assert_eq!(read_capped_body(body.as_bytes(), Some(64), 64).unwrap(), body);
        assert_eq!(read_capped_body(body.as_bytes(), None, 64).unwrap(), body);
    }

    #[test]
    fn declared_length_over_the_limit_is_refused_before_reading() {
        struct Unreadable;
        impl std::io::Read for Unreadable {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                panic!("body must not be read");
            }
        }
        let err = read_capped_body(Unreadable, Some(65), 64).unwrap_err();
        assert_eq!(err, BodyReadError::TooLarge { limit: 64 });
        assert_eq!(err.status(), 413);
    }

    #[test]
    fn undeclared_or_understated_body_stops_at_the_limit() {
        // Chunked bodies have no Content-Length; a lying one understates it.
        let body = vec![b'a'; 10_000];
        for declared in [None, Some(10)] {
            let err = read_capped_body(body.as_slice(), declared, 64).unwrap_err();
            assert_eq!(err.status(), 413);
        }
    }

    #[test]
    fn invalid_utf8_is_a_bad_request() {
        let err = read_capped_body([0xFFu8, 0xFE].as_slice(), None, 64).unwrap_err();
        assert_eq!(err.status(), 400);
    }
}
