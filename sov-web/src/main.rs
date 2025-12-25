use axum::{routing::get, response::Html, Json, Router, extract::State};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::path::PathBuf;
use std::fs::File;
use std::io::BufReader;
use serde::{Serialize, Deserialize};
use tokio::net::TcpStream;
use clap::Parser;

// --- ИМПОРТЫ ДЛЯ СЕРВЕРА (Rustls 0.23) ---
// Используются для настройки HTTPS слушателя для браузера
use axum_server::tls_rustls::RustlsConfig;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};

// --- ИМПОРТЫ ДЛЯ КЛИЕНТА (Rustls 0.21 через tokio-rustls 0.24) ---
// Используются для подключения к Анализатору. 
// Alias "ClientServerName" нужен, чтобы не путать с ServerName из нового rustls.
use tokio_rustls::rustls::ServerName as ClientServerName; 

// Импорты SOV
use sov_core::{CliConfig, load_cli_config, EventKind}; 
use sov_transport::tls::{TlsConfig, build_tls_connector};
use sov_transport::{MessageReader, MessageType, MessageWriter, WireMessage};

#[derive(Parser, Debug)]
struct Cli {
    #[arg(short, long, default_value = "config/operator-cli.yaml")]
    config: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LogEntry {
    pub timestamp: String,
    pub node_id: String,
    pub source: String,
    pub alert_level: String,
    pub description: String,
    pub rule_description: String,
}

type SharedState = Arc<Mutex<Vec<LogEntry>>>;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cfg: CliConfig = load_cli_config(&cli.config)?;
    
    let alerts = Arc::new(Mutex::new(Vec::new()));
    let alerts_clone = alerts.clone();
    let cfg_clone = cfg.clone();
    
    // 1. Фоновая задача: соединение с Анализатором (как Клиент)
    tokio::spawn(async move {
        loop {
            println!("🔄 [System] Подключение к Анализатору {}...", cfg_clone.server_addr);
            if let Err(e) = listen_for_remote_alerts(cfg_clone.clone(), alerts_clone.clone()).await {
                eprintln!("🔴 [System] Ошибка соединения: {}. Реконнект через 5 сек...", e);
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        }
    });

    // 2. Настройка роутера
    let app = Router::new()
        .route("/", get(index_handler))
        .route("/api/logs", get(get_logs_handler))
        .with_state(alerts);

    let addr = SocketAddr::from(([0, 0, 0, 0], 3000));

    // --- Настройка mTLS для Веб-сервера ---
    // Преобразуем String пути из конфига в PathBuf
    let ca_path = PathBuf::from(&cfg.tls.ca_path);
    let cert_path = PathBuf::from(&cfg.tls.cert_path);
    let key_path = PathBuf::from(&cfg.tls.key_path);

    println!("🔐 Настройка HTTPS mTLS...");
    
    // А. Загружаем CA (Trust Store), чтобы проверять сертификат браузера
    let mut roots = RootCertStore::empty();
    let ca_file = File::open(&ca_path)?;
    let mut ca_reader = BufReader::new(ca_file);
    // Используем rustls-pemfile версии 2.1
    for cert in rustls_pemfile::certs(&mut ca_reader) {
        roots.add(cert?)?;
    }

    // Б. Настраиваем верификатор: ТРЕБОВАТЬ клиентский сертификат
    let client_verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()?;

    // В. Загружаем наш сертификат сервера
    let cert_file = File::open(&cert_path)?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()?;

    let key_file = File::open(&key_path)?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow::anyhow!("Не удалось загрузить приватный ключ"))?;

    // Г. Собираем ServerConfig вручную для axum-server
    let server_config = ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certs, key)?;

    let tls_config = RustlsConfig::from_config(Arc::new(server_config));

    println!("---");
    println!("🚀 HTTPS Дашборд запущен: https://localhost:3000");
    println!("🔑 ВНИМАНИЕ: Доступ разрешен только при наличии browser.p12 в браузере!");
    println!("---");

    // Используем bind_rustls из axum_server для HTTPS
    axum_server::bind_rustls(addr, tls_config)
        .serve(app.into_make_service())
        .await?;

    Ok(())
}

async fn index_handler() -> Html<&'static str> {
    Html(include_str!("index.html"))
}

async fn get_logs_handler(State(state): State<SharedState>) -> Json<Vec<LogEntry>> {
    let logs = state.lock().unwrap();
    Json(logs.iter().rev().take(50).cloned().collect())
}

async fn listen_for_remote_alerts(cfg: CliConfig, state: SharedState) -> anyhow::Result<()> {
    let tcp = TcpStream::connect(&cfg.server_addr).await?;
    
    // Здесь используем конфиг для подключения к Анализатору
    let tls = build_tls_connector(&TlsConfig {
        ca_path: cfg.tls.ca_path.clone(),
        cert_path: cfg.tls.cert_path.clone(),
        key_path: cfg.tls.key_path.clone(),
        server_name: cfg.tls.server_name.clone(),
        require_mtls: true, 
    })?;

    let sni = cfg.tls.server_name.clone().unwrap_or_else(|| "sov-analyzer".into());
    
    // Используем тип ServerName из tokio-rustls (ClientServerName)
    let server_name = ClientServerName::try_from(sni.as_str())
        .map_err(|_| anyhow::anyhow!("Invalid DNS name"))?;
        
    let tls_stream = tls.connect(server_name, tcp).await?;
    
    let (r, w) = tokio::io::split(tls_stream);
    let mut reader = MessageReader::new(r);
    let mut writer = MessageWriter::new(w);

    writer.send(&WireMessage {
        kind: MessageType::SubscribeAlerts,
        event: None, ruleset: None, status: None, config_patch: None,
    }).await?;

    println!("✅ [Network] Подписка отправлена. Ожидание алертов...");

    while let Some(msg) = reader.read().await? {
        if msg.kind == MessageType::Alert {
            if let Some(event) = msg.event {
                let mut logs = state.lock().unwrap();
                let source_info = match &event.kind {
                    EventKind::Net(net) => format!("{}:{}", net.src_ip, net.src_port),
                    EventKind::Node(node) => node.source_log.clone(),
                };
                let raw_desc = match &event.kind {
                    EventKind::Net(n) => format!("Payload: {}", n.payload_snippet),
                    EventKind::Node(n) => n.raw_line.clone(),
                };
                let rule_desc = if let Some(serde_json::Value::String(s)) = msg.status {
                    s
                } else {
                    "Suspicious Activity".to_string()
                };

                logs.push(LogEntry {
                    timestamp: event.meta.collected_at.format("%H:%M:%S").to_string(),
                    node_id: event.meta.node_id.clone(),
                    source: source_info,
                    alert_level: "High".into(), 
                    description: raw_desc,
                    rule_description: rule_desc,
                });
            }
        }
    }
    Ok(())
}