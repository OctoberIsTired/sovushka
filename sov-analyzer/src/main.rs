use chrono::Utc;
use clap::Parser;
use std::sync::Arc;
use std::collections::VecDeque; // Буфер
use tokio::net::TcpListener;
use tokio::sync::{broadcast, RwLock};
use uuid::Uuid;

// Импорты из библиотек SOV
use sov_core::{
    load_analyzer_config, load_rules, AnalysisResult, AnalysisResultKind, AuditEventType,
    AuditLogger, AuditRecord, CollectedEvent, EventKind, RuleScope, RuleSet, RuleSignature,
};
use sov_transport::tls::{build_tls_acceptor, extract_role_from_cert};
use sov_transport::{MessageReader, MessageType, MessageWriter, WireMessage};

/// Сколько последних алертов хранить в памяти для новых клиентов
const HISTORY_LIMIT: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq)]
enum ClientRole {
    Sensor,
    Admin,
    Operator,
    Unknown,
}

fn role_from_ou(ou: Option<String>) -> ClientRole {
    match ou.as_deref() {
        Some("Sensor") => ClientRole::Sensor,
        Some("SecurityAdmin") => ClientRole::Admin,
        Some("Operator") => ClientRole::Operator,
        _ => ClientRole::Unknown,
    }
}

fn role_name(r: &ClientRole) -> &'static str {
    match r {
        ClientRole::Sensor => "Sensor",
        ClientRole::Admin => "SecurityAdmin",
        ClientRole::Operator => "Operator",
        ClientRole::Unknown => "Unknown",
    }
}

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long, default_value = "config/analyzer.yaml")]
    config: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let cfg = load_analyzer_config(&args.config)?;

    println!("INFO: Loading rules from {:?}", cfg.rules_path);
    let initial_ruleset = load_rules(cfg.rules_path.to_str().unwrap())?;
    // RuleSet обернут в RwLock для возможности обновления на лету
    let ruleset = Arc::new(RwLock::new(initial_ruleset));
    
    let audit = AuditLogger::new(&cfg.audit_log_path);

    // 1. Канал для Live-режима (Real-time)
    let (tx, _rx) = broadcast::channel::<WireMessage>(100);

    // 2. Буфер истории (хранит последние N алертов). Обернут в RwLock.
    let history: Arc<RwLock<VecDeque<WireMessage>>> = Arc::new(RwLock::new(VecDeque::with_capacity(HISTORY_LIMIT)));

    // Настройка TLS
    let tls_cfg = if cfg.tls_enabled {
        let cert = cfg.tls_cert_path.clone().ok_or_else(|| anyhow::anyhow!("missing cert_path"))?;
        let key = cfg.tls_key_path.clone().ok_or_else(|| anyhow::anyhow!("missing key_path"))?;
        let ca = cfg.tls_ca_path.clone().ok_or_else(|| anyhow::anyhow!("missing ca_path"))?;

        Some(sov_transport::tls::TlsConfig {
            ca_path: ca.to_string_lossy().into(),
            cert_path: cert.to_string_lossy().into(),
            key_path: key.to_string_lossy().into(),
            server_name: cfg.tls_server_name.clone(),
            require_mtls: cfg.tls_require_mtls,
        })
    } else {
        None
    };

    let tls_acceptor = if let Some(t) = &tls_cfg {
        Some(build_tls_acceptor(t)?)
    } else {
        None
    };

    let listener = TcpListener::bind(&cfg.listen_addr).await?;
    println!("INFO: Analyzer listening on {}", cfg.listen_addr);

    loop {
        let (tcp, addr) = listener.accept().await?;
        println!("INFO: New connection from {addr}");

        let ruleset = ruleset.clone();
        let audit = audit.clone();
        let tls_acceptor = tls_acceptor.clone();
        let tls_required = tls_cfg.as_ref().map(|t| t.require_mtls).unwrap_or(false);
        let tx = tx.clone(); 
        let history = history.clone(); // Передаем ссылку на историю в поток клиента

        tokio::spawn(async move {
            if let Err(e) =
                handle_client(tcp, addr, tls_acceptor, tls_required, ruleset, audit, tx, history).await
            {
                eprintln!("ERROR: Client {addr} handler error: {e}");
            }
            println!("INFO: Client disconnected: {addr}");
        });
    }
}

async fn handle_client(
    tcp: tokio::net::TcpStream,
    addr: std::net::SocketAddr,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    tls_required: bool,
    ruleset: Arc<RwLock<RuleSet>>,
    audit: AuditLogger,
    tx: broadcast::Sender<WireMessage>,
    history: Arc<RwLock<VecDeque<WireMessage>>>,
) -> anyhow::Result<()> {
    
    if tls_required && tls_acceptor.is_none() {
        anyhow::bail!("mTLS required but TLS is disabled");
    }

    if let Some(acceptor) = tls_acceptor {
        // --- TLS Ветка ---
        let tls_stream = acceptor.accept(tcp).await?;
        let peer = tls_stream.get_ref().1.peer_certificates();
        let ou = peer
            .and_then(|v| v.get(0))
            .and_then(|c| extract_role_from_cert(c));
        let role = role_from_ou(ou);

        println!("INFO: Handshake OK. Client: {addr}, Role: {:?}", role_name(&role));

        let (r, w) = tokio::io::split(tls_stream);
        let mut reader = MessageReader::new(r);
        let mut writer = MessageWriter::new(w);

        client_loop(addr, role, &mut reader, &mut writer, ruleset, audit, tx, history).await

    } else {
        // --- TCP Ветка (Insecure) ---
        println!("INFO: Insecure connection. Client: {addr}");
        let role = ClientRole::Unknown;

        let (r, w) = tokio::io::split(tcp);
        let mut reader = MessageReader::new(r);
        let mut writer = MessageWriter::new(w);

        client_loop(addr, role, &mut reader, &mut writer, ruleset, audit, tx, history).await
    }
}

async fn client_loop<R, W>(
    addr: std::net::SocketAddr,
    role: ClientRole,
    reader: &mut MessageReader<R>,
    writer: &mut MessageWriter<W>,
    ruleset: Arc<RwLock<RuleSet>>,
    audit: AuditLogger,
    tx: broadcast::Sender<WireMessage>,
    history: Arc<RwLock<VecDeque<WireMessage>>>,
) -> anyhow::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut alert_rx: Option<broadcast::Receiver<WireMessage>> = None;

    loop {
        tokio::select! {
            // 1. Чтение команд из сети от клиента
            incoming = reader.read() => {
                let msg = match incoming {
                    Ok(Some(m)) => m,
                    Ok(None) => break, 
                    Err(e) => {
                        eprintln!("Error reading from {addr}: {e}");
                        break;
                    }
                };

                match msg.kind {
                    // А. Обработка событий от Сенсоров
                    MessageType::Event => {
                        if !matches!(role, ClientRole::Sensor | ClientRole::Unknown) { continue; }
                        if let Some(ev) = msg.event {
                            let current_rules = ruleset.read().await.clone();
                            // Передаем history, чтобы сохранить алерт, если он будет найден
                            if let Err(e) = handle_event(ev, &current_rules, &audit, &tx, &history).await {
                                eprintln!("handle_event error: {e}");
                            }
                        }
                    }

                    // Б. Обработка подписки от Оператора/Дашборда
                    MessageType::SubscribeAlerts => {
                        if !matches!(role, ClientRole::Operator | ClientRole::Admin) { continue; }
                        
                        println!("INFO: Subscribing {} to alerts role={}", addr, role_name(&role));
                        
                        // --- ИСПРАВЛЕНИЕ БЛОКИРОВКИ (SNAPSHOT) ---
                        // 1. Создаем локальную копию сообщений
                        let history_snapshot: Vec<WireMessage> = {
                            let hist_guard = history.read().await; // Блокировка берется
                            hist_guard.iter().cloned().collect()   // Мгновенное копирование в RAM
                        }; // Блокировка hist_guard СБРАСЫВАЕТСЯ здесь автоматически

                        // 2. Отправляем копии по сети
                        // Теперь, даже если send() будет ждать сеть, блокировка history уже снята!
                        if !history_snapshot.is_empty() {
                            println!("INFO: Sending {} cached alerts to {addr}", history_snapshot.len());
                            for saved_msg in history_snapshot {
                                let _ = writer.send(&saved_msg).await;
                            }
                        }
                        // ------------------------------------------

                        // Включаем подписку на новые сообщения
                        alert_rx = Some(tx.subscribe());
                    }

                    // В. Обновление правил (Админ)
                    MessageType::RulesetUpdate => {
                         if role == ClientRole::Admin {
                             if let Some(new_rules) = msg.ruleset {
                                 {
                                     let mut w = ruleset.write().await;
                                     *w = new_rules.clone();
                                 }
                                 println!("INFO: Ruleset updated by Admin@{addr}");
                                 let _ = audit.log(&AuditRecord {
                                     ts: Utc::now(),
                                     event_type: AuditEventType::ConfigChange,
                                     subject: format!("admin@{addr}"),
                                     result: "success".into(),
                                     details: serde_json::json!({ "action": "update_rules" }),
                                 });
                             }
                         }
                    }
                    MessageType::GetStatus => {
                         let rs = ruleset.read().await;
                         let status = serde_json::json!({ "rules_count": rs.rules.len() });
                         writer.send(&WireMessage {
                            kind: MessageType::Status,
                            event: None, ruleset: None, status: Some(status), config_patch: None
                         }).await?;
                    }
                    _ => {}
                }
            }

            // 2. Отправка новых алертов подписчику (Live)
            Ok(alert_msg) = async { 
                if let Some(rx) = &mut alert_rx {
                    rx.recv().await
                } else {
                    std::future::pending().await
                }
            } => {
                if let Err(e) = writer.send(&alert_msg).await {
                    eprintln!("Error sending alert to {addr}: {e}");
                    break;
                }
            }
        }
    }
    Ok(())
}

async fn handle_event(
    event: CollectedEvent,
    ruleset: &RuleSet,
    audit: &AuditLogger,
    tx: &broadcast::Sender<WireMessage>,
    history: &Arc<RwLock<VecDeque<WireMessage>>>,
) -> anyhow::Result<()> {
    
    // Анализ
    let result = analyze_event(&event, ruleset);

    // Если Intrusion
    if let AnalysisResultKind::Intrusion | AnalysisResultKind::Suspicious = result.kind {
        let alert_id = Uuid::new_v4();
        println!("ALERT [{}]: {:?} - {}", alert_id, result.kind, result.description);

        // 1. Аудит
        audit.log(&AuditRecord {
            ts: Utc::now(),
            event_type: AuditEventType::Alert,
            subject: format!("sensor:{}", event.meta.node_id),
            result: "detected".into(),
            details: serde_json::json!({
                "alert_id": alert_id.to_string(),
                "event_id": event.meta.id.to_string(),
                "rule_id": result.rule_id,
            }),
        })?;

        // 2. Подготовка сообщения
        let status_val = serde_json::Value::String(result.description);
        let msg = WireMessage {
            kind: MessageType::Alert,
            event: Some(event),
            ruleset: None,
            status: Some(status_val),
            config_patch: None,
        };

        // 3. Запись в историю (БЫСТРО, под блокировкой)
        {
            let mut hist = history.write().await;
            if hist.len() >= HISTORY_LIMIT {
                hist.pop_front();
            }
            hist.push_back(msg.clone());
        } // Блокировка write() снимается здесь

        // 4. Рассылка Live-клиентам
        let _ = tx.send(msg);
    }
    
    Ok(())
}

fn analyze_event(event: &CollectedEvent, ruleset: &RuleSet) -> AnalysisResult {
    use AnalysisResultKind::*;

    for rule in &ruleset.rules {
        if !rule_applies_to_event(rule, &event.kind) { continue; }
        if let Some(sig) = &rule.signature {
            if signature_match(event, sig) {
                return AnalysisResult {
                    event_id: event.meta.id,
                    node_id: event.meta.node_id.clone(),
                    timestamp: Utc::now(),
                    kind: Intrusion,
                    rule_id: Some(rule.id.clone()),
                    description: rule.description.clone(),
                };
            }
        }
    }
    AnalysisResult {
        event_id: event.meta.id,
        node_id: event.meta.node_id.clone(),
        timestamp: Utc::now(),
        kind: Normal,
        rule_id: None,
        description: "No rule matched".into(),
    }
}

fn rule_applies_to_event(rule: &sov_core::Rule, kind: &EventKind) -> bool {
    match (&rule.scope, kind) {
        (RuleScope::Node, EventKind::Node(_)) => true,
        (RuleScope::Net, EventKind::Net(_)) => true,
        (RuleScope::Both, _) => true,
        _ => false,
    }
}

fn signature_match(event: &CollectedEvent, sig: &RuleSignature) -> bool {
    use EventKind::*;
    let target = match (&event.kind, sig.target.as_str()) {
        (Node(node), "node.raw_line") => &node.raw_line,
        (Net(net), "net.payload") => &net.payload_snippet,
        _ => return false,
    };
    target.contains(&sig.pattern)
}