use clap::{Parser, Subcommand};
use sov_core::{CliConfig, load_cli_config, EventKind};
use sov_transport::tls::{TlsConfig, build_tls_connector};
use sov_transport::{MessageReader, MessageType, MessageWriter, WireMessage};
use tokio::net::TcpStream;
use tokio_rustls::rustls::ServerName;

#[derive(Parser, Debug)]
#[command(name = "sov-operator")]
#[command(about = "CLI оператора СОВ (Status/Alerts)", long_about = None)]
struct Cli {
    #[arg(short, long, default_value = "config/operator-cli.yaml")]
    config: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    Status,
    AlertsSubscribe,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cfg: CliConfig = load_cli_config(&cli.config)?;

    // Проверка наличия TLS в конфиге
    if !cfg.tls.enabled {
        anyhow::bail!("Ошибка: operator-cli требует tls.enabled=true в конфиге!");
    }

    println!("⏳ Подключение к {}...", cfg.server_addr);
    let (mut reader, mut writer) = connect_cli(&cfg).await?;
    println!("✅ Соединение установлено.");

    match cli.command {
        Command::Status => {
            println!("📤 Отправка запроса статуса...");
            writer.send(&WireMessage {
                kind: MessageType::GetStatus,
                event: None, ruleset: None, status: None, config_patch: None,
            }).await?;

            if let Some(reply) = reader.read().await? {
                println!("📩 Ответ сервера: {:?}", reply.status);
            } else {
                println!("❌ Нет ответа (соединение закрыто).");
            }
        }

        Command::AlertsSubscribe => {
            println!("📤 Подписка на алерты...");
            writer.send(&WireMessage {
                kind: MessageType::SubscribeAlerts,
                event: None, ruleset: None, status: None, config_patch: None,
            }).await?;

            println!("👀 Режим прослушивания активен. Ждем данные...");

            loop {
                // Читаем сообщение
                match reader.read().await? {
                    Some(msg) => {
                        // [DEBUG] Печатаем тип любого пришедшего пакета
                        println!("---------------------------------------------------");
                        println!("📨 ПОЛУЧЕН ПАКЕТ: Kind={:?}", msg.kind);
                        
                        if msg.kind == MessageType::Alert {
                            if let Some(event) = msg.event {
                                println!("🚨 ALERT DETECTED!");
                                println!("   Time: {}", event.meta.collected_at);
                                println!("   Node: {}", event.meta.node_id);
                                
                                match event.kind {
                                    EventKind::Node(n) => println!("   Log: {}", n.raw_line),
                                    EventKind::Net(n) => println!("   Net: {}:{}", n.src_ip, n.src_port),
                                }
                            } else {
                                println!("⚠️ Пришел тип Alert, но поле event пустое!");
                                if let Some(st) = msg.status {
                                    println!("   В поле status есть текст: {}", st);
                                }
                            }
                        } else {
                            // Сообщения других типов (Ping, Info и т.д.)
                            println!("ℹ️ Инфо сообщение: {:?}", msg.status);
                        }
                    }
                    None => {
                        println!("❌ Сервер разорвал соединение.");
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

async fn connect_cli(
    cfg: &CliConfig,
) -> anyhow::Result<(
    MessageReader<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>>,
    MessageWriter<tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>>,
)> {
    let tcp = TcpStream::connect(&cfg.server_addr).await?;

    let tls = build_tls_connector(&TlsConfig {
        ca_path: cfg.tls.ca_path.clone(),
        cert_path: cfg.tls.cert_path.clone(),
        key_path: cfg.tls.key_path.clone(),
        server_name: cfg.tls.server_name.clone(),
        
        // !!! САМОЕ ВАЖНОЕ ИСПРАВЛЕНИЕ !!!
        // Должно быть true, иначе сервер не привяжет соединение к пользователю
        require_mtls: true, 
    })?;

    let sni = cfg.tls.server_name.clone().unwrap_or_else(|| "sov-analyzer".into());
    let server_name = ServerName::try_from(sni.as_str())
        .map_err(|_| anyhow::anyhow!("Некорректное имя сервера: {sni}"))?;

    let tls_stream = tls.connect(server_name, tcp).await?;

    let (r, w) = tokio::io::split(tls_stream);
    Ok((MessageReader::new(r), MessageWriter::new(w)))
}