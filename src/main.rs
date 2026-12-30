mod analytics;
mod api;
mod auth;
mod automation;
mod cam_ops;
mod cases;
mod config;
mod db;
mod forensics;
mod hardware_ops;
mod health;
mod integrations;
mod ldap;
mod live_ops;
mod media;
mod media_ops;
mod motion;
mod notify;
mod onvif;
mod playback_ops;
mod recorder;
mod schedule;
mod security_ops;
mod storage_ops;
mod system_ops;
mod telemetry;
mod timeline_ops;
mod totp;
mod watchlists;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "rcam=info,tower_http=warn".into()),
        )
        .init();

    let config_path = std::env::var("RCAM_CONFIG")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("config.toml"));
    let cfg = config::Config::load(&config_path)?;
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        std::process::exit(telemetry::run_healthcheck(&cfg.listen));
    }
    tracing::info!("data dir: {}", cfg.data_dir.display());

    let (app, rx) = api::AppState::new(cfg)?;
    api::spawn_workers(app.clone(), rx);

    let listener = tokio::net::TcpListener::bind(&app.cfg.listen).await?;
    tracing::info!("rcam listening on {}", app.cfg.listen);
    axum::serve(
        listener,
        api::router(app.clone()).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c().await.ok();
        }
        telemetry::set_draining(true);
        live_ops::shutdown();
    })
    .await?;
    app.recorder.shutdown().await;
    app.motion.shutdown().await;
    Ok(())
}
