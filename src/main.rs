mod analytics;
mod api;
mod auth;
mod automation;
mod cam_ops;
mod cases;
mod config;
mod db;
mod hardware_ops;
mod health;
mod integrations;
mod ldap;
mod media;
mod media_ops;
mod motion;
mod notify;
mod onvif;
mod playback_ops;
mod recorder;
mod schedule;
mod system_ops;
mod timeline_ops;
mod totp;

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
    tracing::info!("data dir: {}", cfg.data_dir.display());

    let (app, rx) = api::AppState::new(cfg)?;
    api::spawn_workers(app.clone(), rx);

    let listener = tokio::net::TcpListener::bind(&app.cfg.listen).await?;
    tracing::info!("rcam listening on {}", app.cfg.listen);
    axum::serve(listener, api::router(app.clone()))
        .with_graceful_shutdown(async {
            tokio::signal::ctrl_c().await.ok();
        })
        .await?;
    app.recorder.shutdown().await;
    app.motion.shutdown().await;
    Ok(())
}
