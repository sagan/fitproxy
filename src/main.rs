use clap::Parser;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};
use tracing::{error, info, warn};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

use fitproxy::cache::DiskCache;
use fitproxy::config::{AppConfig, CliArgs};
use fitproxy::dns::DnsServer;
use fitproxy::fakeip::FakeIpManager;
use fitproxy::network::NetworkManager;
use fitproxy::tproxy::TproxyServer;

#[cfg(target_os = "linux")]
fn raise_fd_limit() {
    const TARGET_NOFILE: libc::rlim_t = 65536;
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } != 0 {
        warn!(
            "Failed to query RLIMIT_NOFILE: {}",
            std::io::Error::last_os_error()
        );
        return;
    }

    let mut effective_cur = rlim.rlim_cur;
    if rlim.rlim_cur < TARGET_NOFILE {
        // First try raising both soft and hard limits (works when privileged)
        let desired_max = rlim.rlim_max.max(TARGET_NOFILE);
        let new_rlim = libc::rlimit {
            rlim_cur: TARGET_NOFILE.min(desired_max),
            rlim_max: desired_max,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &new_rlim) } == 0 {
            effective_cur = new_rlim.rlim_cur;
        } else if rlim.rlim_cur < rlim.rlim_max {
            // Fall back to raising soft limit up to existing hard limit
            let fallback = libc::rlimit {
                rlim_cur: TARGET_NOFILE.min(rlim.rlim_max),
                rlim_max: rlim.rlim_max,
            };
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &fallback) } == 0 {
                effective_cur = fallback.rlim_cur;
            }
        }
    }

    info!(
        "Open file descriptor limit (RLIMIT_NOFILE): soft={}, hard={}",
        effective_cur,
        rlim.rlim_max.max(effective_cur)
    );
    if effective_cur < 4096 {
        warn!(
            "RLIMIT_NOFILE ({}) is low for global gateway TPROXY; consider raising ulimit -n to at least 16384",
            effective_cur
        );
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize structured logging with RUST_LOG support (default to info)
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::fmt::layer())
        .init();

    info!("Starting fitproxy...");
    #[cfg(target_os = "linux")]
    raise_fd_limit();

    let cli = CliArgs::parse();
    let config = match AppConfig::load_and_merge(cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Configuration error: {}", e);
            std::process::exit(1);
        }
    };

    info!("Loaded {} proxy rules", config.rules.rules().len());
    let allowed_cidrs = config.rules.allowed_ip_cidrs();
    let output_cidrs = config.rules.proxied_ip_cidrs();
    let ignored_cidrs = config.rules.ignored_ip_cidrs();
    if !allowed_cidrs.is_empty() {
        info!("Allowed IP CIDRs for general TPROXY: {:?}", allowed_cidrs);
    }
    if !output_cidrs.is_empty() {
        info!("Proxied IP CIDRs for local output TPROXY: {:?}", output_cidrs);
    }
    if !ignored_cidrs.is_empty() {
        info!("Ignored IP CIDRs bypassing TPROXY: {:?}", ignored_cidrs);
    }
    if !config.interfaces.is_empty() {
        info!("Matching TPROXY interfaces: {:?}", config.interfaces);
    } else if allowed_cidrs.iter().any(|c| c.prefix_len() == 0) {
        warn!(
            "Catch-all IP TPROXY rule (0.0.0.0/0 or ::/0) is enabled without --interface; \
             on a gateway with non-NAT routed subnets or IPv6, set --interface to LAN interface(s) \
             to avoid intercepting WAN return traffic."
        );
    }
    info!("Fake IP CIDR range: {}", config.fakeip_range);
    info!(
        "Static fake IP assignments: {}",
        config.static_fakeips.len()
    );
    info!("TPROXY listen address: {}", config.listen_addr);
    info!("DNS server listen address: {}", config.listen_dns_addr);
    info!("Disk cache path: {:?}", config.cache_path);
    info!("Egress mark: {}", config.egress_mark.to_ip_rule_str());

    // Initialize disk cache
    let disk_cache = Arc::new(DiskCache::new(config.cache_path.clone()));

    // Load persisted allocations, validate, deduplicate, and compact immediately
    let (initial_domain_to_ip, initial_ip_to_domain) = match disk_cache.load_and_clean(
        &config.fakeip_range,
        &config.rules,
        &config.static_fakeips,
        &config.static_ip_to_domain,
    ) {
        Ok(res) => res,
        Err(e) => {
            warn!(
                "Failed to read cache file {:?}: {}. Starting with empty cache.",
                config.cache_path, e
            );
            (
                std::collections::HashMap::new(),
                std::collections::HashMap::new(),
            )
        }
    };

    let fakeip_manager = FakeIpManager::new(
        config.fakeip_range,
        config.static_fakeips.clone(),
        config.static_ip_to_domain.clone(),
        initial_domain_to_ip,
        initial_ip_to_domain,
        disk_cache.clone(),
    );

    // Setup system routing and nftables rules if requested
    let mut network_manager = if config.setup_network {
        let mut nm = NetworkManager::new(
            config.fakeip_range,
            allowed_cidrs,
            output_cidrs,
            ignored_cidrs,
            config.listen_addr.port(),
            config.table_id,
            config.fwmark.clone(),
            config.egress_mark.clone(),
            config.interfaces.clone(),
        );
        if let Err(e) = nm.setup() {
            warn!(
                "Network routing / nftables setup failed: {}. \
                 If running in a container or without CAP_NET_ADMIN, use --no-network-setup.",
                e
            );
        }
        Some(nm)
    } else {
        info!("Automatic network setup disabled (--no-network-setup)");
        None
    };

    // DNS server
    let dns_server = Arc::new(DnsServer::new(
        config.listen_dns_addr,
        fakeip_manager.clone(),
        config.rules.clone(),
    ));

    // TPROXY server
    let tproxy_server = Arc::new(TproxyServer::new(
        config.listen_addr,
        fakeip_manager.clone(),
        config.rules.clone(),
        Some(config.egress_mark.mark),
    ));

    // Periodic cache compaction task (every 30 minutes, offloaded to blocking thread pool)
    let compactor_manager = fakeip_manager.clone();
    let compactor_task = tokio::spawn(async move {
        let period = Duration::from_secs(1800);
        let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        loop {
            interval.tick().await;
            let mgr = compactor_manager.clone();
            if let Err(e) = tokio::task::spawn_blocking(move || mgr.compact_cache()).await {
                warn!("Periodic cache compaction task failed: {}", e);
            }
        }
    });

    let dns_task = tokio::spawn(async move {
        if let Err(e) = dns_server.run().await {
            error!("DNS server fatal error: {}", e);
        }
    });

    let tproxy_task = tokio::spawn(async move {
        if let Err(e) = tproxy_server.run().await {
            error!("TPROXY server fatal error: {}", e);
        }
    });

    // Graceful shutdown signals: SIGINT (Ctrl+C) and SIGTERM
    let mut sigterm = signal(SignalKind::terminate())?;

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Received SIGINT (Ctrl+C), shutting down gracefully...");
        }
        _ = sigterm.recv() => {
            info!("Received SIGTERM, shutting down gracefully...");
        }
        _ = dns_task => {
            warn!("DNS server stopped unexpectedly");
        }
        _ = tproxy_task => {
            warn!("TPROXY server stopped unexpectedly");
        }
    }

    compactor_task.abort();

    // Final compaction before exit
    info!("Performing final cache compaction...");
    fakeip_manager.compact_cache();

    // Cleanup network routing and nftables rules
    if let Some(mut nm) = network_manager.take() {
        nm.teardown();
    }

    info!("fitproxy shutdown complete");
    Ok(())
}
