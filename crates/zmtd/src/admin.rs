// SPDX-FileCopyrightText: 2026 Ivan Zorin <creator@localzet.com> (Localzet contributions)
// SPDX-License-Identifier: AGPL-3.0
use serde::Serialize;
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use tiny_http::{Method, Response, Server};

pub struct Stats {
    pub start_ts: u64,
    pub total_connections: std::sync::atomic::AtomicU64,
    pub messages_received: std::sync::atomic::AtomicU64,
    pub messages_sent: std::sync::atomic::AtomicU64,
}

impl Stats {
    pub fn new(start_ts: u64) -> Self {
        Self {
            start_ts,
            total_connections: std::sync::atomic::AtomicU64::new(0),
            messages_received: std::sync::atomic::AtomicU64::new(0),
            messages_sent: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

#[derive(Serialize)]
struct StatsView {
    uptime_seconds: u64,
    total_connections: u64,
    messages_received: u64,
    messages_sent: u64,
}

pub fn start_admin(bind: &str, stats: Arc<Stats>) {
    let bind = bind.to_string();
    thread::spawn(move || {
        let server = match Server::http(&bind) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("failed to start admin http server {}: {:?}", bind, e);
                return;
            }
        };
        println!("admin HTTP listening on {}", bind);
        for request in server.incoming_requests() {
            if request.method() == &Method::Get && request.url() == "/status" {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let uptime = now.saturating_sub(stats.start_ts as u64);
                let view = StatsView {
                    uptime_seconds: uptime,
                    total_connections: stats
                        .total_connections
                        .load(std::sync::atomic::Ordering::Relaxed),
                    messages_received: stats
                        .messages_received
                        .load(std::sync::atomic::Ordering::Relaxed),
                    messages_sent: stats
                        .messages_sent
                        .load(std::sync::atomic::Ordering::Relaxed),
                };
                let body = serde_json::to_string(&view).unwrap_or_else(|_| "{}".to_string());
                let response = Response::from_string(body).with_header(
                    "Content-Type: application/json"
                        .parse::<tiny_http::Header>()
                        .unwrap(),
                );
                let _ = request.respond(response);
            } else {
                let _ = request.respond(Response::from_string("Not Found").with_status_code(404));
            }
        }
    });
}
