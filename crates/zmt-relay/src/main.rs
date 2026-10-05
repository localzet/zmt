fn main() -> anyhow::Result<()> {
    let bind = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "0.0.0.0:4243".to_string());
    zmt_relay::run_relay(&bind, None)
}
