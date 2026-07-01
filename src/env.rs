use std::time::Duration;

pub fn chisel_env(name: &str) -> Option<String> {
    std::env::var(format!("CHISEL_{name}")).ok()
}

pub fn chisel_env_int(name: &str, default: usize) -> usize {
    chisel_env(name)
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

pub fn chisel_env_duration(name: &str, default: Duration) -> Duration {
    chisel_env(name)
        .and_then(|value| parse_duration(&value))
        .unwrap_or(default)
}

fn parse_duration(input: &str) -> Option<Duration> {
    let idx = input.find(|c: char| !c.is_ascii_digit())?;
    let n: u64 = input[..idx].parse().ok()?;
    match &input[idx..] {
        "ns" => Some(Duration::from_nanos(n)),
        "us" => Some(Duration::from_micros(n)),
        "ms" => Some(Duration::from_millis(n)),
        "s" => Some(Duration::from_secs(n)),
        "m" => Some(Duration::from_secs(n * 60)),
        "h" => Some(Duration::from_secs(n * 60 * 60)),
        _ => None,
    }
}
