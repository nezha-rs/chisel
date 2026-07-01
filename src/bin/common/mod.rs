use anyhow::Result;
use std::path::PathBuf;
use std::time::Duration;

pub struct PidFile {
    path: Option<PathBuf>,
}

impl PidFile {
    pub fn maybe_create(enabled: bool) -> Result<Self> {
        if !enabled {
            return Ok(Self { path: None });
        }
        let path = PathBuf::from("chisel.pid");
        std::fs::write(&path, std::process::id().to_string())?;
        Ok(Self { path: Some(path) })
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub async fn run_until_interrupt<F>(future: F) -> Result<()>
where
    F: std::future::Future<Output = Result<()>>,
{
    tokio::select! {
        result = future => result,
        signal = tokio::signal::ctrl_c() => {
            signal?;
            Ok(())
        }
    }
}

pub fn parse_duration(input: &str) -> Result<Duration, String> {
    let Some((num, unit)) = split_duration(input) else {
        return Err("duration must include a unit, for example 5s or 2m".to_string());
    };
    let n: u64 = num
        .parse()
        .map_err(|_| "invalid duration number".to_string())?;
    match unit {
        "ns" => Ok(Duration::from_nanos(n)),
        "us" => Ok(Duration::from_micros(n)),
        "ms" => Ok(Duration::from_millis(n)),
        "s" => Ok(Duration::from_secs(n)),
        "m" => Ok(Duration::from_secs(n * 60)),
        "h" => Ok(Duration::from_secs(n * 60 * 60)),
        _ => Err("unsupported duration unit".to_string()),
    }
}

fn split_duration(input: &str) -> Option<(&str, &str)> {
    let idx = input.find(|c: char| !c.is_ascii_digit())?;
    Some((&input[..idx], &input[idx..]))
}
