pub const PROTOCOL_VERSION: &str = "chisel-v3";
pub const BUILD_VERSION: &str = match option_env!("CHISEL_BUILD_VERSION") {
    Some(version) => version,
    None => "0.0.0-src",
};
pub const SSH_CLIENT_VERSION: &str = "SSH-chisel-v3-client";
pub const SSH_SERVER_VERSION: &str = "SSH-chisel-v3-server";
pub const SSH_CHANNEL_TYPE: &str = "chisel";
pub const CONFIG_REQUEST: &str = "config";
pub const KEEPALIVE_REQUEST: &str = "ping";
pub const KEEPALIVE_REPLY: &[u8] = b"pong";

pub fn channel_extra_for_destination(destination: &str) -> Vec<u8> {
    destination.as_bytes().to_vec()
}

pub fn destination_from_channel_extra(extra: &[u8]) -> anyhow::Result<String> {
    String::from_utf8(extra.to_vec())
        .map_err(|err| anyhow::anyhow!("invalid chisel destination: {err}"))
}
