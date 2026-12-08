//! SBRK-compatible local server inside the Aurelia daemon: lets Xash3D FWGS
//! (`cl_ticket_generator steam`) get legacy game-connection tickets directly
//! from Aurelia, without a Steam client.
//!
//! Opt-in: set `XASH_SBRK_ADDR=127.0.0.1:27420` for the daemon process.
//!
//! Engine session = one TCP connection. While it is open, Aurelia shows as
//! Online and "playing" the engine's AppID (from `sb_gamedir`); when it closes,
//! for any reason, all server connections are dropped and "playing" stops.
//!
//! Wire format (from xash3d-fwgs `cl_steam.c`):
//!   frame    = "SBRK" | u16 LE payload_len | payload          (payload <= 4096)
//!   requests = text:
//!       sb_gamedir <gamedir>
//!       sb_connect <ip:port> <server_steamid> <secure 0|1> <challenge>
//!       sb_disconnect <ip:port> <challenge>
//!       sb_terminate
//!   reply to sb_connect (the only reply the engine understands):
//!       "sb_connect\n" | i32 LE challenge | u64 LE USER steamid
//!                      | u32 LE ticket_len | ticket           (ticket <= 2048)
//!
//! SECURITY: whoever can reach the port can obtain tickets for this account.
//! Keep it on loopback unless the network is trusted.

use std::collections::HashMap;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

const FRAME_MAGIC: &[u8; 4] = b"SBRK";
const MAX_PAYLOAD: usize = 4096;
const MAX_TICKET: usize = 2048;
const REPLY_HEADER: &[u8] = b"sb_connect\n";
const DEFAULT_APPID: u32 = 70;
const ENV_ADDR: &str = "XASH_SBRK_ADDR";
const DEFAULT_BIND_ADDR: &str = "127.0.0.1:27420";

/// Starts the local SBRK server using the configured or default address.
pub(super) fn spawn_if_enabled() {
    let raw = std::env::var(ENV_ADDR).unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_owned());

    let bind: SocketAddr = match raw.parse() {
        Ok(addr) => addr,
        Err(e) => {
            warn!("{ENV_ADDR}={raw:?} is not a valid address: {e}");
            return;
        }
    };

    tokio::spawn(async move {
        if let Err(e) = serve(bind).await {
            warn!("SBRK server stopped: {e:#}");
        }
    });
}

/// gamedir -> AppID; unknown -> 70.
fn appid_for_gamedir(dir: &str) -> u32 {
    match dir.to_ascii_lowercase().as_str() {
        "cstrike" => 10,
        "tfc" => 20,
        "dod" => 30,
        "dmc" => 40,
        "gearbox" => 50,
        "ricochet" => 60,
        "valve" => 70,
        "czero" => 80,
        "czeror" => 100,
        "bshift" => 130,
        "cstrike_beta" => 150,
        _ => DEFAULT_APPID,
    }
}

/// Accepts TCP connections and allows one active engine session at a time.
async fn serve(bind: SocketAddr) -> Result<()> {
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("cannot bind SBRK server on {bind}"))?;
    if !bind.ip().is_loopback() {
        warn!(%bind, "SBRK server is NOT on loopback: tickets for this account are reachable from the network");
    }
    info!(%bind, "SBRK server listening");

    let gate = Arc::new(Semaphore::new(1));
    loop {
        let (stream, peer) = listener.accept().await?;
        let Ok(permit) = gate.clone().try_acquire_owned() else {
            warn!(%peer, "SBRK: another session is active, rejecting");
            continue; // dropping the stream closes it
        };
        tokio::spawn(async move {
            // Held until the session cleanup below has finished, so a new
            // session can never be undone by the previous one's cleanup.
            let _permit = permit;
            debug!(%peer, "SBRK session started");
            if let Err(e) = handle_conn(stream).await {
                warn!(%peer, error = %e, "SBRK session ended with error");
            }
        });
    }
}

#[derive(Default)]
struct Session {
    appid: Option<u32>,
    /// Servers opened in this session -> challenge they were opened with.
    open: HashMap<SocketAddrV4, i32>,
}

async fn handle_conn(mut stream: TcpStream) -> Result<()> {
    let mut session = Session::default();
    let result = async {
        while let Some(payload) = read_frame(&mut stream).await? {
            match session.handle_command(&payload).await {
                Ok(Some(reply)) => stream.write_all(&encode_frame(&reply)).await?,
                Ok(None) => {}
                // The engine has no error reply and keeps waiting, so log loudly.
                Err(e) => warn!(error = %format!("{e:#}"), "SBRK command failed"),
            }
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;

    // Engine closed the socket (or we failed): drop connections, stop "playing".
    session.end().await;
    result
}

impl Session {
    fn appid(&self) -> u32 {
        self.appid.unwrap_or(DEFAULT_APPID)
    }

    async fn handle_command(&mut self, payload: &[u8]) -> Result<Option<Vec<u8>>> {
        let text = String::from_utf8_lossy(payload);
        let parts: Vec<&str> = text.split_whitespace().collect();
        match parts.as_slice() {
            ["sb_gamedir", dir] => {
                let appid = appid_for_gamedir(dir);
                self.appid = Some(appid);
                debug!(dir, appid, "sb_gamedir");
                self.begin(appid).await;
                Ok(None)
            }
            ["sb_connect", addr, server_sid, secure, challenge] => {
                let addr: SocketAddrV4 = addr.parse().context("bad server address")?;
                let server_sid: u64 = server_sid.parse().context("bad server steamid")?;
                let secure = *secure != "0";
                let challenge: i32 = challenge.parse().context("bad challenge")?;

                // SteamID layout: universe (8 bits) | type (4) | instance (20) | account (32).
                // A server that is logged into Steam reports a game-server ID;
                // 0 means it is NOT logged in and can never validate any client.
                info!(
                    %addr, server_steamid = server_sid,
                    universe = server_sid >> 56, id_type = (server_sid >> 52) & 0xF,
                    "sb_connect request"
                );
                if server_sid == 0 {
                    warn!(%addr, "server reports SteamID 0: it is not logged into Steam and cannot validate clients (expect STEAM_ID_PENDING)");
                }

                // Fresh clone of the daemon's live session on every command,
                // so reconnects are picked up automatically.
                let client = super::shared_restored_client().await;
                if !client.is_authenticated() {
                    bail!("Aurelia is not logged in (run `aurelia login`)");
                }
                let steam_id = client
                    .steam_id()
                    .ok_or_else(|| anyhow!("session has no SteamID"))?;

                let appid = self.appid();
                let ticket: Vec<u8> = client
                    .initiate_game_connection(appid, server_sid, *addr.ip(), addr.port(), secure)
                    .await?;
                if ticket.len() > MAX_TICKET {
                    bail!(
                        "ticket too large for the engine ({} > {MAX_TICKET})",
                        ticket.len()
                    );
                }
                self.open.insert(addr, challenge);
                info!(%addr, appid, secure, ticket_len = ticket.len(), "sb_connect ok");
                Ok(Some(encode_connect_reply(challenge, steam_id, &ticket)))
            }
            ["sb_disconnect", addr, challenge] => {
                let addr: SocketAddrV4 = addr.parse().context("bad server address")?;
                if let (Some(opened), Ok(c)) = (self.open.get(&addr), challenge.parse::<i32>()) {
                    if *opened != c {
                        warn!(%addr, "sb_disconnect challenge differs from sb_connect");
                    }
                }
                self.open.remove(&addr);
                let client = super::shared_restored_client().await;
                client
                    .terminate_game_connection(*addr.ip(), addr.port())
                    .await?;
                Ok(None)
            }
            ["sb_terminate"] => {
                // The engine is shutting down; the socket close that follows
                // ends the session (and "playing"), so just drop the servers.
                self.release_servers().await;
                Ok(None)
            }
            _ => {
                warn!(command = %text, "SBRK: unknown command");
                Ok(None)
            }
        }
    }

    /// Engine announced itself: show Online + "playing".
    async fn begin(&self, appid: u32) {
        let client = super::shared_restored_client().await;
        if !client.is_authenticated() {
            warn!("SBRK: not logged in, engine session will not be shown in Steam");
            return;
        }
        if let Err(e) = client.begin_game_session(appid).await {
            warn!(error = %format!("{e:#}"), "failed to start engine session presence");
        }
    }

    async fn release_servers(&mut self) {
        if self.open.is_empty() {
            return;
        }
        let client = super::shared_restored_client().await;
        for (addr, _) in std::mem::take(&mut self.open) {
            if let Err(e) = client
                .terminate_game_connection(*addr.ip(), addr.port())
                .await
            {
                warn!(%addr, error = %e, "failed to terminate game connection");
            }
        }
    }

    /// Session over: drop every server connection and stop "playing".
    async fn end(&mut self) {
        if self.appid.is_none() && self.open.is_empty() {
            return;
        }
        self.open.clear();
        self.appid = None;
        let client = super::shared_restored_client().await;
        if let Err(e) = client.end_game_session().await {
            warn!(error = %format!("{e:#}"), "failed to end engine session");
        }
    }
}

async fn read_frame(stream: &mut TcpStream) -> Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 6];
    match stream.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    if &hdr[..4] != FRAME_MAGIC {
        bail!("invalid SBRK frame header");
    }
    let len = u16::from_le_bytes([hdr[4], hdr[5]]) as usize;
    if len > MAX_PAYLOAD {
        bail!("SBRK frame too large ({len})");
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

fn encode_frame(payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(6 + payload.len());
    f.extend_from_slice(FRAME_MAGIC);
    f.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    f.extend_from_slice(payload);
    f
}

fn encode_connect_reply(challenge: i32, steam_id: u64, ticket: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(REPLY_HEADER.len() + 16 + ticket.len());
    p.extend_from_slice(REPLY_HEADER);
    p.extend_from_slice(&challenge.to_le_bytes());
    p.extend_from_slice(&steam_id.to_le_bytes());
    p.extend_from_slice(&(ticket.len() as u32).to_le_bytes());
    p.extend_from_slice(ticket);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gamedir_mapping() {
        assert_eq!(appid_for_gamedir("cstrike"), 10);
        assert_eq!(appid_for_gamedir("CZERO"), 80);
        assert_eq!(appid_for_gamedir("mymod"), 70);
    }

    #[test]
    fn reply_layout_matches_engine_parser() {
        let r = encode_connect_reply(-5, 76561198128745558, &[1, 2, 3]);
        assert_eq!(&r[..11], b"sb_connect\n");
        assert_eq!(&r[11..15], &(-5i32).to_le_bytes());
        assert_eq!(&r[15..23], &76561198128745558u64.to_le_bytes());
        assert_eq!(&r[23..27], &3u32.to_le_bytes());
        assert_eq!(&r[27..], &[1, 2, 3]);
        let f = encode_frame(&r);
        assert_eq!(&f[..4], b"SBRK");
        assert_eq!(u16::from_le_bytes([f[4], f[5]]) as usize, r.len());
    }
}
