//! Legacy `ISteamUser::InitiateGameConnection` / `TerminateGameConnection`
//! over the Steam CM protocol (no Steamworks SDK).
//!
//! How it works
//!   1. take one Game Connect Token (GC token) from the queue,
//!   2. fetch the App Ownership Ticket for `appid`,
//!   3. build the auth blob: [GC token length][GC token]
//!      [ownership ticket length][ownership ticket],
//!   4. register the server in `CMsgClientGamesPlayed`
//!      (steam_id_gs / ip / port / is_secure / token).
//!
//! `ClientGamesPlayed` REPLACES the whole list, so every send carries the full
//! state; that state lives in [`LegacyAuthState`] (shared by all clones of
//! `SteamClient`).
//!
//! Observed in a real daemon run: Steam accepts the registration
//! (`playing_app` becomes the AppID) and refills the token pool after a
//! `ClientAuthList { tokens_left }`.
//! Still a guess: the exact session-header layout (see `build_blob`) and
//! the public IP inside it (see `public_ip`).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use steam_vent::ConnectionTrait;
use steam_vent_proto::steammessages_base::CMsgAuthTicket;
use steam_vent_proto::steammessages_clientserver::{
    CMsgClientAuthList, CMsgClientAuthListAck, CMsgClientGamesPlayed,
    cmsg_client_games_played::GamePlayed,
};
use steam_vent_proto::steammessages_clientserver_friends::CMsgClientChangeStatus;
use tokio::sync::Mutex;
use tracing::{debug, warn};

use super::SteamClient;

const CM_TIMEOUT: Duration = Duration::from_secs(15);
const TOKEN_WAIT: Duration = Duration::from_secs(10);
const TOKEN_POLL: Duration = Duration::from_millis(100);
/// How long to wait for `ClientAuthListAck` (the lock is held meanwhile).
const ACK_TIMEOUT: Duration = Duration::from_secs(5);
/// `EPersonaState::Online`.
const PERSONA_ONLINE: u32 = 1;

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// One game server connection (an `(ip, port)` pair is one server).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ServerKey {
    ip: Ipv4Addr,
    port: u16,
}

struct ActiveConnection {
    appid: u32,
    /// Record in `ClientGamesPlayed`.
    entry: GamePlayed,
    /// Record in `ClientAuthList` (CRC of the blob's auth part).
    auth: CMsgAuthTicket,
}

#[derive(Default)]
struct Inner {
    /// AppID shown as "playing" while an engine session is open.
    engine_appid: Option<u32>,
    active: BTreeMap<ServerKey, ActiveConnection>,
}

/// Shared between all clones of `SteamClient` via `Arc`.
#[derive(Default)]
pub struct LegacyAuthState {
    inner: Mutex<Inner>,
    /// Tickets issued by this session (goes into the session header).
    ticket_counter: AtomicU32,
    auth_list_seq: AtomicU32,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

impl SteamClient {
    /// Legacy `InitiateGameConnection`. Returns the auth blob for the game
    /// server (what `steam-broker` puts into the `sb_connect` reply).
    pub async fn initiate_game_connection(
        &self,
        appid: u32,
        server_steam_id: u64,
        server_ip: Ipv4Addr,
        server_port: u16,
        secure: bool,
    ) -> Result<Vec<u8>> {
        let key = ServerKey {
            ip: server_ip,
            port: server_port,
        };

        let ownership = tokio::time::timeout(CM_TIMEOUT, self.get_app_ticket(appid))
            .await
            .context("timed out waiting for app ownership ticket")?
            .with_context(|| format!("failed to get ownership ticket for app {appid}"))?;

        let token = self
            .wait_for_game_connect_token(TOKEN_WAIT)
            .await
            .ok_or_else(|| {
                anyhow!("no Game Connect Token available (queue empty, refill timed out)")
            })?;

        let connect_ms = self
            .connected_at
            .map_or(0, |t| t.elapsed().as_millis() as u32);
        let counter = self
            .legacy_auth
            .ticket_counter
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        let session_ip = header_ip(&ownership);
        let auth_part = build_auth_part(&token, session_ip, connect_ms, counter);
        let ticket_crc = crc32(&auth_part);
        let blob = build_legacy_blob(&token, &ownership);
        let entry = server_entry(
            appid,
            server_steam_id,
            server_ip,
            server_port,
            secure,
            &token,
        );
        let auth = auth_ticket(appid, auth_part, ticket_crc);

        {
            let mut inner = self.legacy_auth.inner.lock().await;
            inner
                .active
                .insert(key, ActiveConnection { appid, entry, auth });
            if let Err(e) = self.publish_games(&inner).await {
                inner.active.remove(&key);
                return Err(e.context("failed to register game connection with Steam"));
            }
            // Register the ticket's CRC the way modern auth tickets are
            // registered, so the CM can match what the game server reports.
            // This also reports `tokens_left`, which refills the token pool.
            // Best effort: a failure is logged, the blob is still returned.
            if let Err(e) = self.send_auth_list(&inner).await {
                warn!(error = %format!("{e:#}"), "ClientAuthList registration failed");
            }
        }

        debug!(
            appid, %server_ip, server_port, server_steam_id, secure, ticket_crc,
            blob_len = blob.len(), ownership_len = ownership.len(),
            session_ip = %Ipv4Addr::from(session_ip.to_le_bytes()),
            "legacy game connection initiated"
        );
        Ok(blob)
    }

    /// Legacy `TerminateGameConnection`. Idempotent.
    pub async fn terminate_game_connection(
        &self,
        server_ip: Ipv4Addr,
        server_port: u16,
    ) -> Result<()> {
        let key = ServerKey {
            ip: server_ip,
            port: server_port,
        };
        let mut inner = self.legacy_auth.inner.lock().await;
        let Some(removed) = inner.active.remove(&key) else {
            return Ok(());
        };
        if let Err(e) = self.publish_games(&inner).await {
            // keep local state consistent with what Steam still believes
            inner.active.insert(key, removed);
            return Err(e.context("failed to unregister game connection"));
        }
        // Cancel the ticket: the list now lacks its CRC. Best effort.
        if let Err(e) = self.send_auth_list(&inner).await {
            warn!(error = %format!("{e:#}"), "ClientAuthList update failed");
        }
        debug!(%server_ip, server_port, appid = removed.appid, "legacy game connection terminated");
        Ok(())
    }

    /// An engine session opened: show as Online and "playing" `appid`.
    pub async fn begin_game_session(&self, appid: u32) -> Result<()> {
        {
            let mut inner = self.legacy_auth.inner.lock().await;
            inner.engine_appid = Some(appid);
            self.publish_games(&inner).await?;
        }
        self.set_persona_online().await;
        debug!(appid, "engine session started");
        Ok(())
    }

    /// The engine session closed: drop every server connection and stop
    /// "playing". Idempotent.
    pub async fn end_game_session(&self) -> Result<()> {
        let mut inner = self.legacy_auth.inner.lock().await;
        if inner.engine_appid.is_none() && inner.active.is_empty() {
            return Ok(());
        }
        inner.engine_appid = None;
        inner.active.clear();
        self.publish_games(&inner).await?;
        if let Err(e) = self.send_auth_list(&inner).await {
            warn!(error = %format!("{e:#}"), "ClientAuthList update failed");
        }
        debug!("engine session ended");
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// CM traffic
// ---------------------------------------------------------------------------

impl SteamClient {
    async fn publish_games(&self, inner: &Inner) -> Result<()> {
        let conn = self.require_connection()?;
        let mut msg = CMsgClientGamesPlayed::new();
        msg.games_played = merged_games(inner);
        tokio::time::timeout(CM_TIMEOUT, conn.send(msg))
            .await
            .context("timed out sending ClientGamesPlayed")??;
        Ok(())
    }

    async fn set_persona_online(&self) {
        let Ok(conn) = self.require_connection() else {
            return;
        };
        let mut msg = CMsgClientChangeStatus::new();
        msg.set_persona_state(PERSONA_ONLINE);
        if let Err(e) = conn.send(msg).await {
            warn!(error = %e, "failed to set persona state to Online");
        }
    }

    async fn wait_for_game_connect_token(&self, timeout: Duration) -> Option<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        let mut asked = false;
        loop {
            if let Some(t) = self.take_game_connect_token().await {
                return Some(t);
            }
            if !asked {
                self.request_token_refill().await;
                asked = true;
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(TOKEN_POLL).await;
        }
    }

    /// Send the full list of active tickets (their CRCs) to the CM and check
    /// that it acknowledges each of them. The message also reports
    /// `tokens_left`, and Steam tops the pool up in response (observed: a fresh
    /// `GameConnectTokens` arrives ~0.3 s later). Like `ClientGamesPlayed`, the
    /// list is full-state: a ticket missing from it is cancelled.
    async fn send_auth_list(&self, inner: &Inner) -> Result<()> {
        let conn = self.require_connection()?;
        let tokens_left = self.game_connect_tokens.lock().await.len() as u32;
        let seq = self
            .legacy_auth
            .auth_list_seq
            .fetch_add(1, Ordering::Relaxed)
            + 1;

        let mut app_ids: Vec<u32> = inner.active.values().map(|c| c.appid).collect();
        app_ids.sort_unstable();
        app_ids.dedup();
        let expected: Vec<u32> = inner.active.values().map(|c| c.auth.ticket_crc()).collect();

        let mut msg = CMsgClientAuthList::new();
        msg.set_tokens_left(tokens_left);
        msg.set_message_sequence(seq);
        msg.tickets = inner.active.values().map(|c| c.auth.clone()).collect();
        msg.app_ids = app_ids;

        if expected.is_empty() {
            // Observed: the CM does not acknowledge an empty list. Cancelling
            // the last ticket is therefore fire-and-forget.
            tokio::time::timeout(CM_TIMEOUT, conn.send(msg))
                .await
                .context("timed out sending ClientAuthList")??;
            return Ok(());
        }

        let ack: CMsgClientAuthListAck = tokio::time::timeout(ACK_TIMEOUT, conn.job(msg))
            .await
            .context("timed out waiting for ClientAuthListAck")??;

        let missing: Vec<u32> = expected
            .iter()
            .copied()
            .filter(|crc| !ack.ticket_crc.contains(crc))
            .collect();
        if missing.is_empty() {
            debug!(
                tickets = expected.len(),
                tokens_left, "ClientAuthList acknowledged"
            );
        } else {
            warn!(?missing, acked = ?ack.ticket_crc, "CM did not acknowledge every ticket CRC");
        }
        Ok(())
    }

    /// Ask Steam for more Game Connect Tokens (done through an AuthList).
    async fn request_token_refill(&self) {
        let inner = self.legacy_auth.inner.lock().await;
        if let Err(e) = self.send_auth_list(&inner).await {
            warn!(error = %format!("{e:#}"), "token refill (ClientAuthList) failed");
        }
    }
}

// ---------------------------------------------------------------------------
// Pure helpers (unit-tested)
// ---------------------------------------------------------------------------

/// Games reported to Steam: every server connection, plus a bare "playing"
/// entry for the engine's AppID unless a server entry already covers it.
fn merged_games(inner: &Inner) -> Vec<GamePlayed> {
    let mut games: Vec<GamePlayed> = Vec::new();
    if let Some(appid) = inner.engine_appid {
        if !inner.active.values().any(|c| c.appid == appid) {
            let mut g = GamePlayed::new();
            g.set_game_id(u64::from(appid));
            games.push(g);
        }
    }
    games.extend(inner.active.values().map(|c| c.entry.clone()));
    games
}

/// One `GamePlayed` record for a server connection.
/// `token` is the same GC token that is inside the blob.
fn server_entry(
    appid: u32,
    server_steam_id: u64,
    ip: Ipv4Addr,
    port: u16,
    secure: bool,
    token: &[u8],
) -> GamePlayed {
    let mut g = GamePlayed::new();
    g.set_game_id(u64::from(appid));
    g.set_steam_id_gs(server_steam_id);
    // Valve documents the IP as host order (127.0.0.1 == 0x7f000001).
    g.set_deprecated_game_ip_address(u32::from(ip));
    g.set_game_port(u32::from(port));
    g.set_is_secure(secure);
    g.set_token(token.to_vec());
    g
}

/// Payload registered through `ClientAuthList`.
/// This is separate from the legacy auth blob returned to the game engine.
/// Its exact field semantics have not been independently verified.
fn build_auth_part(gc_token: &[u8], public_ip: u32, connect_ms: u32, counter: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(gc_token.len() + 32);
    put_prefixed(&mut b, gc_token);
    b.extend_from_slice(&24u32.to_le_bytes());
    for v in [1u32, 2, public_ip, 0, connect_ms, counter] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b
}

/// Record for `ClientAuthList`: the auth part and its CRC (as SteamKit does
/// for modern tickets).
fn auth_ticket(appid: u32, auth_part: Vec<u8>, crc: u32) -> CMsgAuthTicket {
    let mut t = CMsgAuthTicket::new();
    t.set_gameid(u64::from(appid));
    t.set_ticket(auth_part);
    t.set_ticket_crc(crc);
    t
}

/// Standard CRC-32 (IEEE 802.3), bitwise; inputs are tiny.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// SDK-compatible legacy auth blob:
///   u32 GC token length | GC token
///   u32 ownership ticket length | ownership ticket
fn build_legacy_blob(gc_token: &[u8], ownership: &[u8]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(8 + gc_token.len() + ownership.len());

    put_prefixed(&mut blob, gc_token);
    put_prefixed(&mut blob, ownership);

    blob
}

fn put_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data);
}

/// Offset of the owner's external IP inside an app ownership ticket:
/// u32 length | u32 version | u64 steamid | u32 appid | u32 external ip | ...
const OWNERSHIP_EXTERNAL_IP_OFFSET: usize = 20;

/// The session header carries the owner's external IPv4 as its four octets in
/// natural order (a.b.c.d), i.e. what `to_le_bytes` of the returned value
/// writes. Source, in order: `AURELIA_PUBLIC_IP` (override), the external IP
/// recorded in the ownership ticket (copied byte for byte), else 0. Steam's
/// logon response is consumed by steam-vent and never reaches subscribers.
fn header_ip(ownership: &[u8]) -> u32 {
    static OVERRIDE: OnceLock<Option<Ipv4Addr>> = OnceLock::new();
    let forced = OVERRIDE.get_or_init(|| {
        std::env::var("AURELIA_PUBLIC_IP")
            .ok()
            .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
    });
    if let Some(ip) = forced {
        return u32::from_le_bytes(ip.octets());
    }
    ownership
        .get(OWNERSHIP_EXTERNAL_IP_OFFSET..OWNERSHIP_EXTERNAL_IP_OFFSET + 4)
        .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Server steamid is derived from the ip so tests can tell entries apart.
    fn conn(appid: u32, ip: Ipv4Addr, port: u16) -> (ServerKey, ActiveConnection) {
        let sid = u64::from(u32::from(ip));
        (
            ServerKey { ip, port },
            ActiveConnection {
                appid,
                entry: server_entry(appid, sid, ip, port, true, &[1; 8]),
                auth: auth_ticket(appid, vec![1, 2, 3], 7),
            },
        )
    }

    #[test]
    fn crc32_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn legacy_blob_matches_sdk_layout() {
        let token = [0x11; 20];
        let ownership = [0x22; 178];
        let blob = build_legacy_blob(&token, &ownership);

        assert_eq!(blob.len(), 206);
        assert_eq!(&blob[0..4], &20u32.to_le_bytes());
        assert_eq!(&blob[4..24], &token);
        assert_eq!(&blob[24..28], &178u32.to_le_bytes());
        assert_eq!(&blob[28..206], &ownership);
    }

    #[test]
    fn engine_session_without_servers_reports_bare_game() {
        let inner = Inner {
            engine_appid: Some(10),
            ..Inner::default()
        };
        let games = merged_games(&inner);
        assert_eq!(games.len(), 1);
        assert_eq!(games[0].game_id(), 10);
        assert_eq!(games[0].game_port(), 0);
    }

    #[test]
    fn server_entry_replaces_bare_game_of_same_app() {
        let mut inner = Inner {
            engine_appid: Some(10),
            ..Inner::default()
        };
        let (k, c) = conn(10, Ipv4Addr::new(10, 0, 0, 1), 27015);
        inner.active.insert(k, c);
        let games = merged_games(&inner);
        assert_eq!(games.len(), 1);
        assert_eq!(games[0].game_port(), 27015);
    }

    #[test]
    fn idle_state_is_empty_and_servers_are_ordered() {
        let mut inner = Inner::default();
        assert!(merged_games(&inner).is_empty());
        for ip in [Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1)] {
            let (k, c) = conn(10, ip, 27015);
            inner.active.insert(k, c);
        }
        let games = merged_games(&inner);
        assert_eq!(games.len(), 2);
        assert_eq!(
            games[0].steam_id_gs(),
            u64::from(u32::from(Ipv4Addr::new(10, 0, 0, 1)))
        );
    }
}
