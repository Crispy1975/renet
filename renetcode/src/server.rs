#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used
)]

use std::{collections::HashMap, net::SocketAddr, time::Duration};

use crate::{
    crypto::generate_random_bytes,
    packet::{ChallengeToken, Packet},
    replay_protection::ReplayProtection,
    token::PrivateConnectToken,
    NetcodeError, NETCODE_CONNECT_TOKEN_PRIVATE_BYTES, NETCODE_CONNECT_TOKEN_XNONCE_BYTES, NETCODE_KEY_BYTES, NETCODE_MAC_BYTES,
    NETCODE_MAX_CLIENTS, NETCODE_MAX_PACKET_BYTES, NETCODE_MAX_PAYLOAD_BYTES, NETCODE_MAX_PENDING_CLIENTS, NETCODE_SEND_RATE,
    NETCODE_USER_DATA_BYTES, NETCODE_VERSION_INFO,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectionState {
    Disconnected,
    PendingResponse,
    Connected,
}

#[derive(Debug, Clone)]
struct Connection {
    confirmed: bool,
    client_id: u64,
    state: ConnectionState,
    send_key: [u8; NETCODE_KEY_BYTES],
    receive_key: [u8; NETCODE_KEY_BYTES],
    user_data: [u8; NETCODE_USER_DATA_BYTES],
    addr: SocketAddr,
    last_packet_received_time: Duration,
    last_packet_send_time: Duration,
    timeout_seconds: i32,
    sequence: u64,
    expire_timestamp: u64,
    first_challenge_sequence: u64,
    replay_protection: ReplayProtection,
}

#[derive(Debug, Copy, Clone)]
struct ConnectTokenEntry {
    client_to_server_key: [u8; NETCODE_KEY_BYTES],
    address: SocketAddr,
    expire_timestamp: u64,
    connected: bool,
}

/// A server that can generate packets from connect clients, that are encrypted, or process
/// incoming encrypted packets from clients. The server is agnostic from the transport layer, only
/// consuming and generating bytes that can be transported in any way desired.
#[derive(Debug)]
pub struct NetcodeServer {
    clients: Box<[Option<Connection>]>,
    pending_clients: HashMap<SocketAddr, Connection>,
    connect_token_entries: Box<[Option<ConnectTokenEntry>; NETCODE_MAX_CLIENTS * 2]>,
    protocol_id: u64,
    connect_key: [u8; NETCODE_KEY_BYTES],
    max_clients: usize,
    challenge_sequence: u64,
    challenge_key: [u8; NETCODE_KEY_BYTES],
    public_addresses: Vec<SocketAddr>,
    current_time: Duration,
    min_expire_timestamp: u64,
    global_sequence: u64,
    secure: bool,
    out: [u8; NETCODE_MAX_PACKET_BYTES],
}

/// Result from processing an packet in the server
#[derive(Debug, PartialEq, Eq)]
pub enum ServerResult<'a, 's> {
    /// Nothing needs to be done.
    None,
    /// A packet to be sent back to the processed address.
    PacketToSend { addr: SocketAddr, payload: &'s mut [u8] },
    /// A payload received from the client.
    Payload { client_id: u64, payload: &'a [u8] },
    /// A new client has connected
    ClientConnected {
        client_id: u64,
        addr: SocketAddr,
        user_data: Box<[u8; NETCODE_USER_DATA_BYTES]>,
        payload: &'s mut [u8],
    },
    /// The client connection has been terminated.
    ClientDisconnected {
        client_id: u64,
        addr: SocketAddr,
        payload: Option<&'s mut [u8]>,
    },
}

/// Configuration to establish a secure or unsecure connection with the server.
pub enum ServerAuthentication {
    /// Establishes a safe connection using a private key for encryption. The private key cannot be
    /// shared with the client. Connections are stablished using [crate::token::ConnectToken].
    ///
    /// See also [ClientAuthentication::Secure][crate::ClientAuthentication::Secure]
    Secure { private_key: [u8; NETCODE_KEY_BYTES] },
    /// Establishes unsafe connections with clients, useful for testing and prototyping.
    ///
    /// See also [ClientAuthentication::Unsecure][crate::ClientAuthentication::Unsecure]
    Unsecure,
}

pub struct ServerConfig {
    pub current_time: Duration,
    /// Maximum numbers of clients that can be connected at a time
    pub max_clients: usize,
    /// Unique identifier for this particular game/application.
    /// You can use a hash function with the current version of the game to generate this value
    /// so that older versions cannot connect to newer versions.
    pub protocol_id: u64,
    /// Publicly available addresses to which clients will attempt to connect.
    pub public_addresses: Vec<SocketAddr>,
    /// Authentication configuration for the server
    pub authentication: ServerAuthentication,
    /// Connect tokens expiring before this timestamp, in seconds since the Unix epoch, are ignored,
    /// so a restarted server can refuse those made before it started (0 accepts all)
    pub min_expire_timestamp: u64,
}

impl NetcodeServer {
    pub fn new(config: ServerConfig) -> Self {
        if config.max_clients > NETCODE_MAX_CLIENTS {
            // TODO: do we really need to set a max?
            //       only using for token entries
            panic!("The max clients allowed is {}", NETCODE_MAX_CLIENTS);
        }
        let challenge_key = generate_random_bytes();
        let clients = vec![None; config.max_clients].into_boxed_slice();

        let connect_key = match config.authentication {
            ServerAuthentication::Unsecure => [0; NETCODE_KEY_BYTES],
            ServerAuthentication::Secure { private_key } => private_key,
        };

        let secure = match config.authentication {
            ServerAuthentication::Unsecure => false,
            ServerAuthentication::Secure { .. } => true,
        };

        Self {
            clients,
            connect_token_entries: Box::new([None; NETCODE_MAX_CLIENTS * 2]),
            pending_clients: HashMap::new(),
            protocol_id: config.protocol_id,
            connect_key,
            max_clients: config.max_clients,
            challenge_sequence: 0,
            // Handshake packets share a client's key with its connection, whose sequences count up from 0
            global_sequence: 1 << 63,
            challenge_key,
            public_addresses: config.public_addresses,
            current_time: config.current_time,
            min_expire_timestamp: config.min_expire_timestamp,
            secure,
            out: [0u8; NETCODE_MAX_PACKET_BYTES],
        }
    }

    #[doc(hidden)]
    pub fn __test() -> Self {
        let config = ServerConfig {
            current_time: Duration::ZERO,
            max_clients: 32,
            protocol_id: 0,
            public_addresses: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            authentication: ServerAuthentication::Unsecure,
            min_expire_timestamp: 0,
        };
        Self::new(config)
    }

    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.public_addresses.clone()
    }

    pub fn current_time(&self) -> Duration {
        self.current_time
    }

    fn find_or_add_connect_token_entry(&mut self, new_entry: ConnectTokenEntry) -> bool {
        let same_token = |entry: &&ConnectTokenEntry| entry.client_to_server_key == new_entry.client_to_server_key;
        if let Some(entry) = self.connect_token_entries.iter().flatten().find(same_token) {
            return !entry.connected && entry.address == new_entry.address;
        }

        // A token is remembered until it expires, so one that has connected can never connect again
        let now = self.current_time.as_secs();
        let free = self
            .connect_token_entries
            .iter_mut()
            .find(|entry| entry.is_none_or(|entry| entry.expire_timestamp <= now));
        match free {
            Some(free) => {
                *free = Some(new_entry);
                true
            }
            None => false,
        }
    }

    /// Returns the user data from the connected client.
    pub fn user_data(&self, client_id: u64) -> Option<[u8; NETCODE_USER_DATA_BYTES]> {
        if let Some(client) = find_client_by_id(&self.clients, client_id) {
            return Some(client.user_data);
        }

        None
    }

    /// Returns the duration since the connected client last received a packet.
    /// Useful to detect users that are timing out.
    pub fn time_since_last_received_packet(&self, client_id: u64) -> Option<Duration> {
        if let Some(client) = find_client_by_id(&self.clients, client_id) {
            let time = self.current_time.saturating_sub(client.last_packet_received_time);
            return Some(time);
        }

        None
    }

    /// Returns the client address if connected.
    pub fn client_addr(&self, client_id: u64) -> Option<SocketAddr> {
        if let Some(client) = find_client_by_id(&self.clients, client_id) {
            return Some(client.addr);
        }

        None
    }

    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "a u64 counted up once per packet cannot overflow, and `len` is what `encode` wrote to `out`"
    )]
    fn handle_connection_request<'a>(
        &mut self,
        addr: SocketAddr,
        version_info: [u8; 13],
        protocol_id: u64,
        expire_timestamp: u64,
        xnonce: [u8; NETCODE_CONNECT_TOKEN_XNONCE_BYTES],
        data: [u8; NETCODE_CONNECT_TOKEN_PRIVATE_BYTES],
    ) -> Result<ServerResult<'a, '_>, NetcodeError> {
        if version_info != *NETCODE_VERSION_INFO {
            return Err(NetcodeError::InvalidVersion);
        }

        if protocol_id != self.protocol_id {
            return Err(NetcodeError::InvalidProtocolID);
        }

        if self.current_time.as_secs() >= expire_timestamp || expire_timestamp < self.min_expire_timestamp {
            return Err(NetcodeError::Expired);
        }

        let connect_token = PrivateConnectToken::decode(&data, self.protocol_id, expire_timestamp, &xnonce, &self.connect_key)?;

        // Skip host list check when unsecure
        if self.secure {
            let in_host_list = connect_token
                .server_addresses
                .iter()
                .filter_map(|host| *host)
                .any(|addr| self.public_addresses.contains(&addr));

            if !in_host_list {
                return Err(NetcodeError::NotInHostList);
            }
        }

        let addr_already_connected = find_client_mut_by_addr(&mut self.clients, addr).is_some();
        let id_already_connected = find_client_mut_by_id(&mut self.clients, connect_token.client_id).is_some();
        if id_already_connected || addr_already_connected {
            log::debug!(
                "Connection request denied: client {} already connected (address: {}).",
                connect_token.client_id,
                addr
            );
            return Ok(ServerResult::None);
        }

        if !self.pending_clients.contains_key(&addr) && self.pending_clients.len() >= NETCODE_MAX_PENDING_CLIENTS {
            log::warn!(
                "Connection request denied: reached max amount allowed of pending clients ({}).",
                NETCODE_MAX_PENDING_CLIENTS
            );
            return Ok(ServerResult::None);
        }

        if self.clients.iter().flatten().count() >= self.max_clients {
            self.pending_clients.remove(&addr);
            let packet = Packet::ConnectionDenied;
            let len = packet.encode(
                &mut self.out,
                self.protocol_id,
                Some((self.global_sequence, &connect_token.server_to_client_key)),
            )?;
            self.global_sequence += 1;
            return Ok(ServerResult::PacketToSend {
                addr,
                payload: &mut self.out[..len],
            });
        }

        let connect_token_entry = ConnectTokenEntry {
            client_to_server_key: connect_token.client_to_server_key,
            address: addr,
            expire_timestamp,
            connected: false,
        };

        if !self.find_or_add_connect_token_entry(connect_token_entry) {
            log::warn!("Connection request denied: unable to add connect token entry");
            return Ok(ServerResult::None);
        }

        self.challenge_sequence += 1;
        let packet = Packet::generate_challenge(
            connect_token.client_id,
            &connect_token.user_data,
            self.challenge_sequence,
            &self.challenge_key,
        )?;

        let len = packet.encode(
            &mut self.out,
            self.protocol_id,
            Some((self.global_sequence, &connect_token.server_to_client_key)),
        )?;
        self.global_sequence += 1;

        log::trace!("Connection request from Client {}", connect_token.client_id);

        let pending = self.pending_clients.entry(addr).or_insert_with(|| Connection {
            confirmed: false,
            sequence: 0,
            client_id: connect_token.client_id,
            last_packet_received_time: self.current_time,
            last_packet_send_time: self.current_time,
            addr,
            state: ConnectionState::PendingResponse,
            send_key: connect_token.server_to_client_key,
            receive_key: connect_token.client_to_server_key,
            timeout_seconds: connect_token.timeout_seconds,
            expire_timestamp,
            user_data: connect_token.user_data,
            first_challenge_sequence: self.challenge_sequence,
            replay_protection: ReplayProtection::new(),
        });
        pending.last_packet_received_time = self.current_time;
        pending.last_packet_send_time = self.current_time;

        Ok(ServerResult::PacketToSend {
            addr,
            payload: &mut self.out[..len],
        })
    }

    /// Returns an encoded packet payload to be sent to the client
    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "a u64 counted up once per packet cannot overflow, and `len` is what `encode` wrote to `out`"
    )]
    pub fn generate_payload_packet<'s>(&'s mut self, client_id: u64, payload: &[u8]) -> Result<(SocketAddr, &'s mut [u8]), NetcodeError> {
        if payload.len() > NETCODE_MAX_PAYLOAD_BYTES {
            return Err(NetcodeError::PayloadAboveLimit);
        }

        if let Some(client) = find_client_mut_by_id(&mut self.clients, client_id) {
            let packet = Packet::Payload(payload);
            let len = packet.encode(&mut self.out, self.protocol_id, Some((client.sequence, &client.send_key)))?;
            client.sequence += 1;
            client.last_packet_send_time = self.current_time;

            return Ok((client.addr, &mut self.out[..len]));
        }

        Err(NetcodeError::ClientNotFound)
    }

    /// Process an packet from the especifed address. Returns a server result, check out
    /// [ServerResult].
    pub fn process_packet<'a, 's>(&'s mut self, addr: SocketAddr, buffer: &'a mut [u8]) -> ServerResult<'a, 's> {
        match self.process_packet_internal(addr, buffer) {
            Err(e) => {
                log::error!("Failed to process packet: {}", e);
                ServerResult::None
            }
            Ok(r) => r,
        }
    }

    fn process_packet_internal<'a, 's>(&'s mut self, addr: SocketAddr, buffer: &'a mut [u8]) -> Result<ServerResult<'a, 's>, NetcodeError> {
        if buffer.len() < 2 + NETCODE_MAC_BYTES {
            return Err(NetcodeError::PacketTooSmall);
        }

        // Handle connected client
        if let Some((slot, client)) = find_client_mut_by_addr(&mut self.clients, addr) {
            let (_, packet) = Packet::decode(
                buffer,
                self.protocol_id,
                Some(&client.receive_key),
                Some(&mut client.replay_protection),
            )?;
            log::trace!(
                "Received packet from connected client ({}): {:?}",
                client.client_id,
                packet.packet_type()
            );

            match client.state {
                ConnectionState::Connected => match packet {
                    #[allow(clippy::indexing_slicing, reason = "`slot` is where `client` was found")]
                    Packet::Disconnect => {
                        client.state = ConnectionState::Disconnected;
                        let client_id = client.client_id;
                        self.clients[slot] = None;
                        log::trace!("Client {} requested to disconnect", client_id);
                        return Ok(ServerResult::ClientDisconnected {
                            client_id,
                            addr,
                            payload: None,
                        });
                    }
                    Packet::Payload(payload) => {
                        client.last_packet_received_time = self.current_time;
                        if !client.confirmed {
                            log::trace!("Confirmed connection for Client {}", client.client_id);
                            client.confirmed = true;
                        }
                        return Ok(ServerResult::Payload {
                            client_id: client.client_id,
                            payload,
                        });
                    }
                    Packet::KeepAlive { .. } => {
                        client.last_packet_received_time = self.current_time;
                        if !client.confirmed {
                            log::trace!("Confirmed connection for Client {}", client.client_id);
                            client.confirmed = true;
                        }
                        return Ok(ServerResult::None);
                    }
                    _ => return Ok(ServerResult::None),
                },
                _ => return Ok(ServerResult::None),
            }
        }

        // Handle pending client
        if let Some(pending) = self.pending_clients.get_mut(&addr) {
            let (_, packet) = Packet::decode(
                buffer,
                self.protocol_id,
                Some(&pending.receive_key),
                Some(&mut pending.replay_protection),
            )?;
            log::trace!("Received packet from pending client ({}): {:?}", addr, packet.packet_type());
            match packet {
                Packet::ConnectionRequest {
                    protocol_id,
                    expire_timestamp,
                    data,
                    xnonce,
                    version_info,
                } => {
                    return self.handle_connection_request(addr, version_info, protocol_id, expire_timestamp, xnonce, data);
                }
                Packet::Response {
                    token_data,
                    token_sequence,
                } => {
                    let challenge_token = ChallengeToken::decode(token_data, token_sequence, &self.challenge_key)?;
                    if challenge_token.client_id != pending.client_id {
                        log::debug!(
                            "Ignored connection response for Client {}, challenge token is for Client {}.",
                            pending.client_id,
                            challenge_token.client_id
                        );
                        return Ok(ServerResult::None);
                    }

                    // A response replayed from an earlier connection answers a challenge sent before this one
                    if token_sequence < pending.first_challenge_sequence {
                        log::debug!(
                            "Ignored connection response for Client {}, challenge token is from an earlier connection.",
                            pending.client_id
                        );
                        return Ok(ServerResult::None);
                    }

                    #[allow(clippy::unwrap_used, reason = "`pending` was found at `addr`")]
                    let mut pending = self.pending_clients.remove(&addr).unwrap();
                    if find_client_slot_by_id(&self.clients, challenge_token.client_id).is_some() {
                        log::debug!(
                            "Ignored connection response for Client {}, already connected.",
                            challenge_token.client_id
                        );
                        return Ok(ServerResult::None);
                    }
                    match self.clients.iter().position(|c| c.is_none()) {
                        #[allow(
                            clippy::arithmetic_side_effects,
                            clippy::indexing_slicing,
                            reason = "a u64 counted up once per packet cannot overflow, and `len` is what `encode` wrote to `out`"
                        )]
                        None => {
                            let packet = Packet::ConnectionDenied;
                            let len = packet.encode(&mut self.out, self.protocol_id, Some((self.global_sequence, &pending.send_key)))?;
                            self.global_sequence += 1;
                            return Ok(ServerResult::PacketToSend {
                                addr,
                                payload: &mut self.out[..len],
                            });
                        }
                        #[allow(
                            clippy::arithmetic_side_effects,
                            clippy::indexing_slicing,
                            reason = "a u64 counted up once per packet cannot overflow, `client_index` is the empty slot found, and `len` is what `encode` wrote to `out`"
                        )]
                        Some(client_index) => {
                            let same_token = |entry: &&mut ConnectTokenEntry| entry.client_to_server_key == pending.receive_key;
                            if let Some(entry) = self.connect_token_entries.iter_mut().flatten().find(same_token) {
                                entry.connected = true;
                            }
                            pending.state = ConnectionState::Connected;
                            pending.user_data = challenge_token.user_data;
                            pending.last_packet_received_time = self.current_time;
                            pending.last_packet_send_time = self.current_time;

                            let packet = Packet::KeepAlive {
                                max_clients: self.max_clients as u32,
                                client_index: client_index as u32,
                            };
                            let len = packet.encode(&mut self.out, self.protocol_id, Some((pending.sequence, &pending.send_key)))?;
                            pending.sequence += 1;

                            let client_id: u64 = pending.client_id;
                            let user_data: [u8; NETCODE_USER_DATA_BYTES] = pending.user_data;
                            self.clients[client_index] = Some(pending);

                            return Ok(ServerResult::ClientConnected {
                                client_id,
                                addr,
                                user_data: Box::new(user_data),
                                payload: &mut self.out[..len],
                            });
                        }
                    }
                }
                _ => return Ok(ServerResult::None),
            }
        }

        // Handle new client
        let (_, packet) = Packet::decode(buffer, self.protocol_id, None, None)?;
        match packet {
            Packet::ConnectionRequest {
                data,
                protocol_id,
                expire_timestamp,
                xnonce,
                version_info,
            } => self.handle_connection_request(addr, version_info, protocol_id, expire_timestamp, xnonce, data),
            _ => unreachable!("Decoding packet without key can only return ConnectionRequest packets"),
        }
    }

    pub fn clients_slot(&self) -> Vec<usize> {
        self.clients
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| if slot.is_some() { Some(index) } else { None })
            .collect()
    }

    /// Returns the ids from the connected clients (iterator).
    pub fn clients_id_iter(&self) -> impl Iterator<Item = u64> + '_ {
        self.clients.iter().filter_map(|slot| slot.as_ref().map(|client| client.client_id))
    }

    /// Returns the ids from the connected clients.
    pub fn clients_id(&self) -> Vec<u64> {
        self.clients_id_iter().collect()
    }

    /// Returns the maximum number of clients that can be connected.
    pub fn max_clients(&self) -> usize {
        self.max_clients
    }

    /// Update the maximum numbers of clients that can be connected
    ///
    /// Changing the `max_clients` to a lower value than the current number of connect clients
    /// does not disconnect clients. So [`NetcodeServer::connected_clients()`] can return a
    /// higher value than [`NetcodeServer::max_clients()`].
    pub fn set_max_clients(&mut self, max_clients: usize) {
        let max_clients = max_clients.min(NETCODE_MAX_CLIENTS);
        log::debug!("Netcode max_clients set to {}", max_clients);

        self.max_clients = max_clients;
    }

    /// Returns current number of clients connected.
    pub fn connected_clients(&self) -> usize {
        self.clients.iter().filter(|slot| slot.is_some()).count()
    }

    /// Advance the server current time, and remove any pending connections that have expired.
    pub fn update(&mut self, duration: Duration) {
        self.current_time = self.current_time.saturating_add(duration);

        for client in self.pending_clients.values_mut() {
            if self.current_time.as_secs() > client.expire_timestamp {
                log::debug!("Pending Client {} disconnected, connection token expired.", client.client_id);
                client.state = ConnectionState::Disconnected;
            }
        }

        self.pending_clients.retain(|_, c| c.state != ConnectionState::Disconnected);
    }

    /// Updates the client, returns a ServerResult.
    ///
    /// # Example
    /// ```
    /// # use renetcode::ServerResult;
    /// # let mut server = renetcode::NetcodeServer::__test();
    /// for client_id in server.clients_id().into_iter() {
    ///     match server.update_client(client_id) {
    ///         ServerResult::PacketToSend { payload, addr } => send_to(payload, addr),
    ///         _ => { /* ... */ }
    ///     }
    /// }
    /// # fn send_to(p: &[u8], addr: std::net::SocketAddr) {}
    /// ```
    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "`slot` is where the client was found, a u64 counted up once per packet cannot overflow, and `len` is what `encode` wrote to `out`"
    )]
    pub fn update_client(&mut self, client_id: u64) -> ServerResult<'_, '_> {
        let slot = match find_client_slot_by_id(&self.clients, client_id) {
            None => return ServerResult::None,
            Some(slot) => slot,
        };

        if let Some(client) = &mut self.clients[slot] {
            let connection_timed_out = client.timeout_seconds > 0
                && self.current_time.saturating_sub(client.last_packet_received_time) > Duration::from_secs(client.timeout_seconds as u64);
            if connection_timed_out {
                log::debug!("Client {} disconnected, connection timed out", client.client_id);
                client.state = ConnectionState::Disconnected;
            }

            if client.state == ConnectionState::Disconnected {
                let packet = Packet::Disconnect;
                let sequence = client.sequence;
                let send_key = client.send_key;
                let addr = client.addr;
                self.clients[slot] = None;

                let len = match packet.encode(&mut self.out, self.protocol_id, Some((sequence, &send_key))) {
                    Err(e) => {
                        log::error!("Failed to encode disconnect packet: {}", e);
                        return ServerResult::ClientDisconnected {
                            client_id,
                            addr,
                            payload: None,
                        };
                    }
                    Ok(len) => len,
                };

                return ServerResult::ClientDisconnected {
                    client_id,
                    addr,
                    payload: Some(&mut self.out[..len]),
                };
            }

            if self.current_time.saturating_sub(client.last_packet_send_time) >= NETCODE_SEND_RATE {
                let packet = Packet::KeepAlive {
                    client_index: slot as u32,
                    max_clients: self.max_clients as u32,
                };

                let len = match packet.encode(&mut self.out, self.protocol_id, Some((client.sequence, &client.send_key))) {
                    Err(e) => {
                        log::error!("Failed to encode keep alive packet: {}", e);
                        return ServerResult::None;
                    }
                    Ok(len) => len,
                };
                client.sequence += 1;
                client.last_packet_send_time = self.current_time;
                return ServerResult::PacketToSend {
                    addr: client.addr,
                    payload: &mut self.out[..len],
                };
            }
        }

        ServerResult::None
    }

    pub fn is_client_connected(&self, client_id: u64) -> bool {
        find_client_slot_by_id(&self.clients, client_id).is_some()
    }

    /// Disconnect an client and returns its address and a disconnect packet to be sent to them.
    // TODO: we can return Result<PacketToSend, NetcodeError>
    //       but the library user would need to be aware that he has to run
    //       the same code as Result::ClientDisconnected
    #[allow(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        reason = "`slot` is where the client was found, and `len` is what `encode` wrote to `out`"
    )]
    pub fn disconnect(&mut self, client_id: u64) -> ServerResult<'_, '_> {
        if let Some(slot) = find_client_slot_by_id(&self.clients, client_id) {
            let client = self.clients[slot].take().unwrap();
            let packet = Packet::Disconnect;

            let len = match packet.encode(&mut self.out, self.protocol_id, Some((client.sequence, &client.send_key))) {
                Err(e) => {
                    log::error!("Failed to encode disconnect packet: {}", e);
                    return ServerResult::ClientDisconnected {
                        client_id,
                        addr: client.addr,
                        payload: None,
                    };
                }
                Ok(len) => len,
            };
            return ServerResult::ClientDisconnected {
                client_id,
                addr: client.addr,
                payload: Some(&mut self.out[..len]),
            };
        }

        ServerResult::None
    }
}

fn find_client_mut_by_id(clients: &mut [Option<Connection>], client_id: u64) -> Option<&mut Connection> {
    clients.iter_mut().flatten().find(|c| c.client_id == client_id)
}

fn find_client_by_id(clients: &[Option<Connection>], client_id: u64) -> Option<&Connection> {
    clients.iter().flatten().find(|c| c.client_id == client_id)
}

fn find_client_slot_by_id(clients: &[Option<Connection>], client_id: u64) -> Option<usize> {
    clients.iter().enumerate().find_map(|(i, c)| match c {
        Some(c) if c.client_id == client_id => Some(i),
        _ => None,
    })
}

fn find_client_mut_by_addr(clients: &mut [Option<Connection>], addr: SocketAddr) -> Option<(usize, &mut Connection)> {
    clients.iter_mut().enumerate().find_map(|(i, c)| match c {
        Some(c) if c.addr == addr => Some((i, c)),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use crate::{
        client::NetcodeClient,
        packet::PacketType,
        random_packets::{encrypted_packet, unauthenticated_packet, RANDOM_PACKETS},
        token::ConnectToken,
        ClientAuthentication,
    };

    use super::*;

    const TEST_KEY: &[u8; NETCODE_KEY_BYTES] = b"an example very very secret key."; // 32-bytes
    const TEST_PROTOCOL_ID: u64 = 7;

    fn new_server() -> NetcodeServer {
        let config = ServerConfig {
            current_time: Duration::ZERO,
            max_clients: 16,
            protocol_id: TEST_PROTOCOL_ID,
            public_addresses: vec!["127.0.0.1:5000".parse().unwrap()],
            authentication: ServerAuthentication::Secure { private_key: *TEST_KEY },
            min_expire_timestamp: 0,
        };
        NetcodeServer::new(config)
    }

    #[test]
    fn server_connection() {
        let mut server = new_server();
        let server_addresses: Vec<SocketAddr> = server.addresses();
        let user_data = generate_random_bytes();
        let expire_seconds = 3;
        let client_id = 4;
        let timeout_seconds = 5;
        let client_addr: SocketAddr = "127.0.0.1:3000".parse().unwrap();
        let connect_token = ConnectToken::generate(
            Duration::ZERO,
            TEST_PROTOCOL_ID,
            expire_seconds,
            client_id,
            timeout_seconds,
            server_addresses,
            Some(&user_data),
            TEST_KEY,
        )
        .unwrap();
        let client_auth = ClientAuthentication::Secure { connect_token };
        let mut client = NetcodeClient::new(Duration::ZERO, client_auth).unwrap();
        let (client_packet, _) = client.update(Duration::ZERO).unwrap();

        let result = server.process_packet(client_addr, client_packet);
        assert!(matches!(result, ServerResult::PacketToSend { .. }));
        match result {
            ServerResult::PacketToSend { payload, .. } => client.process_packet(payload),
            _ => unreachable!(),
        };

        assert!(!client.is_connected());
        let (client_packet, _) = client.update(Duration::ZERO).unwrap();
        let result = server.process_packet(client_addr, client_packet);

        match result {
            ServerResult::ClientConnected {
                client_id: r_id,
                user_data: r_data,
                payload,
                ..
            } => {
                assert_eq!(client_id, r_id);
                assert_eq!(user_data, *r_data);
                client.process_packet(payload)
            }
            _ => unreachable!(),
        };

        assert!(client.is_connected());

        for _ in 0..3 {
            let payload = [7u8; 300];
            let (_, packet) = server.generate_payload_packet(client_id, &payload).unwrap();
            let result_payload = client.process_packet(packet).unwrap();
            assert_eq!(payload, result_payload);
        }

        let result = server.update_client(client_id);
        assert_eq!(result, ServerResult::None);
        server.update(NETCODE_SEND_RATE);

        let result = server.update_client(client_id);
        match result {
            ServerResult::PacketToSend { payload, .. } => {
                assert!(client.process_packet(payload).is_none());
            }
            _ => unreachable!(),
        }

        let client_payload = [2u8; 300];
        let (_, packet) = client.generate_payload_packet(&client_payload).unwrap();

        match server.process_packet(client_addr, packet) {
            ServerResult::Payload { client_id: id, payload } => {
                assert_eq!(id, client_id);
                assert_eq!(client_payload, payload);
            }
            _ => unreachable!(),
        }

        assert!(server.is_client_connected(client_id));
        let result = server.disconnect(client_id);
        match result {
            ServerResult::ClientDisconnected {
                payload: Some(payload), ..
            } => {
                assert!(client.is_connected());
                assert!(client.process_packet(payload).is_none());
                assert!(!client.is_connected());
            }
            _ => unreachable!(),
        }

        assert!(!server.is_client_connected(client_id));
    }

    const CLIENT_ADDR: &str = "127.0.0.1:3000";
    const CLIENT_ID: u64 = 4;
    const TIMEOUT_SECONDS: i32 = 5;

    struct Handshake {
        client_key: [u8; NETCODE_KEY_BYTES],
        request: Vec<u8>,
        response: Vec<u8>,
    }

    // Connects a client that answers its challenge after `response_delay`, and returns the packets it sent
    fn connect_client(server: &mut NetcodeServer, response_delay: Duration) -> Handshake {
        let connect_token = ConnectToken::generate(
            Duration::ZERO,
            TEST_PROTOCOL_ID,
            30,
            CLIENT_ID,
            TIMEOUT_SECONDS,
            server.addresses(),
            None,
            TEST_KEY,
        )
        .unwrap();
        let client_key = connect_token.client_to_server_key;
        let client_auth = ClientAuthentication::Secure { connect_token };
        let mut client = NetcodeClient::new(Duration::ZERO, client_auth).unwrap();
        let client_addr: SocketAddr = CLIENT_ADDR.parse().unwrap();
        let (client_packet, _) = client.update(Duration::ZERO).unwrap();
        let request = client_packet.to_vec();
        let ServerResult::PacketToSend { payload, .. } = server.process_packet(client_addr, client_packet) else {
            unreachable!();
        };
        client.process_packet(payload);

        server.update(response_delay);
        let (client_packet, _) = client.update(response_delay).unwrap();
        let response = client_packet.to_vec();
        let mut buffer = response.clone();
        let result = server.process_packet(client_addr, &mut buffer);
        assert!(matches!(result, ServerResult::ClientConnected { .. }));
        Handshake {
            client_key,
            request,
            response,
        }
    }

    #[test]
    fn unauthenticated_packets_do_not_refresh_timeout() {
        let client_addr: SocketAddr = CLIENT_ADDR.parse().unwrap();
        let connection_request = vec![0u8; 1 + 13 + 8 + 8 + NETCODE_CONNECT_TOKEN_XNONCE_BYTES + NETCODE_CONNECT_TOKEN_PRIVATE_BYTES];

        for replay_response in [false, true] {
            let mut server = new_server();
            let handshake = connect_client(&mut server, Duration::ZERO);
            // Neither a connection request nor a replayed response proves the client is still there
            let packet = if replay_response { handshake.response } else { connection_request.clone() };
            for _ in 0..=TIMEOUT_SECONDS {
                server.update(Duration::from_secs(1));
                assert_eq!(server.process_packet(client_addr, &mut packet.clone()), ServerResult::None);
            }

            let result = server.update_client(CLIENT_ID);
            assert!(matches!(result, ServerResult::ClientDisconnected { .. }));
        }
    }

    #[test]
    fn keep_alive_and_payload_refresh_timeout() {
        let client_addr: SocketAddr = CLIENT_ADDR.parse().unwrap();

        for packet in [
            Packet::KeepAlive {
                client_index: 0,
                max_clients: 0,
            },
            Packet::Payload(&[]),
        ] {
            let mut server = new_server();
            let Handshake { client_key, .. } = connect_client(&mut server, Duration::ZERO);
            for sequence in 0..=TIMEOUT_SECONDS as u64 {
                server.update(Duration::from_secs(1));
                let mut buffer = [0u8; NETCODE_MAX_PACKET_BYTES];
                let len = packet.encode(&mut buffer, TEST_PROTOCOL_ID, Some((sequence, &client_key))).unwrap();
                server.process_packet(client_addr, &mut buffer[..len]);
            }

            let result = server.update_client(CLIENT_ID);
            assert!(!matches!(result, ServerResult::ClientDisconnected { .. }));
        }
    }

    #[test]
    fn connection_response_starts_timeout() {
        let mut server = new_server();
        let before_timeout = Duration::from_secs(TIMEOUT_SECONDS as u64 - 1);
        connect_client(&mut server, before_timeout);

        server.update(before_timeout);
        let result = server.update_client(CLIENT_ID);
        assert!(!matches!(result, ServerResult::ClientDisconnected { .. }));
    }

    #[test]
    fn unauthenticated_connection_request_does_not_refresh_pending_client() {
        let mut server = new_server();
        let client_addr: SocketAddr = CLIENT_ADDR.parse().unwrap();
        let Handshake { mut request, .. } = connect_client(&mut new_server(), Duration::ZERO);
        let result = server.process_packet(client_addr, &mut request);
        assert!(matches!(result, ServerResult::PacketToSend { .. }));

        server.update(Duration::from_secs(1));
        server.process_packet(client_addr, &mut vec![0; request.len()]);
        assert_eq!(server.pending_clients[&client_addr].last_packet_received_time, Duration::ZERO);
    }

    #[test]
    fn client_disconnect_packet_disconnects_it() {
        let mut server = new_server();
        let client_addr: SocketAddr = CLIENT_ADDR.parse().unwrap();
        let Handshake { client_key, .. } = connect_client(&mut server, Duration::ZERO);
        let mut buffer = [0u8; NETCODE_MAX_PACKET_BYTES];
        let len = Packet::Disconnect
            .encode(&mut buffer, TEST_PROTOCOL_ID, Some((1, &client_key)))
            .unwrap();
        let disconnected = ServerResult::ClientDisconnected {
            client_id: CLIENT_ID,
            addr: client_addr,
            payload: None,
        };
        assert_eq!(server.process_packet(client_addr, &mut buffer[..len]), disconnected);
        assert!(!server.is_client_connected(CLIENT_ID));
    }

    #[test]
    fn time_since_last_received_packet_counts_from_its_last_packet() {
        let mut server = new_server();
        connect_client(&mut server, Duration::ZERO);
        server.update(Duration::from_secs(2));
        assert_eq!(server.time_since_last_received_packet(CLIENT_ID), Some(Duration::from_secs(2)));
    }

    #[test]
    fn client_times_out_only_after_its_timeout() {
        let mut server = new_server();
        connect_client(&mut server, Duration::ZERO);
        server.update(Duration::from_secs(TIMEOUT_SECONDS as u64));
        assert!(!matches!(server.update_client(CLIENT_ID), ServerResult::ClientDisconnected { .. }));

        server.update(Duration::from_nanos(1));
        assert!(matches!(server.update_client(CLIENT_ID), ServerResult::ClientDisconnected { .. }));
    }

    #[test]
    fn connect_token_with_zero_timeout_never_times_out() {
        let mut server = new_server();
        let mut client = test_client(&server, 1, 0);
        send_next_packet(&mut server, &mut client);
        send_next_packet(&mut server, &mut client);
        let long_silence = Duration::from_secs(20);

        server.update(long_silence);
        assert!(!matches!(server.update_client(1), ServerResult::ClientDisconnected { .. }));
        client.client.update(long_silence);
        assert!(client.client.is_connected());
    }

    #[test]
    fn connect_token_connects_once() {
        let mut server = new_server();
        let handshake = connect_client(&mut server, Duration::ZERO);
        server.disconnect(CLIENT_ID);

        for addr in [CLIENT_ADDR, "127.0.0.1:3001"] {
            let mut request = handshake.request.clone();
            assert_eq!(server.process_packet(addr.parse().unwrap(), &mut request), ServerResult::None);
        }
    }

    #[test]
    fn connect_token_denied_while_full_connects_from_another_address() {
        let mut server = one_seat_server();
        let (mut seated, mut denied) = (test_client(&server, 1, TIMEOUT_SECONDS), test_client(&server, 2, TIMEOUT_SECONDS));
        send_next_packet(&mut server, &mut seated);
        send_next_packet(&mut server, &mut seated);
        assert!(matches!(
            send_next_packet(&mut server, &mut denied),
            (PacketType::ConnectionDenied, _)
        ));
        server.disconnect(1);

        let mut request = denied.sent[0].clone();
        let ServerResult::PacketToSend { payload, .. } = server.process_packet("127.0.0.1:3001".parse().unwrap(), &mut request) else {
            panic!("no answer");
        };
        let (_, packet) = Packet::decode(payload, TEST_PROTOCOL_ID, Some(&denied.server_to_client_key), None).unwrap();
        assert!(matches!(packet.packet_type(), PacketType::Challenge));
    }

    #[test]
    fn connect_token_expiring_before_min_expire_timestamp_is_ignored_and_one_expiring_at_it_is_challenged() {
        let token_expire_timestamp = 30;
        let mut server = one_seat_server_ignoring_tokens_expiring_before(token_expire_timestamp + 1);
        let mut client = test_client(&server, 1, TIMEOUT_SECONDS);
        let (request, _) = client.client.update(Duration::ZERO).unwrap();
        assert_eq!(server.process_packet(client.addr, request), ServerResult::None);
        assert!(server.connect_token_entries.iter().all(Option::is_none));

        let mut server = one_seat_server_ignoring_tokens_expiring_before(token_expire_timestamp);
        let mut client = test_client(&server, 1, TIMEOUT_SECONDS);
        assert!(matches!(send_next_packet(&mut server, &mut client), (PacketType::Challenge, _)));
    }

    #[test]
    fn connect_token_history_frees_only_expired_tokens() {
        let mut server = new_server();
        let expire_seconds = 10;
        let new_entry = || ConnectTokenEntry {
            client_to_server_key: generate_random_bytes(),
            address: CLIENT_ADDR.parse().unwrap(),
            expire_timestamp: expire_seconds,
            connected: false,
        };
        for _ in 0..NETCODE_MAX_CLIENTS * 2 {
            assert!(server.find_or_add_connect_token_entry(new_entry()));
        }
        assert!(!server.find_or_add_connect_token_entry(new_entry()));

        server.update(Duration::from_secs(expire_seconds));
        assert!(server.find_or_add_connect_token_entry(new_entry()));
    }

    struct TestClient {
        addr: SocketAddr,
        server_to_client_key: [u8; NETCODE_KEY_BYTES],
        client: NetcodeClient,
        sent: Vec<Vec<u8>>,
    }

    fn one_seat_server() -> NetcodeServer {
        one_seat_server_ignoring_tokens_expiring_before(0)
    }

    fn one_seat_server_ignoring_tokens_expiring_before(min_expire_timestamp: u64) -> NetcodeServer {
        NetcodeServer::new(ServerConfig {
            current_time: Duration::ZERO,
            max_clients: 1,
            protocol_id: TEST_PROTOCOL_ID,
            public_addresses: vec!["127.0.0.1:5000".parse().unwrap()],
            authentication: ServerAuthentication::Secure { private_key: *TEST_KEY },
            min_expire_timestamp,
        })
    }

    fn test_client(server: &NetcodeServer, client_id: u16, timeout_seconds: i32) -> TestClient {
        let connect_token = ConnectToken::generate(
            Duration::ZERO,
            TEST_PROTOCOL_ID,
            30,
            client_id.into(),
            timeout_seconds,
            server.addresses(),
            None,
            TEST_KEY,
        )
        .unwrap();
        TestClient {
            addr: SocketAddr::from(([127, 0, 0, 1], client_id)),
            server_to_client_key: connect_token.server_to_client_key,
            client: NetcodeClient::new(Duration::ZERO, ClientAuthentication::Secure { connect_token }).unwrap(),
            sent: Vec::new(),
        }
    }

    fn send_next_packet(server: &mut NetcodeServer, test_client: &mut TestClient) -> (PacketType, u64) {
        let (packet, _) = test_client.client.update(Duration::ZERO).unwrap();
        test_client.sent.push(packet.to_vec());
        let mut answer = match server.process_packet(test_client.addr, packet) {
            ServerResult::PacketToSend { payload, .. } | ServerResult::ClientConnected { payload, .. } => payload.to_vec(),
            result => panic!("no answer: {result:?}"),
        };
        test_client.client.process_packet(&mut answer.clone());
        let (sequence, packet) = Packet::decode(&mut answer, TEST_PROTOCOL_ID, Some(&test_client.server_to_client_key), None).unwrap();
        (packet.packet_type(), sequence)
    }

    #[test]
    fn handshake_packets_use_sequences_no_connection_reaches() {
        let first_sequence_no_connection_reaches = 1 << 63;
        let mut server = one_seat_server();
        let (mut first, mut second, mut third) = (
            test_client(&server, 1, TIMEOUT_SECONDS),
            test_client(&server, 2, TIMEOUT_SECONDS),
            test_client(&server, 3, TIMEOUT_SECONDS),
        );

        let first_challenge = send_next_packet(&mut server, &mut first);
        let second_challenge = send_next_packet(&mut server, &mut second);
        let first_keep_alive = send_next_packet(&mut server, &mut first);
        let denied_when_filled = send_next_packet(&mut server, &mut second);
        let denied_when_full = send_next_packet(&mut server, &mut third);

        assert!(matches!(first_keep_alive, (PacketType::KeepAlive, 0)));
        let handshake_packets = [first_challenge, second_challenge, denied_when_filled, denied_when_full];
        assert!(matches!(
            handshake_packets.each_ref().map(|(packet_type, _)| packet_type),
            [
                PacketType::Challenge,
                PacketType::Challenge,
                PacketType::ConnectionDenied,
                PacketType::ConnectionDenied
            ]
        ));
        for (_, sequence) in handshake_packets {
            assert!(sequence >= first_sequence_no_connection_reaches);
        }
    }

    #[test]
    fn replayed_handshake_of_a_denied_client_does_not_connect() {
        let mut server = one_seat_server();
        let (mut seated, mut denied) = (test_client(&server, 1, TIMEOUT_SECONDS), test_client(&server, 2, TIMEOUT_SECONDS));
        send_next_packet(&mut server, &mut denied);
        send_next_packet(&mut server, &mut seated);
        send_next_packet(&mut server, &mut seated);
        assert!(matches!(
            send_next_packet(&mut server, &mut denied),
            (PacketType::ConnectionDenied, _)
        ));
        server.disconnect(1);

        let [mut request, mut response] = denied.sent.try_into().unwrap();
        let result = server.process_packet(denied.addr, &mut request);
        assert!(matches!(result, ServerResult::PacketToSend { .. }));
        assert_eq!(server.process_packet(denied.addr, &mut response), ServerResult::None);
        assert!(!server.is_client_connected(2));
    }

    #[test]
    fn connection_response_with_challenge_token_of_other_client() {
        let mut server = new_server();
        let server_addresses: Vec<SocketAddr> = server.addresses();
        let client_addr: SocketAddr = "127.0.0.1:3000".parse().unwrap();
        let generate_connect_token = |client_id: u64, user_data: [u8; NETCODE_USER_DATA_BYTES]| {
            ConnectToken::generate(
                Duration::ZERO,
                TEST_PROTOCOL_ID,
                3,
                client_id,
                5,
                server_addresses.clone(),
                Some(&user_data),
                TEST_KEY,
            )
            .unwrap()
        };
        let connect_token = generate_connect_token(4, [1; NETCODE_USER_DATA_BYTES]);
        let other_connect_token = generate_connect_token(5, [2; NETCODE_USER_DATA_BYTES]);

        // Both clients send a connection request from the same address
        let client_auth = ClientAuthentication::Secure {
            connect_token: connect_token.clone(),
        };
        let mut client = NetcodeClient::new(Duration::ZERO, client_auth).unwrap();
        let (client_packet, _) = client.update(Duration::ZERO).unwrap();
        let result = server.process_packet(client_addr, client_packet);
        assert!(matches!(result, ServerResult::PacketToSend { .. }));

        let client_auth = ClientAuthentication::Secure {
            connect_token: other_connect_token.clone(),
        };
        let mut other_client = NetcodeClient::new(Duration::ZERO, client_auth).unwrap();
        let (client_packet, _) = other_client.update(Duration::ZERO).unwrap();
        let ServerResult::PacketToSend { payload, .. } = server.process_packet(client_addr, client_packet) else {
            unreachable!();
        };
        let (_, packet) = Packet::decode(payload, TEST_PROTOCOL_ID, Some(&other_connect_token.server_to_client_key), None).unwrap();
        let Packet::Challenge {
            token_data,
            token_sequence,
        } = packet
        else {
            unreachable!();
        };

        // The client answers with the other client's challenge token
        let mut buffer = [0u8; NETCODE_MAX_PACKET_BYTES];
        let packet = Packet::Response {
            token_data,
            token_sequence,
        };
        let len = packet
            .encode(&mut buffer, TEST_PROTOCOL_ID, Some((0, &connect_token.client_to_server_key)))
            .unwrap();
        let result = server.process_packet(client_addr, &mut buffer[..len]);
        assert_eq!(result, ServerResult::None);
        assert!(!server.is_client_connected(connect_token.client_id));
    }

    // Time moves on first, so that refreshing a timer would show as a change
    fn process_unauthenticated_packets(server: &mut NetcodeServer, valid_packets: &[Vec<u8>]) {
        let mut rng = fastrand::Rng::with_seed(1);
        let client_addr: SocketAddr = CLIENT_ADDR.parse().unwrap();
        server.update(Duration::from_secs(1));
        let state = format!("{server:?}");
        for _ in 0..RANDOM_PACKETS {
            let mut packet = unauthenticated_packet(&mut rng, valid_packets);
            assert_eq!(server.process_packet(client_addr, &mut packet), ServerResult::None);
        }
        assert!(state == format!("{server:?}"), "an unauthenticated packet changed the server");
    }

    #[test]
    fn random_packets_from_new_address() {
        let Handshake { request, response, .. } = connect_client(&mut new_server(), Duration::ZERO);
        process_unauthenticated_packets(&mut new_server(), &[request, response]);
    }

    #[test]
    fn random_packets_from_pending_address() {
        let client_addr: SocketAddr = CLIENT_ADDR.parse().unwrap();
        let handshake = connect_client(&mut new_server(), Duration::ZERO);
        let mut server = new_server();
        server.process_packet(client_addr, &mut handshake.request.clone());
        assert_eq!(server.pending_clients.len(), 1);
        process_unauthenticated_packets(&mut server, &[handshake.request, handshake.response]);

        let mut rng = fastrand::Rng::with_seed(1);
        for _ in 0..RANDOM_PACKETS {
            let mut packet = encrypted_packet(&mut rng, TEST_PROTOCOL_ID, &handshake.client_key);
            assert_eq!(server.process_packet(client_addr, &mut packet), ServerResult::None);
        }
        assert_eq!(server.pending_clients.len(), 1);
    }

    #[test]
    fn random_packets_from_connected_address() {
        let client_addr: SocketAddr = CLIENT_ADDR.parse().unwrap();
        let mut server = new_server();
        let mut handshake = connect_client(&mut server, Duration::ZERO);
        process_unauthenticated_packets(&mut server, &[handshake.request, handshake.response.clone()]);

        let mut rng = fastrand::Rng::with_seed(1);
        let mut payloads = 0;
        for _ in 0..RANDOM_PACKETS {
            let mut packet = encrypted_packet(&mut rng, TEST_PROTOCOL_ID, &handshake.client_key);
            match server.process_packet(client_addr, &mut packet) {
                ServerResult::Payload { .. } => payloads += 1,
                ServerResult::ClientDisconnected { .. } => {
                    server = new_server();
                    handshake = connect_client(&mut server, Duration::ZERO);
                }
                result => assert_eq!(result, ServerResult::None),
            }
        }
        assert!(payloads > 0);
    }

    #[test]
    fn connect_token_already_used() {
        let mut server = new_server();

        let client_addr: SocketAddr = "127.0.0.1:3000".parse().unwrap();
        let mut connect_token = ConnectTokenEntry {
            client_to_server_key: generate_random_bytes(),
            address: client_addr,
            expire_timestamp: 30,
            connected: false,
        };
        // Allow first entry
        assert!(server.find_or_add_connect_token_entry(connect_token));
        // Allow same token with the same address
        assert!(server.find_or_add_connect_token_entry(connect_token));
        connect_token.address = "127.0.0.1:3001".parse().unwrap();

        // Don't allow same token with different address
        assert!(!server.find_or_add_connect_token_entry(connect_token));
    }
}
