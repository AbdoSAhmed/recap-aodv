#ifndef RECAP_NODE_HPP
#define RECAP_NODE_HPP

#include "recap/aodv.hpp"
#include "recap/message_codec.hpp"
#include "recap/types.hpp"
#include "recap/udp_transport.hpp"

#include <csignal>
#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

namespace recap {

// Loads node configuration from config/node_*.json.
bool load_node_config(const std::string& path, NodeConfig& out_config, std::string& error);

// Loads the 32-byte pairwise/shared HMAC key (raw 32 B or 64-char hex).
bool load_hmac_key(const std::string& path, std::string& out_key, std::string& error);

// External integration callbacks so Crypto, Epoch/Storage, Neighbor/Recovery,
// RouteTable/DataForward, and GBRC/RERR modules can plug into NodeRuntime
// without modifying owned files.
struct ProtocolHooks {
    // Crypto hooks (default: OpenSSL HMAC-SHA-256)
    std::function<std::string(const std::string& peer_id, const std::string& signed_bytes)> compute_hmac;
    std::function<bool(const std::string& peer_id, const std::string& signed_bytes, const std::string& mac_hex)> verify_hmac;

    // Epoch & replay checks (returning false triggers MSG_DROP with out_reason)
    std::function<bool(const Message& msg, std::string& out_reason)> check_epoch_and_replay;

    // Module dispatch hooks for messages handled outside NodeRuntime defaults
    std::function<bool(const Message& msg, const std::string& peer_id)> on_recovery_message;
    std::function<bool(const Message& msg, const std::string& peer_id)> on_rerr_message;
    std::function<bool(const Message& msg, const std::string& peer_id)> on_data_message;

    // Periodic timer hook invoked on every event-loop tick
    std::function<void(std::int64_t now_ms)> on_tick;
};

// Runtime track of a configured direct peer.
struct PeerRuntime {
    PeerConfig config;
    NeighborState state = NeighborState::UNENROLLED;
    bool tx_ready = false;
    bool rx_ready = false;
    std::uint64_t accepted_epoch = 0;
    bool has_accepted_epoch = false;
    std::uint64_t next_link_seq = 1;
    std::int64_t last_heard_ms = 0;
    std::int64_t last_hello_sent_ms = 0;
};

// Single-process UDP node runtime, Receive Pipeline, and lifecycle manager.
class NodeRuntime {
public:
    explicit NodeRuntime(NodeConfig config);

    void set_hooks(ProtocolHooks hooks);

    // Initializes state files, boot epoch, HMAC key, UDP socket, and logger BOOT event.
    bool init(std::string& error);

    // Runs single-threaded poll-based event loop until stop() is requested.
    int run();

    // Signals event loop to stop cleanly (safe from signal handlers if using volatile flag).
    void request_stop();

    // Performs one poll iteration (exposed for unit testing).
    void step(int poll_timeout_ms = 10);

    // Signs, checks size <= 1400, sends over UDP, and logs MSG_SEND with extra.bytes.
    bool send_message(const std::string& peer_id, Message msg);

    NodeState state() const { return state_; }
    std::uint64_t boot_epoch() const { return boot_epoch_; }
    std::uint64_t own_dest_seq() const { return own_dest_seq_; }
    const NodeConfig& config() const { return config_; }
    std::uint16_t bound_port() const { return transport_.bound_port(); }

private:
    bool init_persistent_state(std::string& error);
    void handle_incoming(const RecvResult& recv, std::int64_t now_ms);
    void handle_decoded_message(const Message& msg, const std::string& peer_id, std::int64_t now_ms);
    void handle_timers(std::int64_t now_ms);
    void update_node_state();
    void sync_aodv_neighbors();

    const PeerRuntime* find_peer_by_id(const std::string& id) const;
    PeerRuntime* find_peer_by_id_mut(const std::string& id);

    std::string compute_hmac_hex(const std::string& peer_id, const std::string& signed_bytes) const;
    bool verify_hmac_hex(const std::string& peer_id,
                         const std::string& signed_bytes,
                         const std::string& mac_hex) const;

    NodeConfig config_;
    ProtocolHooks hooks_;
    UdpTransport transport_;
    AodvEngine aodv_;

    NodeState state_ = NodeState::BOOTSTRAP;
    volatile std::sig_atomic_t stop_requested_ = 0;

    std::string hmac_key_;
    std::uint64_t boot_epoch_ = BOOT_EPOCH_START;
    std::uint64_t own_dest_seq_ = 1;
    std::uint64_t next_tx_ = 1;
    std::uint64_t next_rreq_id_ = 1;
    std::uint64_t next_packet_num_ = 1;

    std::int64_t last_rreq_sent_ms_ = 0;
    std::int64_t last_data_sent_ms_ = 0;

    std::unordered_map<std::string, PeerRuntime> peers_;
    std::vector<std::string> peer_order_;
};

}  // namespace recap

#endif  // RECAP_NODE_HPP
