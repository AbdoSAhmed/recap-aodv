#include "recap/node.hpp"
#include "recap/logger.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_map>
#include <utility>
#include <vector>

namespace recap {
namespace {

std::int64_t unix_now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::string trim_str(const std::string& s) {
    const std::size_t first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const std::size_t last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

bool read_file_bytes(const std::string& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

bool write_file_atomic_text(const std::string& path, const std::string& text) {
    if (path.empty()) return false;
    std::error_code ec;
    const std::filesystem::path p(path);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path(), ec);
    }
    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
        out.flush();
        if (!out) return false;
    }
    std::filesystem::rename(tmp, p, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        return false;
    }
    return true;
}

std::string bytes_to_lower_hex(const unsigned char* data, std::size_t len) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0x0F]);
        out.push_back(kHex[data[i] & 0x0F]);
    }
    return out;
}

bool hex_to_bytes(const std::string& hex, std::string& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<char>((hi << 4) | lo));
    }
    return true;
}

// Lightweight recursive-descent JSON reader for config/node_*.json.
struct CfgJson {
    enum class Kind { Null, Bool, Number, String, Array, Object };
    Kind kind = Kind::Null;
    bool b = false;
    std::int64_t num = 0;
    std::string str;
    std::vector<CfgJson> arr;
    std::unordered_map<std::string, CfgJson> obj;

    const CfgJson* get(const std::string& key) const {
        if (kind != Kind::Object) return nullptr;
        const auto it = obj.find(key);
        return it == obj.end() ? nullptr : &it->second;
    }
    std::string get_str(const std::string& key, const std::string& def = {}) const {
        const auto* v = get(key);
        return (v && v->kind == Kind::String) ? v->str : def;
    }
    std::int64_t get_i64(const std::string& key, std::int64_t def = 0) const {
        const auto* v = get(key);
        return (v && v->kind == Kind::Number) ? v->num : def;
    }
};

class CfgJsonParser {
public:
    explicit CfgJsonParser(const std::string& src) : src_(src) {}

    bool parse(CfgJson& out, std::string& err) {
        pos_ = 0;
        if (!parse_value(out, err)) return false;
        skip_ws();
        if (pos_ != src_.size()) {
            err = "trailing content in JSON config";
            return false;
        }
        return true;
    }

private:
    void skip_ws() {
        while (pos_ < src_.size() && std::isspace(static_cast<unsigned char>(src_[pos_]))) {
            ++pos_;
        }
    }

    bool parse_string(std::string& out, std::string& err) {
        if (pos_ >= src_.size() || src_[pos_] != '"') {
            err = "expected '\"'";
            return false;
        }
        ++pos_;
        out.clear();
        while (pos_ < src_.size()) {
            const char c = src_[pos_++];
            if (c == '"') return true;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= src_.size()) {
                err = "unterminated string escape";
                return false;
            }
            const char esc = src_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default: out.push_back(esc); break;
            }
        }
        err = "unterminated string";
        return false;
    }

    bool parse_value(CfgJson& out, std::string& err) {
        skip_ws();
        if (pos_ >= src_.size()) {
            err = "unexpected end of config JSON";
            return false;
        }
        const char c = src_[pos_];
        if (c == '{') {
            out = CfgJson{};
            out.kind = CfgJson::Kind::Object;
            ++pos_;
            skip_ws();
            if (pos_ < src_.size() && src_[pos_] == '}') {
                ++pos_;
                return true;
            }
            while (true) {
                skip_ws();
                std::string key;
                if (!parse_string(key, err)) return false;
                skip_ws();
                if (pos_ >= src_.size() || src_[pos_] != ':') {
                    err = "expected ':'";
                    return false;
                }
                ++pos_;
                CfgJson val;
                if (!parse_value(val, err)) return false;
                out.obj[std::move(key)] = std::move(val);
                skip_ws();
                if (pos_ < src_.size() && src_[pos_] == '}') {
                    ++pos_;
                    return true;
                }
                if (pos_ >= src_.size() || src_[pos_] != ',') {
                    err = "expected ',' or '}'";
                    return false;
                }
                ++pos_;
            }
        }
        if (c == '[') {
            out = CfgJson{};
            out.kind = CfgJson::Kind::Array;
            ++pos_;
            skip_ws();
            if (pos_ < src_.size() && src_[pos_] == ']') {
                ++pos_;
                return true;
            }
            while (true) {
                CfgJson elem;
                if (!parse_value(elem, err)) return false;
                out.arr.push_back(std::move(elem));
                skip_ws();
                if (pos_ < src_.size() && src_[pos_] == ']') {
                    ++pos_;
                    return true;
                }
                if (pos_ >= src_.size() || src_[pos_] != ',') {
                    err = "expected ',' or ']'";
                    return false;
                }
                ++pos_;
            }
        }
        if (c == '"') {
            out = CfgJson{};
            out.kind = CfgJson::Kind::String;
            return parse_string(out.str, err);
        }
        if (src_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out = CfgJson{};
            out.kind = CfgJson::Kind::Bool;
            out.b = true;
            return true;
        }
        if (src_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out = CfgJson{};
            out.kind = CfgJson::Kind::Bool;
            out.b = false;
            return true;
        }
        if (src_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            out = CfgJson{};
            return true;
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            bool neg = false;
            if (c == '-') {
                neg = true;
                ++pos_;
            }
            if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
                err = "invalid number";
                return false;
            }
            std::int64_t val = 0;
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
                val = val * 10 + (src_[pos_++] - '0');
            }
            out = CfgJson{};
            out.kind = CfgJson::Kind::Number;
            out.num = neg ? -val : val;
            return true;
        }
        err = "unexpected token in config JSON";
        return false;
    }

    const std::string& src_;
    std::size_t pos_ = 0;
};

}  // namespace

bool load_node_config(const std::string& path, NodeConfig& out_config, std::string& error) {
    std::string raw;
    if (!read_file_bytes(path, raw)) {
        error = "cannot read config file: " + path;
        return false;
    }

    CfgJson root;
    CfgJsonParser parser(raw);
    if (!parser.parse(root, error) || root.kind != CfgJson::Kind::Object) {
        if (error.empty()) error = "config root must be a JSON object";
        return false;
    }

    NodeConfig cfg;
    cfg.node_id = root.get_str("node_id");
    const std::int64_t listen_port = root.get_i64("listen_port", -1);
    cfg.bind_ip = root.get_str("bind_ip", "127.0.0.1");
    cfg.boot_epoch_file = root.get_str("boot_epoch_file");
    cfg.own_dest_seq_file = root.get_str("own_dest_seq_file");
    cfg.peer_epoch_file = root.get_str("peer_epoch_file");
    cfg.log_path = root.get_str("log_path", "logs/" + cfg.node_id + ".log");
    cfg.hmac_key_file = root.get_str("hmac_key_file", "secrets/hmac.key");

    if (cfg.node_id.empty()) {
        error = "missing node_id";
        return false;
    }
    if (listen_port <= 0 || listen_port > 65535) {
        error = "invalid listen_port";
        return false;
    }
    cfg.listen_port = static_cast<std::uint16_t>(listen_port);

    const CfgJson* peers_val = root.get("peers");
    if (!peers_val || peers_val->kind != CfgJson::Kind::Array) {
        error = "missing peers array";
        return false;
    }
    for (const auto& item : peers_val->arr) {
        if (item.kind != CfgJson::Kind::Object) {
            error = "peer entry must be an object";
            return false;
        }
        PeerConfig peer;
        peer.id = item.get_str("id");
        peer.host = item.get_str("host", "127.0.0.1");
        const std::int64_t pport = item.get_i64("port", -1);
        if (peer.id.empty() || peer.host.empty() || pport <= 0 || pport > 65535) {
            error = "invalid peer entry";
            return false;
        }
        peer.port = static_cast<std::uint16_t>(pport);
        cfg.peers.push_back(std::move(peer));
    }

    const CfgJson* traffic = root.get("test_traffic");
    if (traffic && traffic->kind == CfgJson::Kind::Object) {
        cfg.test_traffic.dest = traffic->get_str("dest");
        const std::int64_t cnt = traffic->get_i64("count", 0);
        const std::int64_t interval = traffic->get_i64("interval_ms", 20);
        if (!cfg.test_traffic.dest.empty() && cnt > 0) {
            cfg.test_traffic.enabled = true;
            cfg.test_traffic.count = static_cast<std::uint64_t>(cnt);
            cfg.test_traffic.interval_ms = interval > 0 ? interval : 20;
        }
    }

    out_config = std::move(cfg);
    return true;
}

bool load_hmac_key(const std::string& path, std::string& out_key, std::string& error) {
    std::string raw;
    if (!read_file_bytes(path, raw)) {
        error = "cannot open hmac key file: " + path;
        return false;
    }
    if (raw.size() == HMAC_KEY_BYTES) {
        out_key = std::move(raw);
        return true;
    }
    const std::string trimmed = trim_str(raw);
    if (trimmed.size() == HMAC_HEX_LENGTH) {
        std::string decoded;
        if (hex_to_bytes(trimmed, decoded) && decoded.size() == HMAC_KEY_BYTES) {
            out_key = std::move(decoded);
            return true;
        }
    }
    if (raw.size() > HMAC_KEY_BYTES) {
        out_key = raw.substr(0, HMAC_KEY_BYTES);
        return true;
    }
    error = "hmac key must be 32 raw bytes or 64 hex chars";
    return false;
}

NodeRuntime::NodeRuntime(NodeConfig config)
    : config_(std::move(config)), aodv_(config_.node_id) {
    for (const auto& peer : config_.peers) {
        PeerRuntime rt;
        rt.config = peer;
        peers_.emplace(peer.id, std::move(rt));
        peer_order_.push_back(peer.id);
    }
}

void NodeRuntime::set_hooks(ProtocolHooks hooks) {
    hooks_ = std::move(hooks);
}

bool NodeRuntime::init(std::string& error) {
    state_ = NodeState::BOOTSTRAP;

    if (!Logger::instance().init(config_.node_id, config_.log_path)) {
        error = "failed to initialize logger at: " + config_.log_path;
        return false;
    }

    if (!load_hmac_key(config_.hmac_key_file, hmac_key_, error)) {
        state_ = NodeState::RECOVERY_LOCKED;
        recap::log(events::BOOT, "-", "-", "-", 0, 0, 0, 0, 0, false, "HMAC_KEY_MISSING", "{}");
        return false;
    }

    if (!init_persistent_state(error)) {
        state_ = NodeState::RECOVERY_LOCKED;
        recap::log(events::BOOT, "-", "-", "-", 0, 0, 0, 0, 0, false, "STATE_ERROR", "{}");
        return false;
    }

    if (!transport_.bind(config_.bind_ip, config_.listen_port)) {
        error = "failed to bind UDP port " + std::to_string(config_.listen_port);
        state_ = NodeState::RECOVERY_LOCKED;
        recap::log(events::BOOT,
                   "-",
                   "-",
                   "-",
                   0,
                   static_cast<std::int64_t>(boot_epoch_),
                   0,
                   static_cast<std::int64_t>(boot_epoch_),
                   0,
                   false,
                   "BIND_FAILED",
                   "{}");
        return false;
    }

    aodv_.set_send_callbacks(
        [this](const std::string& peer_id, const Rreq& req) {
            Message m;
            m.type = MessageType::RREQ;
            m.dst = peer_id;
            m.rreq_id = req.rreq_id;
            m.dest = req.destination_id;
            if (req.destination_sequence > 0) {
                m.dest_seq = req.destination_sequence;
            }
            m.originator = req.originator_id;
            m.ttl = req.ttl;
            m.hop_count = req.hop_count;
            send_message(peer_id, std::move(m));
        },
        [this](const std::string& peer_id, const Rrep& rep) {
            Message m;
            m.type = MessageType::RREP;
            m.dst = peer_id;
            m.dest = rep.destination_id;
            m.dest_seq = rep.destination_sequence;
            m.originator = rep.originator_id;
            m.hop_count = rep.hop_count;
            m.next_hop = peer_id;
            send_message(peer_id, std::move(m));
        });

    recap::log(events::BOOT,
               "-",
               "-",
               "-",
               0,
               static_cast<std::int64_t>(boot_epoch_),
               0,
               static_cast<std::int64_t>(boot_epoch_),
               0,
               true,
               "",
               "{\"port\":" + std::to_string(transport_.bound_port()) + "}");

    state_ = NodeState::REJOINING;
    return true;
}

bool NodeRuntime::init_persistent_state(std::string& error) {
    // 1. Boot Epoch: starts at 1 and increments +1 on every successful boot.
    if (!config_.boot_epoch_file.empty()) {
        std::string text;
        if (read_file_bytes(config_.boot_epoch_file, text)) {
            const std::string trimmed = trim_str(text);
            if (!trimmed.empty()) {
                try {
                    const std::uint64_t prev = std::stoull(trimmed);
                    boot_epoch_ = prev + 1;
                } catch (...) {
                    error = "corrupted boot_epoch_file: " + config_.boot_epoch_file;
                    return false;
                }
            } else {
                boot_epoch_ = BOOT_EPOCH_START;
            }
        } else {
            boot_epoch_ = BOOT_EPOCH_START;
        }
        if (!write_file_atomic_text(config_.boot_epoch_file, std::to_string(boot_epoch_) + "\n")) {
            error = "failed writing boot_epoch_file: " + config_.boot_epoch_file;
            return false;
        }
    }

    // 2. Own Dest Seq: never decreases across restarts; +1 before first message.
    if (!config_.own_dest_seq_file.empty()) {
        std::string text;
        std::uint64_t seq = 0;
        if (read_file_bytes(config_.own_dest_seq_file, text)) {
            const std::string trimmed = trim_str(text);
            if (!trimmed.empty()) {
                try {
                    seq = std::stoull(trimmed);
                } catch (...) {
                    error = "corrupted own_dest_seq_file: " + config_.own_dest_seq_file;
                    return false;
                }
            }
        }
        own_dest_seq_ = seq + DEST_SEQ_STEP;
        if (!write_file_atomic_text(config_.own_dest_seq_file, std::to_string(own_dest_seq_) + "\n")) {
            error = "failed writing own_dest_seq_file: " + config_.own_dest_seq_file;
            return false;
        }
    }

    // 3. Peer Epochs: loaded if present; remains empty before first enrollment.
    if (!config_.peer_epoch_file.empty()) {
        std::string text;
        if (read_file_bytes(config_.peer_epoch_file, text)) {
            CfgJson parsed;
            std::string parse_err;
            CfgJsonParser parser(text);
            if (parser.parse(parsed, parse_err) && parsed.kind == CfgJson::Kind::Object) {
                for (const auto& kv : parsed.obj) {
                    PeerRuntime* peer = find_peer_by_id_mut(kv.first);
                    if (!peer || kv.second.kind != CfgJson::Kind::Object) continue;
                    const std::int64_t ep = kv.second.get_i64("epoch", 0);
                    if (ep > 0) {
                        peer->accepted_epoch = static_cast<std::uint64_t>(ep);
                        peer->has_accepted_epoch = true;
                    }
                }
            }
        }
    }
    return true;
}

void NodeRuntime::request_stop() {
    stop_requested_ = 1;
}

int NodeRuntime::run() {
    if (!transport_.is_open()) {
        return 1;
    }
    // Emit initial timers right away (HELLO + reconciliation startup) so nodes announce promptly.
    handle_timers(unix_now_ms());

    while (!stop_requested_) {
        step(10);
    }

    transport_.close();
    Logger::instance().shutdown();
    return 0;
}

void NodeRuntime::step(int poll_timeout_ms) {
    const RecvResult recv = transport_.receive(poll_timeout_ms);
    const std::int64_t now_ms = unix_now_ms();

    if (recv.status == RecvStatus::Ok) {
        handle_incoming(recv, now_ms);
    } else if (recv.status == RecvStatus::Oversize) {
        recap::log(events::MSG_DROP,
                   "-",
                   "-",
                   "-",
                   0,
                   0,
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   0,
                   false,
                   reasons::OVERSIZE,
                   "{}");
    }

    handle_timers(now_ms);
}

std::string NodeRuntime::compute_hmac_hex(const std::string& peer_id,
                                          const std::string& signed_bytes) const {
    if (hooks_.compute_hmac) {
        return hooks_.compute_hmac(peer_id, signed_bytes);
    }
    unsigned char mac[EVP_MAX_MD_SIZE]{};
    unsigned int mac_len = 0;
    HMAC(EVP_sha256(),
         hmac_key_.data(),
         static_cast<int>(hmac_key_.size()),
         reinterpret_cast<const unsigned char*>(signed_bytes.data()),
         signed_bytes.size(),
         mac,
         &mac_len);
    return bytes_to_lower_hex(mac, mac_len);
}

bool NodeRuntime::verify_hmac_hex(const std::string& peer_id,
                                  const std::string& signed_bytes,
                                  const std::string& mac_hex) const {
    if (hooks_.verify_hmac) {
        return hooks_.verify_hmac(peer_id, signed_bytes, mac_hex);
    }
    if (!MessageCodec::is_valid_hmac_hex(mac_hex)) return false;
    const std::string expected_hex = compute_hmac_hex(peer_id, signed_bytes);
    if (expected_hex.size() != mac_hex.size()) return false;
    return CRYPTO_memcmp(expected_hex.data(), mac_hex.data(), expected_hex.size()) == 0;
}

bool NodeRuntime::send_message(const std::string& peer_id, Message msg) {
    PeerRuntime* peer = find_peer_by_id_mut(peer_id);
    if (!peer) return false;

    msg.src = config_.node_id;
    msg.dst = peer_id;
    msg.tx = next_tx_++;
    if (msg.type == MessageType::HELLO || msg.type == MessageType::REJOIN_ANNOUNCE ||
        msg.type == MessageType::EPOCH_PROOF || msg.type == MessageType::REJOIN_ACK ||
        msg.type == MessageType::REJOIN_CONFIRM || msg.type == MessageType::REJOIN_READY) {
        msg.boot_epoch = boot_epoch_;
    } else if (msg.type == MessageType::DATA && msg.boot_epoch == 0) {
        msg.boot_epoch = boot_epoch_;
    }
    if (msg.type == MessageType::DATA && msg.link_sequence == 0) {
        msg.link_sequence = peer->next_link_seq++;
    }
    if (msg.type == MessageType::HELLO || msg.type == MessageType::REJOIN_ANNOUNCE) {
        msg.ts = unix_now_ms();
    }

    std::string prefix;
    std::string err;
    if (!MessageCodec::encode_prefix(msg, prefix, err)) {
        return false;
    }

    std::string signed_bytes = prefix;
    signed_bytes.push_back(FRAME_SEPARATOR);
    const std::string hmac_hex = compute_hmac_hex(peer_id, signed_bytes);

    std::string frame;
    if (!MessageCodec::finalize_frame(prefix, hmac_hex, frame, err)) {
        return false;
    }

    if (!transport_.send_to(peer->config.host, peer->config.port, frame)) {
        return false;
    }

    const std::string pid = msg.packet_id.empty() ? std::string("-") : msg.packet_id;
    const std::int64_t expected_peer_epoch =
        peer->has_accepted_epoch ? static_cast<std::int64_t>(peer->accepted_epoch) : 0;

    recap::log(events::MSG_SEND,
               peer_id,
               to_string(msg.type),
               pid,
               static_cast<std::int64_t>(msg.tx),
               static_cast<std::int64_t>(boot_epoch_),
               expected_peer_epoch,
               static_cast<std::int64_t>(boot_epoch_),
               static_cast<std::int64_t>(msg.link_sequence),
               true,
               "",
               "{\"bytes\":" + std::to_string(frame.size()) + "}");
    return true;
}

void NodeRuntime::handle_incoming(const RecvResult& recv, std::int64_t now_ms) {
    // Stage 1: Split frame at 0x1F before trusting JSON contents.
    RawFrame raw_frame;
    std::string err;
    if (!MessageCodec::split_datagram(recv.data, raw_frame, err)) {
        recap::log(events::MSG_DROP,
                   "-",
                   "-",
                   "-",
                   0,
                   0,
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   0,
                   false,
                   reasons::HMAC_FAIL,
                   "{}");
        return;
    }

    // Stage 2: Parse prefix only to resolve peer key / log context, WITHOUT trusting payload
    // until HMAC verification succeeds on exact received signed_bytes.
    Message msg;
    if (!MessageCodec::decode_prefix(raw_frame.json_prefix, msg, err)) {
        recap::log(events::MSG_DROP,
                   "-",
                   "-",
                   "-",
                   0,
                   0,
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   0,
                   false,
                   reasons::INVALID_FRAME,
                   "{}");
        return;
    }

    // Stage 3: Authenticate direct neighbor by BOTH Node_ID (src) and peer host IP.
    PeerRuntime* peer = find_peer_by_id_mut(msg.src);
    if (!peer || msg.dst != config_.node_id ||
        (!peer->config.host.empty() && !recv.sender_ip.empty() && peer->config.host != recv.sender_ip)) {
        recap::log(events::MSG_DROP,
                   msg.src.empty() ? std::string("-") : msg.src,
                   to_string(msg.type),
                   msg.packet_id.empty() ? std::string("-") : msg.packet_id,
                   static_cast<std::int64_t>(msg.tx),
                   static_cast<std::int64_t>(msg.boot_epoch),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(msg.link_sequence),
                   false,
                   reasons::UNKNOWN_PEER,
                   "{}");
        return;
    }

    // Stage 4: Verify HMAC-SHA-256 on exact received bytes (prefix + 0x1F) BEFORE using payload!
    if (!verify_hmac_hex(msg.src, raw_frame.signed_bytes, raw_frame.hmac_hex)) {
        recap::log(events::MSG_DROP,
                   msg.src,
                   to_string(msg.type),
                   msg.packet_id.empty() ? std::string("-") : msg.packet_id,
                   static_cast<std::int64_t>(msg.tx),
                   static_cast<std::int64_t>(msg.boot_epoch),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(msg.link_sequence),
                   false,
                   reasons::HMAC_FAIL,
                   "{}");
        return;
    }

    // Stage 5: Check readiness rules for non-recovery messages.
    if (!is_recovery_message(msg.type) && !peer->rx_ready) {
        recap::log(events::MSG_DROP,
                   msg.src,
                   to_string(msg.type),
                   msg.packet_id.empty() ? std::string("-") : msg.packet_id,
                   static_cast<std::int64_t>(msg.tx),
                   static_cast<std::int64_t>(msg.boot_epoch),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(msg.link_sequence),
                   false,
                   reasons::NOT_READY,
                   "{}");
        return;
    }

    // Stage 6: Epoch Fencing and Replay Protection check.
    if (hooks_.check_epoch_and_replay) {
        std::string drop_reason;
        if (!hooks_.check_epoch_and_replay(msg, drop_reason)) {
            recap::log(events::MSG_DROP,
                       msg.src,
                       to_string(msg.type),
                       msg.packet_id.empty() ? std::string("-") : msg.packet_id,
                       static_cast<std::int64_t>(msg.tx),
                       static_cast<std::int64_t>(msg.boot_epoch),
                       static_cast<std::int64_t>(boot_epoch_),
                       static_cast<std::int64_t>(boot_epoch_),
                       static_cast<std::int64_t>(msg.link_sequence),
                       false,
                       drop_reason.empty() ? reasons::EPOCH_MISMATCH : drop_reason,
                       "{}");
            return;
        }
    } else if (msg.type == MessageType::DATA && peer->has_accepted_epoch &&
               msg.boot_epoch > 0 && msg.boot_epoch != peer->accepted_epoch) {
        recap::log(events::MSG_DROP,
                   msg.src,
                   to_string(msg.type),
                   msg.packet_id.empty() ? std::string("-") : msg.packet_id,
                   static_cast<std::int64_t>(msg.tx),
                   static_cast<std::int64_t>(msg.boot_epoch),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(boot_epoch_),
                   static_cast<std::int64_t>(msg.link_sequence),
                   false,
                   reasons::EPOCH_MISMATCH,
                   "{}");
        return;
    }

    peer->last_heard_ms = now_ms;
    handle_decoded_message(msg, peer->config.id, now_ms);
}

void NodeRuntime::handle_decoded_message(const Message& msg,
                                         const std::string& peer_id,
                                         std::int64_t now_ms) {
    (void)now_ms;
    PeerRuntime* peer = find_peer_by_id_mut(peer_id);
    if (!peer) return;

    const std::string pid = msg.packet_id.empty() ? std::string("-") : msg.packet_id;
    const std::int64_t sender_ep = static_cast<std::int64_t>(msg.boot_epoch);
    const std::int64_t curr_ep = static_cast<std::int64_t>(boot_epoch_);

    if (is_recovery_message(msg.type)) {
        if (hooks_.on_recovery_message && hooks_.on_recovery_message(msg, peer_id)) {
            update_node_state();
            sync_aodv_neighbors();
            return;
        }
        // Built-in minimal HELLO handling for Day-1/Day-2 readiness checks before
        // full Neighbor/Recovery modules are integrated.
        if (msg.type == MessageType::HELLO) {
            if (!peer->has_accepted_epoch && msg.boot_epoch >= BOOT_EPOCH_START) {
                peer->accepted_epoch = msg.boot_epoch;
                peer->has_accepted_epoch = true;
            }
            if (peer->has_accepted_epoch && msg.boot_epoch == peer->accepted_epoch) {
                peer->state = NeighborState::READY;
                peer->tx_ready = true;
                peer->rx_ready = true;
                update_node_state();
                sync_aodv_neighbors();
            }
            recap::log(events::MSG_RECV,
                       peer_id,
                       "HELLO",
                       "-",
                       static_cast<std::int64_t>(msg.tx),
                       sender_ep,
                       curr_ep,
                       curr_ep,
                       0,
                       true,
                       "",
                       "{}");
            return;
        }
        recap::log(events::MSG_RECV,
                   peer_id,
                   to_string(msg.type),
                   pid,
                   static_cast<std::int64_t>(msg.tx),
                   sender_ep,
                   curr_ep,
                   curr_ep,
                   0,
                   true,
                   "",
                   "{}");
        return;
    }

    switch (msg.type) {
        case MessageType::RREQ: {
            Rreq rreq;
            rreq.originator_id = msg.originator;
            rreq.originator_epoch = peer->has_accepted_epoch ? peer->accepted_epoch : msg.boot_epoch;
            rreq.rreq_id = msg.rreq_id;
            rreq.destination_id = msg.dest;
            rreq.destination_sequence = msg.dest_seq.value_or(0);
            rreq.hop_count = msg.hop_count;
            rreq.ttl = msg.ttl;
            aodv_.receive_rreq(rreq, peer_id, boot_epoch_);
            break;
        }
        case MessageType::RREP: {
            Rrep rrep;
            rrep.originator_id = msg.originator;
            rrep.destination_id = msg.dest;
            rrep.destination_sequence = msg.dest_seq.value_or(0);
            rrep.hop_count = msg.hop_count;
            aodv_.receive_rrep(rrep, peer_id);
            break;
        }
        case MessageType::RERR:
        case MessageType::RERR_ACK:
            if (hooks_.on_rerr_message) {
                hooks_.on_rerr_message(msg, peer_id);
            } else {
                recap::log(events::MSG_RECV,
                           peer_id,
                           to_string(msg.type),
                           pid,
                           static_cast<std::int64_t>(msg.tx),
                           sender_ep,
                           curr_ep,
                           curr_ep,
                           0,
                           true,
                           "",
                           "{}");
            }
            break;
        case MessageType::DATA:
            if (hooks_.on_data_message) {
                hooks_.on_data_message(msg, peer_id);
            } else {
                recap::log(events::MSG_RECV,
                           peer_id,
                           "DATA",
                           pid,
                           static_cast<std::int64_t>(msg.tx),
                           sender_ep,
                           curr_ep,
                           curr_ep,
                           static_cast<std::int64_t>(msg.link_sequence),
                           true,
                           "",
                           "{}");
            }
            break;
        default:
            break;
    }
}

void NodeRuntime::handle_timers(std::int64_t now_ms) {
    for (const auto& pid : peer_order_) {
        PeerRuntime& peer = peers_.at(pid);

        if (peer.last_hello_sent_ms == 0 || (now_ms - peer.last_hello_sent_ms) >= HELLO_INTERVAL_MS) {
            Message hello;
            hello.type = MessageType::HELLO;
            hello.dst = pid;
            hello.boot_epoch = boot_epoch_;
            hello.ts = now_ms;
            send_message(pid, std::move(hello));
            peer.last_hello_sent_ms = now_ms;
        }

        if (peer.state == NeighborState::READY && peer.last_heard_ms > 0 &&
            (now_ms - peer.last_heard_ms) >= NEIGHBOR_TIMEOUT_MS) {
            peer.state = NeighborState::UNAVAILABLE;
            peer.tx_ready = false;
            peer.rx_ready = false;
            update_node_state();
            sync_aodv_neighbors();
        }
    }

    if (hooks_.on_tick) {
        hooks_.on_tick(now_ms);
    }

    // Optional traffic generator when configured (e.g., config/node_A.json).
    if (config_.test_traffic.enabled &&
        (state_ == NodeState::ACTIVE || state_ == NodeState::DEGRADED)) {
        const auto route = aodv_.find_route(config_.test_traffic.dest);
        if (!route) {
            if (last_rreq_sent_ms_ == 0 || (now_ms - last_rreq_sent_ms_) >= RREP_WAIT_MS) {
                aodv_.start_route_discovery(
                    config_.test_traffic.dest, own_dest_seq_, boot_epoch_, next_rreq_id_++);
                last_rreq_sent_ms_ = now_ms;
            }
        } else if (last_data_sent_ms_ == 0 ||
                   (now_ms - last_data_sent_ms_) >= config_.test_traffic.interval_ms) {
            Message data;
            data.type = MessageType::DATA;
            data.dst = route->next_hop;
            data.packet_id = config_.node_id + "-" + std::to_string(boot_epoch_) + "-" +
                             std::to_string(next_packet_num_++);
            data.ttl = RREQ_TTL;
            data.app_payload = "ping";
            data.boot_epoch = boot_epoch_;
            send_message(route->next_hop, std::move(data));
            last_data_sent_ms_ = now_ms;
        }
    }
}

void NodeRuntime::update_node_state() {
    if (state_ == NodeState::RECOVERY_LOCKED) return;

    std::size_t ready_count = 0;
    for (const auto& pid : peer_order_) {
        const auto& p = peers_.at(pid);
        if (p.state == NeighborState::READY && p.tx_ready && p.rx_ready) {
            ++ready_count;
        }
    }
    if (ready_count == 0) {
        state_ = NodeState::REJOINING;
    } else if (ready_count < peers_.size()) {
        state_ = NodeState::DEGRADED;
    } else {
        state_ = NodeState::ACTIVE;
    }
    if (ready_count > 0 && state_ == NodeState::DEGRADED) {
        // Active forwarding remains allowed across READY neighbors (contract section 7.1).
    }
}

void NodeRuntime::sync_aodv_neighbors() {
    std::vector<Neighbor> list;
    list.reserve(peer_order_.size());
    for (const auto& pid : peer_order_) {
        const auto& p = peers_.at(pid);
        list.push_back(Neighbor{pid, p.state == NeighborState::READY && p.tx_ready && p.rx_ready});
    }
    aodv_.set_neighbors(list);
}

const PeerRuntime* NodeRuntime::find_peer_by_id(const std::string& id) const {
    const auto it = peers_.find(id);
    return it == peers_.end() ? nullptr : &it->second;
}

PeerRuntime* NodeRuntime::find_peer_by_id_mut(const std::string& id) {
    const auto it = peers_.find(id);
    return it == peers_.end() ? nullptr : &it->second;
}

}  // namespace recap
