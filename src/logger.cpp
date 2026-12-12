// src/logger.cpp
// RECAP-AODV unified logger (contract section 11). Owner: Rwda.
//
// The line format is fixed by the contract. Do not add, remove or reorder keys:
// the metrics script and the five scenarios read these lines by key name.
//
// WHAT IS NEVER LOGGED (contract sections 11 and 14):
//   * the HMAC, in whole or in part
//   * the HMAC key, or any key
//   * the content of app_payload
//   * any secret
// This file enforces the rule instead of trusting callers. If the extra object
// carries a forbidden key (hmac, hmac_key, key, secret, app_payload, payload),
// the value is dropped and extra becomes {"dropped":"forbidden_field"}. The
// peer/msg/packet_id/reason fields are short codes (node letters, message type
// names, reason codes); the payload and the HMAC never belong in them.

#include "recap/logger.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>

namespace recap {
namespace {

// Milliseconds since the Unix epoch, as section 7 requires.
std::int64_t now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

// Minimal JSON string escaping: quotes, backslash and control characters.
std::string escape_json(const std::string& in) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out += kHex[(c >> 4) & 0x0F];
                    out += kHex[c & 0x0F];
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

std::string lower(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        out += static_cast<char>((c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c);
    }
    return out;
}

bool has_forbidden_key(const std::string& json) {
    static const char* kForbidden[] = {"hmac", "hmac_key", "key", "secret",
                                       "app_payload", "payload"};
    const std::string low = lower(json);
    for (const char* name : kForbidden) {
        if (low.find(std::string("\"") + name + "\"") != std::string::npos) {
            return true;
        }
    }
    return false;
}

// The extra object must be a JSON object literal; anything else is replaced
// rather than written, so one bad caller cannot produce an unparsable line.
std::string clean_extra(const std::string& extra) {
    std::string body = extra.empty() ? std::string("{}") : extra;
    std::size_t first = body.find_first_not_of(" \t\r\n");
    std::size_t last = body.find_last_not_of(" \t\r\n");
    if (first == std::string::npos || body[first] != '{' || body[last] != '}') {
        return std::string("{\"dropped\":\"bad_extra\"}");
    }
    body = body.substr(first, last - first + 1);
    if (has_forbidden_key(body)) {
        return std::string("{\"dropped\":\"forbidden_field\"}");
    }
    return body;
}

}  // namespace

struct Logger::Impl {
    mutable std::mutex mutex;
    std::ofstream out;
    std::string node = "-";
    std::string path;
    std::uint64_t dropped = 0;
};

Logger::Logger() : impl_(new Impl()) {}

Logger::~Logger() {
    shutdown();
    delete impl_;
    impl_ = nullptr;
}

Logger& Logger::instance() {
    static Logger logger;
    return logger;
}

bool Logger::init(const std::string& node_id, const std::string& log_path) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->out.is_open()) {
        impl_->out.close();
    }
    impl_->node = node_id.empty() ? std::string("-") : node_id;
    impl_->path = log_path;
    if (log_path.empty()) {
        return false;
    }
    std::error_code ec;
    const std::filesystem::path parent = std::filesystem::path(log_path).parent_path();
    if (!parent.empty()) {
        std::filesystem::create_directories(parent, ec);  // ignore: open() reports failure
    }
    impl_->out.open(log_path, std::ios::out | std::ios::app);
    return impl_->out.is_open();
}

bool Logger::enabled() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->out.is_open();
}

std::string Logger::node_id() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->node;
}

std::uint64_t Logger::dropped_writes() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->dropped;
}

void Logger::write(const LogEvent& ev) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->out.is_open()) {
        ++impl_->dropped;
        return;
    }

    std::string line;
    line.reserve(256);
    line += "{\"ts\":";
    line += std::to_string(now_ms());
    line += ",\"node\":\"";
    line += escape_json(impl_->node);
    line += "\",\"event\":\"";
    line += escape_json(ev.event.empty() ? std::string("-") : ev.event);
    line += "\",\"peer\":\"";
    line += escape_json(ev.peer.empty() ? std::string("-") : ev.peer);
    line += "\",\"msg\":\"";
    line += escape_json(ev.msg.empty() ? std::string("-") : ev.msg);
    line += "\",\"packet_id\":\"";
    line += escape_json(ev.packet_id.empty() ? std::string("-") : ev.packet_id);
    line += "\",\"tx\":";
    line += std::to_string(ev.tx);
    line += ",\"sender_epoch\":";
    line += std::to_string(ev.sender_epoch);
    line += ",\"expected_receiver_epoch\":";
    line += std::to_string(ev.expected_receiver_epoch);
    line += ",\"current_epoch\":";
    line += std::to_string(ev.current_epoch);
    line += ",\"link_sequence\":";
    line += std::to_string(ev.link_sequence);
    line += ",\"result\":\"";
    line += ev.ok ? "OK" : "FAIL";
    line += "\",\"reason\":";
    if (ev.reason.empty()) {
        line += "null";
    } else {
        line += '"';
        line += escape_json(ev.reason);
        line += '"';
    }
    line += ",\"extra\":";
    line += clean_extra(ev.extra);
    line += "}\n";

    impl_->out.write(line.data(), static_cast<std::streamsize>(line.size()));
    impl_->out.flush();  // contract: flushed immediately, one line per event
}

void Logger::shutdown() {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->out.is_open()) {
        impl_->out.flush();
        impl_->out.close();
    }
}

void log(const std::string& event,
         const std::string& peer,
         const std::string& msg,
         const std::string& packet_id,
         std::int64_t tx,
         std::int64_t sender_epoch,
         std::int64_t expected_receiver_epoch,
         std::int64_t current_epoch,
         std::int64_t link_sequence,
         bool ok,
         const std::string& reason,
         const std::string& extra) {
    LogEvent ev;
    ev.event = event;
    ev.peer = peer;
    ev.msg = msg;
    ev.packet_id = packet_id;
    ev.tx = tx;
    ev.sender_epoch = sender_epoch;
    ev.expected_receiver_epoch = expected_receiver_epoch;
    ev.current_epoch = current_epoch;
    ev.link_sequence = link_sequence;
    ev.ok = ok;
    ev.reason = reason;
    ev.extra = extra;
    Logger::instance().write(ev);
}

void log_event(const LogEvent& ev) { Logger::instance().write(ev); }

}  // namespace recap
