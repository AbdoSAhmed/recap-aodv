// include/recap/logger.hpp
// RECAP-AODV unified logger (contract section 11). Owner: Rwda.
//
// One JSON object per line, keys in the contract's order, flushed immediately:
//
//   {"ts":<ms>,"node":"A".."E","event":"...","peer":"-"|"A".."E","msg":"...",
//    "packet_id":"..."|"-","tx":<int>,"sender_epoch":<int>,
//    "expected_receiver_epoch":<int>,"current_epoch":<int>,
//    "link_sequence":<int>,"result":"OK"|"FAIL","reason":"..."|null,"extra":{}}
//
// Every event of every module goes through here. No printf/cout outside
// logger.cpp (contract section 14). C++17, standard library only.
//
// This header does not include types.hpp on purpose: the logger must compile
// on its own, and types.hpp is frozen and owned by another member.

#ifndef RECAP_LOGGER_HPP
#define RECAP_LOGGER_HPP

#include <cstdint>
#include <string>

namespace recap {

// One log line. Defaults are the contract's "empty" values: peer/msg/packet_id
// are "-", epochs and counters are 0, reason is null, extra is {}.
struct LogEvent {
    std::string event;                   // e.g. "MSG_SEND", "MSG_RECV", "MSG_DROP"
    std::string peer = "-";
    std::string msg = "-";               // message type, e.g. "RREQ", "DATA", or "-"
    std::string packet_id = "-";
    std::int64_t tx = 0;
    std::int64_t sender_epoch = 0;
    std::int64_t expected_receiver_epoch = 0;
    std::int64_t current_epoch = 0;
    std::int64_t link_sequence = 0;
    bool ok = true;                      // true -> "OK", false -> "FAIL"
    std::string reason;                  // empty -> null
    // Pre-serialised JSON object written verbatim after "extra":. Use it for
    // numbers the metrics script needs, e.g. {"bytes":142} on MSG_SEND.
    // Never put the HMAC, the key or app_payload in here (see logger.cpp).
    std::string extra = "{}";
};

class Logger {
public:
    static Logger& instance();

    // Call once at start-up, before any other node code logs.
    //   node_id  : "A".."E"
    //   log_path : this node's own file, e.g. "logs/A.log"
    // The file is opened in append mode, so a restart keeps one continuous log.
    // Missing parent directories are created. Returns false if the file could
    // not be opened; logging is then disabled and nothing is written to stdout.
    bool init(const std::string& node_id, const std::string& log_path);

    bool enabled() const;
    std::string node_id() const;

    // Writes one line and flushes it before returning. Thread-safe.
    void write(const LogEvent& ev);

    // Close the file. Safe to call more than once.
    void shutdown();

    // Number of write() calls dropped because init() was not called or failed.
    std::uint64_t dropped_writes() const;

    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

private:
    Logger();
    ~Logger();

    struct Impl;
    Impl* impl_;
};

// One-line call for modules that do not need the extra object:
//
//   recap::log("MSG_SEND", "B", "RREQ", "-", tx, epoch, epoch, epoch, seq, true);
//
// Pass extra as the last argument when a line needs it:
//
//   recap::log("MSG_SEND","B","DATA",pid,tx,ep,ep,ep,seq,true,"",  "{\"bytes\":142}");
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
         const std::string& reason = std::string(),
         const std::string& extra = std::string("{}"));

// Same thing with the struct, when the caller already has a LogEvent.
void log_event(const LogEvent& ev);

}  // namespace recap

#endif  // RECAP_LOGGER_HPP
