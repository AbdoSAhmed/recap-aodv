#include "recap/aodv.hpp"
#include "recap/logger.hpp"

#include <chrono>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

#define CHECK(expression)                                                     \
    do {                                                                      \
        if (!(expression)) {                                                  \
            std::cerr << __FILE__ << ':' << __LINE__                          \
                      << ": CHECK failed: " << #expression << '\n';           \
            return 1;                                                         \
        }                                                                     \
    } while (false)

int main(int argc, char** argv) {
    using namespace recap;
    using namespace std::chrono;
    const std::string log_path = argc > 1 ? argv[1] : "logs/test_aodv.log";
    auto& logger = Logger::instance();
    CHECK(logger.init("B", log_path));
    recap::log("BOOT", "-", "-", "-", 0, 9, 0, 9, 0, true);

    AodvEngine::Clock::time_point now{};
    const auto clock = [&now] { return now; };
    AodvEngine nodeB("B", clock);
    nodeB.set_neighbors({{"A", true}, {"E", true}, {"D", true}, {"X", false}});

    std::vector<std::pair<std::string, Rreq>> forwarded_requests;
    std::vector<std::pair<std::string, Rrep>> forwarded_replies;
    nodeB.set_send_callbacks(
        [&](const std::string& peer, const Rreq& req) { forwarded_requests.emplace_back(peer, req); },
        [&](const std::string& peer, const Rrep& rep) { forwarded_replies.emplace_back(peer, rep); });

    AodvEngine nodeA("A", clock);
    nodeA.set_neighbors({{"B", true}, {"X", false}});
    std::vector<std::pair<std::string, Rreq>> originated_requests;
    CHECK(logger.init("A", log_path));
    recap::log("BOOT", "-", "-", "-", 0, 3, 0, 3, 0, true);
    nodeA.set_send_callbacks(
        [&](const std::string& peer, const Rreq& req) { originated_requests.emplace_back(peer, req); },
        {});
    CHECK(nodeA.start_route_discovery("E", 10, 3, 77));
    CHECK(originated_requests.size() == 1 && originated_requests[0].first == "B");
    CHECK(originated_requests[0].second.ttl == 8);

    CHECK(logger.init("B", log_path));
    const Rreq req = originated_requests[0].second;
    CHECK(nodeB.receive_rreq(req, "A", 9));
    CHECK(nodeB.seen_rreq_count() == 1);
    CHECK(forwarded_requests.size() == 2);
    Rreq request_for_E;
    for (const auto& forwarded : forwarded_requests) {
        CHECK(forwarded.first == "E" || forwarded.first == "D");
        CHECK(forwarded.second.ttl == 7 && forwarded.second.hop_count == 1);
        if (forwarded.first == "E") request_for_E = forwarded.second;
    }
    CHECK(!request_for_E.originator_id.empty());

    // A duplicate just inside the cache window does not slide that window.
    now += milliseconds(9999);
    CHECK(!nodeB.receive_rreq(req, "A", 9));
    CHECK(forwarded_requests.size() == 2);
    now += milliseconds(1);
    CHECK(nodeB.seen_rreq_count() == 0);
    CHECK(nodeB.receive_rreq(req, "A", 9));
    CHECK(forwarded_requests.size() == 4);

    // A TTL of one is consumed at this hop. Zero is also accepted and recorded.
    const Rreq short_req{"C", 1, 88, "E", 4, 0, 1};
    const Rreq zero_req{"D", 1, 89, "E", 4, 0, 0};
    CHECK(nodeB.receive_rreq(short_req, "A", 9));
    CHECK(nodeB.receive_rreq(zero_req, "D", 9));
    CHECK(!nodeB.receive_rreq(zero_req, "D", 9));
    CHECK(forwarded_requests.size() == 4);
    CHECK(!nodeB.receive_rreq(short_req, "X", 9));

    // The original request reaches the destination with zero TTL. It still replies.
    AodvEngine nodeE("E", clock);
    nodeE.set_neighbors({{"B", true}});
    std::vector<std::pair<std::string, Rrep>> destination_replies;
    nodeE.set_send_callbacks({},
        [&](const std::string& peer, const Rrep& rep) { destination_replies.emplace_back(peer, rep); });
    request_for_E.ttl = 0;
    CHECK(logger.init("E", log_path));
    recap::log("BOOT", "-", "-", "-", 0, 1, 0, 1, 0, true);
    CHECK(nodeE.receive_rreq(request_for_E, "B", 1));
    CHECK(destination_replies.size() == 1 && destination_replies[0].first == "B");
    CHECK(destination_replies[0].second.hop_count == 0);

    CHECK(logger.init("B", log_path));
    CHECK(nodeB.receive_rrep(destination_replies[0].second, "E"));
    CHECK(forwarded_replies.size() == 1 && forwarded_replies[0].first == "A");
    CHECK(forwarded_replies[0].second.hop_count == 1);
    auto route = nodeB.find_route("E");
    CHECK(route && route->next_hop == "E" && route->hop_count == 1);

    CHECK(logger.init("A", log_path));
    CHECK(nodeA.receive_rrep(forwarded_replies[0].second, "B"));
    route = nodeA.find_route("E");
    CHECK(route && route->next_hop == "B" && route->hop_count == 2);
    CHECK(route->destination_sequence == 10);

    CHECK(logger.init("B", log_path));
    // The TTL-zero RREQ also installed a reverse path on a non-destination.
    CHECK(nodeB.receive_rrep(Rrep{"D", "E", 10, 0}, "E"));
    CHECK(forwarded_replies.size() == 2 && forwarded_replies.back().first == "D");

    // Neither an equal-sequence/equal-hop reply nor a lower sequence can replace it.
    CHECK(nodeB.receive_rrep(Rrep{"A", "E", 10, 0}, "D"));
    CHECK(nodeB.receive_rrep(Rrep{"A", "E", 9, 0}, "D"));
    route = nodeB.find_route("E");
    CHECK(route && route->next_hop == "E" && route->hop_count == 1);
    CHECK(route->destination_sequence == 10);

    // Use it just before expiry, then let exactly one full lifetime pass unused.
    now += milliseconds(29999);
    CHECK(nodeB.find_route("E"));
    now += milliseconds(1);
    CHECK(nodeB.find_route("E"));
    now += milliseconds(30000);
    CHECK(!nodeB.find_route("E"));
    CHECK(!nodeB.receive_rrep(Rrep{"A", "E", 11, 0}, "E")); // Expired reverse path.
    CHECK(nodeB.seen_rreq_count() == 0);

    CHECK(logger.init("A", log_path));
    // An expired entry cannot block installation of a fresh, lower-sequence reply.
    CHECK(nodeA.receive_rrep(Rrep{"A", "E", 9, 0}, "B"));
    route = nodeA.find_route("E");
    CHECK(route && route->destination_sequence == 9);
    logger.shutdown();

    std::cout << "All Marssel AODV engine tests passed.\n";
    return 0;
}
