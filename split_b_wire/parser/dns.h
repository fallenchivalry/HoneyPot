#pragma once
// DNS message parser (RFC 1035): header, questions and answer records, with compressed names.
// Every length and pointer in a DNS message is attacker-controlled, so: names are capped at 255
// bytes and labels at 63, compression pointers must land inside the message and at most 16 jumps
// are followed (a pointer to itself would otherwise loop forever), and counts larger than what the
// message holds make the parse fail rather than read past the end.
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "common/types.h"

namespace hp {
namespace wire {

struct DnsQuestion {
    std::string name;  // dotted, lower case as sent ("www.example.com"); root is ""
    std::uint16_t qtype = 0, qclass = 0;
};

struct DnsAnswer {
    std::string name;
    std::uint16_t type = 0, rclass = 0;
    std::uint32_t ttl = 0;
    bool has_ipv4 = false;  // type A, class IN, 4 bytes of data
    Ipv4 ipv4{};
};

struct DnsMessage {
    std::uint16_t id = 0;
    bool is_response = false;
    std::uint8_t opcode = 0;
    bool truncated = false;  // TC bit
    std::uint8_t rcode = 0;  // 3 = NXDOMAIN
    std::uint16_t qdcount = 0, ancount = 0, nscount = 0, arcount = 0;
    std::vector<DnsQuestion> questions;  // all of them (qdcount is capped below)
    std::vector<DnsAnswer> answers;      // the first kMaxAnswers
};

constexpr std::uint16_t kDnsTypeA = 1;
constexpr std::uint8_t kDnsNxDomain = 3;
constexpr std::size_t kMaxDnsQuestions = 16;
constexpr std::size_t kMaxDnsAnswers = 32;

// Reads the (possibly compressed) name at msg[pos]; on success sets `next` to the byte after the
// name as it appears at pos (not after a pointer's target). Returns false on any violation.
bool read_dns_name(const std::uint8_t* msg, std::size_t len, std::size_t pos, std::string& name, std::size_t& next);

// Parses a whole DNS message (the UDP payload). Returns false if it is not a well-formed message.
bool parse_dns(const std::uint8_t* msg, std::size_t len, DnsMessage& out);

}  // namespace wire
}  // namespace hp
