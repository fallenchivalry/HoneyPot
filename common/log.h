#pragma once
// hp contract v1 -- FROZEN (see README).
// JSON-lines log records. The dashboard reads ONLY this format, so field names
// are part of the contract (the contract test checks them with golden strings).
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "common/decision.h"
#include "common/event.h"
#include "common/names.h"

namespace hp {

inline std::string json_escape(const std::string& s) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() + 2);
    for (char ch : s) {
        const unsigned char c = static_cast<unsigned char>(ch);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out += hex[(c >> 4) & 0xF];
                    out += hex[c & 0xF];
                } else {
                    out += ch;
                }
        }
    }
    return out;
}

struct LogRecord {
    struct Field {
        std::string key;
        std::string value;  // already rendered; quoted at output time unless numeric
        bool numeric;
    };

    TimeUs t = 0;
    std::string type;  // event | decision | conn | decoy | stat
    std::vector<Field> fields;

    LogRecord() = default;
    LogRecord(TimeUs t_, std::string type_) : t(t_), type(std::move(type_)) {}

    LogRecord& str(std::string key, std::string value) {
        fields.push_back(Field{std::move(key), std::move(value), false});
        return *this;
    }
    LogRecord& num(std::string key, std::uint64_t value) {
        fields.push_back(Field{std::move(key), std::to_string(value), true});
        return *this;
    }

    const Field* find(const std::string& key) const {
        for (const Field& f : fields)
            if (f.key == key) return &f;
        return nullptr;
    }

    std::string to_json() const {
        std::string out = "{\"t\":" + std::to_string(t) + ",\"type\":\"" + json_escape(type) + "\"";
        for (const Field& f : fields) {
            out += ",\"" + json_escape(f.key) + "\":";
            if (f.numeric)
                out += f.value;
            else
                out += "\"" + json_escape(f.value) + "\"";
        }
        out += "}";
        return out;
    }
};

// Standard conversions so every split writes the same schema.
inline LogRecord to_log(const Event& e) {
    LogRecord r(e.ts, "event");
    r.str("kind", to_string(e.kind))
        .str("src", to_string(e.src))
        .str("dst", to_string(e.dst))
        .num("sport", e.sport)
        .num("dport", e.dport)
        .str("proto", to_string(e.proto))
        .num("flags", e.tcp_flags)
        .str("hint", to_string(e.hint));
    return r;
}

inline LogRecord to_log(const Decision& d, TimeUs t) {
    LogRecord r(t, "decision");
    r.str("src", to_string(d.src))
        .str("action", to_string(d.action))
        .str("reason", to_string(d.reason))
        .num("score", d.score)
        .num("expires", d.expires);
    return r;
}

}  // namespace hp
