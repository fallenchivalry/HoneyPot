#pragma once
// hp contract v1 -- FROZEN (see README).
// Tiny key=value config. '#' starts a comment. Keys are namespaced by owner:
//   core.*  (Split A)    wire.*  (Split B)    gw.*  (Split C)
#include <cstdint>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace hp {

class Config {
public:
    bool load(const std::string& path) {
        std::ifstream in(path);
        if (!in) return false;
        std::stringstream ss;
        ss << in.rdbuf();
        parse(ss.str());
        return true;
    }

    void parse(const std::string& text) {
        std::istringstream in(text);
        std::string line;
        while (std::getline(in, line)) {
            const std::size_t hash = line.find('#');
            if (hash != std::string::npos) line.erase(hash);
            const std::size_t eq = line.find('=');
            if (eq == std::string::npos) continue;
            const std::string key = trim(line.substr(0, eq));
            if (key.empty()) continue;
            values_[key] = trim(line.substr(eq + 1));
        }
    }

    bool has(const std::string& key) const { return values_.count(key) != 0; }

    std::string get(const std::string& key, const std::string& def = "") const {
        auto it = values_.find(key);
        return it == values_.end() ? def : it->second;
    }

    long long get_int(const std::string& key, long long def = 0) const {
        auto it = values_.find(key);
        if (it == values_.end()) return def;
        try {
            return std::stoll(it->second);
        } catch (...) {
            return def;
        }
    }

    bool get_bool(const std::string& key, bool def = false) const {
        auto it = values_.find(key);
        if (it == values_.end()) return def;
        const std::string& v = it->second;
        return v == "1" || v == "true" || v == "yes" || v == "on";
    }

    // "2222, 2323,3306" -> {2222, 2323, 3306}; invalid entries are skipped.
    std::vector<std::uint16_t> get_ports(const std::string& key) const {
        std::vector<std::uint16_t> out;
        std::istringstream in(get(key));
        std::string tok;
        while (std::getline(in, tok, ',')) {
            tok = trim(tok);
            if (tok.empty()) continue;
            try {
                const long v = std::stol(tok);
                if (v >= 0 && v <= 65535) out.push_back(static_cast<std::uint16_t>(v));
            } catch (...) {
            }
        }
        return out;
    }

private:
    static std::string trim(const std::string& s) {
        const char* ws = " \t\r\n";
        const std::size_t b = s.find_first_not_of(ws);
        if (b == std::string::npos) return "";
        const std::size_t e = s.find_last_not_of(ws);
        return s.substr(b, e - b + 1);
    }

    std::map<std::string, std::string> values_;
};

}  // namespace hp
