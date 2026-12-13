// The decoys and the HTTP helpers, tested with plain strings (no sockets).
#include <string>

#include "common/hp_test.h"
#include "decoy/decoys.h"
#include "decoy/http_util.h"

using namespace hp::gw;

static bool contains(const std::string& hay, const std::string& needle) { return hay.find(needle) != std::string::npos; }

HP_TEST(http_parse_waits_for_the_whole_request) {
    HttpRequest req;
    HP_CHECK(parse_http_request("GET /admin HTTP/1.1\r\nHost: x\r\n", req) == HttpParse::NEED_MORE);
    HP_CHECK(parse_http_request("GET /admin HTTP/1.1\r\nHost: x\r\nUser-Agent: curl/8\r\n\r\n", req) == HttpParse::DONE);
    HP_CHECK_EQ(req.method, std::string("GET"));
    HP_CHECK_EQ(req.path, std::string("/admin"));
    HP_CHECK_EQ(req.user_agent, std::string("curl/8"));
}

HP_TEST(http_parse_accepts_bare_newlines_like_netcat_sends) {
    HttpRequest req;
    HP_CHECK(parse_http_request("GET / HTTP/1.0\n\n", req) == HttpParse::DONE);
    HP_CHECK_EQ(req.path, std::string("/"));
}

HP_TEST(http_parse_reads_a_post_body_by_content_length) {
    HttpRequest req;
    const std::string head = "POST /login HTTP/1.1\r\nContent-Length: 11\r\n\r\n";
    HP_CHECK(parse_http_request(head + "a=1", req) == HttpParse::NEED_MORE);
    HP_CHECK(parse_http_request(head + "a=1&b=2&c=3", req) == HttpParse::DONE);
    HP_CHECK_EQ(req.body, std::string("a=1&b=2&c=3"));
}

HP_TEST(http_parse_rejects_non_http_bytes) {
    HttpRequest req;
    HP_CHECK(parse_http_request(std::string("\x16\x03\x01\x02\x00", 5), req) == HttpParse::BAD);
    HP_CHECK(parse_http_request("GARBAGE\r\n\r\n", req) == HttpParse::BAD);
}

HP_TEST(url_decode_and_form_get) {
    HP_CHECK_EQ(url_decode("a%20b+c%2"), std::string("a b c%2"));
    HP_CHECK_EQ(form_get("username=ad%40min&password=p%26ss", "username"), std::string("ad@min"));
    HP_CHECK_EQ(form_get("username=ad%40min&password=p%26ss", "password"), std::string("p&ss"));
    HP_CHECK_EQ(form_get("a=1", "missing"), std::string(""));
}

HP_TEST(printable_escapes_control_bytes_and_cuts_long_input) {
    HP_CHECK_EQ(printable(std::string("a\x01\xff" "b", 4), 100), std::string("a\\x01\\xffb"));
    HP_CHECK_EQ(printable("abcdef", 3), std::string("abc..."));
}

HP_TEST(http_decoy_serves_login_page_and_logs_path_and_agent) {
    auto d = make_http_decoy();
    std::string out;
    const bool keep = d->on_data("GET /admin HTTP/1.1\r\nHost: x\r\nUser-Agent: sqlmap/1.7\r\n\r\n", out);
    HP_CHECK(!keep);  // one request per connection
    HP_CHECK(contains(out, "200 OK"));
    HP_CHECK(contains(out, "Admin Console"));
    HP_CHECK_EQ(d->captures.size(), static_cast<std::size_t>(1));
    HP_CHECK_EQ(d->captures[0].service, std::string("http"));
    HP_CHECK(contains(d->captures[0].detail, "GET /admin"));
    HP_CHECK(contains(d->captures[0].detail, "sqlmap/1.7"));
    HP_CHECK(!d->captures[0].auth_attempt);
}

HP_TEST(http_decoy_captures_a_login_attempt) {
    auto d = make_http_decoy();
    std::string out;
    const std::string body = "username=root&password=hunter2";
    const std::string req = "POST /login HTTP/1.1\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    HP_CHECK(!d->on_data(req, out));
    HP_CHECK(contains(out, "Invalid username or password"));
    HP_CHECK_EQ(d->captures.size(), static_cast<std::size_t>(1));
    HP_CHECK(d->captures[0].auth_attempt);
    HP_CHECK(contains(d->captures[0].detail, "user=root"));
    HP_CHECK(contains(d->captures[0].detail, "pass=hunter2"));
}

HP_TEST(http_decoy_waits_for_split_packets_and_answers_garbage_with_400) {
    auto d = make_http_decoy();
    std::string out;
    HP_CHECK(d->on_data("GET /x HT", out));
    HP_CHECK(out.empty());
    HP_CHECK(!d->on_data("TP/1.1\r\n\r\n", out));
    HP_CHECK(contains(out, "200 OK"));

    auto g = make_http_decoy();
    std::string out2;
    HP_CHECK(!g->on_data(std::string("\x16\x03\x01", 3), out2));
    HP_CHECK(contains(out2, "400"));
}

HP_TEST(ftp_decoy_always_rejects_and_records_each_attempt) {
    auto d = make_ftp_decoy();
    HP_CHECK(contains(d->greeting(), "220"));
    std::string out;
    HP_CHECK(d->on_data("USER admin\r\n", out));
    HP_CHECK(contains(out, "331"));
    out.clear();
    HP_CHECK(d->on_data("PASS 123456\r\n", out));
    HP_CHECK(contains(out, "530"));
    HP_CHECK_EQ(d->captures.size(), static_cast<std::size_t>(1));
    HP_CHECK(d->captures[0].auth_attempt);
    HP_CHECK_EQ(d->captures[0].detail, std::string("user=admin pass=123456"));
    out.clear();
    HP_CHECK(!d->on_data("QUIT\r\n", out));
    HP_CHECK(contains(out, "221"));
}

HP_TEST(ftp_decoy_handles_pipelined_and_odd_input) {
    auto d = make_ftp_decoy();
    std::string out;
    HP_CHECK(d->on_data("PASS x\r\nUSER a\r\nPASS b\r\nLIST\r\n", out));
    HP_CHECK(contains(out, "503"));  // PASS before USER
    HP_CHECK(contains(out, "530 Login incorrect"));
    HP_CHECK(contains(out, "530 Please login"));
    HP_CHECK_EQ(d->captures.size(), static_cast<std::size_t>(1));  // only the real attempt counts
}

HP_TEST(ftp_decoy_hangs_up_after_too_many_failures) {
    auto d = make_ftp_decoy();
    std::string out;
    bool open = true;
    for (int i = 0; i < 10 && open; ++i) {
        open = d->on_data("USER a\r\nPASS b\r\n", out);
    }
    HP_CHECK(!open);
    HP_CHECK(contains(out, "421"));
    HP_CHECK_EQ(d->captures.size(), static_cast<std::size_t>(10));
}

HP_TEST(banner_decoy_says_hello_logs_first_bytes_and_hangs_up) {
    auto d = make_banner_decoy(2222);
    HP_CHECK(contains(d->greeting(), "SSH-2.0-OpenSSH"));
    std::string out;
    HP_CHECK(!d->on_data("SSH-2.0-libssh_0.9\r\n", out));
    HP_CHECK_EQ(d->captures.size(), static_cast<std::size_t>(1));
    HP_CHECK_EQ(d->captures[0].service, std::string("ssh"));
    HP_CHECK(contains(d->captures[0].detail, "libssh"));

    auto silent = make_banner_decoy(3306);
    HP_CHECK(silent->greeting().empty());
}

HP_TEST(decoy_kind_follows_the_port) {
    HP_CHECK(decoy_kind_for_port(21, 2121) == DecoyKind::FTP);
    HP_CHECK(decoy_kind_for_port(2121, 2121) == DecoyKind::FTP);
    HP_CHECK(decoy_kind_for_port(2222, 2121) == DecoyKind::BANNER);
    HP_CHECK(decoy_kind_for_port(5432, 2121) == DecoyKind::BANNER);
    HP_CHECK(decoy_kind_for_port(8080, 2121) == DecoyKind::HTTP);
    HP_CHECK(decoy_kind_for_port(8000, 2121) == DecoyKind::HTTP);
}

HP_TEST(real_service_answers_the_portal_page) {
    auto s = make_real_service();
    std::string out;
    HP_CHECK(!s->on_data("GET / HTTP/1.1\r\n\r\n", out));
    HP_CHECK(contains(out, "Internal Portal"));
    HP_CHECK(s->captures.empty());  // the real service logs nothing
}

HP_TEST_MAIN()
