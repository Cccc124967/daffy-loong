#pragma once

#include <string>
#include <functional>
#include <vector>

namespace fc::mihomo {

// A Home hop carries only its stable catalog ID and display name. Its server,
// credentials and transport are resolved separately in the managed session.
struct Node {
    std::string id, name, protocol, server;
    int port = 0;
    bool udp = true;
    bool operator==(const Node&) const = default;
};

// A saved line is one selectable outbound. Its hops run from this PC to the exit.
struct Route {
    std::string id, name;
    std::vector<Node> hops;
    bool operator==(const Route&) const = default;
};

struct Group {
    std::string id, name, type;
    std::vector<std::string> members;
    std::string url;
    int interval = 0, tolerance = 0, timeout_ms = 0;
    bool follow_home = false;
    bool operator==(const Group&) const = default;
};

struct Rule {
    std::string type, value, target;
    bool no_resolve = false;
    bool operator==(const Rule&) const = default;
};

struct Profile {
    std::vector<Node> nodes;
    std::vector<Group> groups;
    std::vector<Rule> rules;
    std::vector<std::string> dns;
    bool ipv6 = false;
    std::string mode = "rule";
    int mixed_port = 7890;
    bool allow_lan = false;
    std::string bind_address = "*";
    std::vector<std::string> lan_allowed_ips{"192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "fc00::/7"};
    std::vector<std::string> lan_disallowed_ips;
    std::string log_level = "info";
    bool unified_delay = true, tcp_concurrent = true, dns_enabled = true;
    bool fake_ip = false;
    std::string fake_ip_range = "198.18.0.1/16";
    std::vector<std::string> fake_ip_filter{"+.lan", "+.local", "localhost"};
    std::vector<Route> routes;
    std::string home_target; // Stable node or route ID, empty until Home is attached.
    // A pasted document may use separate listeners or explicitly disable
    // mixed-port. Never materialize the form's default in that document.
    bool mixed_port_set = true;
    bool operator==(const Profile&) const = default;
};

std::string target_name(const Profile&, const std::string& id);
std::string unique_route_name(const Profile&, std::string name);
// Preserve the editable, fixed members even when the current exit is already in the list.
std::vector<std::string> effective_members(const Profile&, const Group&);
std::string validate_lan(const Profile&);
std::string validate(const Profile&);
std::string yaml(const Profile&);
// Keep the editor's local route references separate from the live credential
// resolver. Both paths must allocate exactly the same private relay aliases.
using BindHop = std::function<void(const Node&, const std::string&, const std::string&)>;
std::string yaml_for_binding(const Profile&, const BindHop&);
// An empty ID creates a group. Both operations return an empty string on
// success and leave the profile unchanged if they return a diagnostic.
std::string save_group(Profile&, Group);
std::string remove_group(Profile&, const std::string& id);

} // namespace fc::mihomo
