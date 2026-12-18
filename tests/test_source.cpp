#include "yuai/source.hpp"

#include <cassert>
#include <iostream>
#include <string>

static std::string extract_json_string(const std::string& json, const std::string& key) {
    std::string needle = "\"" + key + "\":\"";
    auto pos = json.find(needle);
    assert(pos != std::string::npos);
    pos += needle.size();
    std::string out;
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '\\' && pos < json.size()) {
            char esc = json[pos++];
            if (esc == '"') out.push_back('"');
            else if (esc == '\\') out.push_back('\\');
            else out.push_back(esc);
        } else if (c == '"') {
            break;
        } else {
            out.push_back(c);
        }
    }
    return out;
}

static uint32_t extract_json_uint(const std::string& json, const std::string& key) {
    std::string needle = "\"" + key + "\":";
    auto pos = json.find(needle);
    assert(pos != std::string::npos);
    pos += needle.size();
    return static_cast<uint32_t>(std::stoul(json.substr(pos)));
}

int main() {
    const std::string src = R"YUAI(
use generic.*
source Greeter {
  query greeting(name: String) : String
  command rename(next: String) : Result(String, String) invalidates [greeting]
}

component Main {
  signal greeting => Greeter.greeting(name: "C++")
  signal rename = Greeter.rename

  render {
    <Column>
      {when greeting {
        Ready(msg) => <Text>{msg}</Text>
      }}
      <Button onClick={rename(next: "Bjarne")}>"Rename"</Button>
    </Column>
  }
}
)YUAI";

    auto bundle = yuai::compile(src);
    assert(!bundle.empty());

    auto [vm, init_batch] = yuai::Vm::init(bundle);
    std::string demand_id = extract_json_string(init_batch, "demand_id");
    vm.send_data_result(demand_id, true, yuai::json_escape("Hello C++"));

    std::string tree = vm.tree_json();
    assert(tree.find("Hello C++") != std::string::npos);

    // Find Button node id
    auto btn_pos = tree.find("\"tag\":\"Button\"");
    assert(btn_pos != std::string::npos);
    auto id_pos = tree.rfind("\"id\":", btn_pos);
    assert(id_pos != std::string::npos);
    uint32_t btn_id = static_cast<uint32_t>(std::stoul(tree.substr(id_pos + 5)));

    std::string click_batch = vm.send_user_event(btn_id, "click");
    uint32_t cmd_id = extract_json_uint(click_batch, "command_id");
    std::string after_cmd = vm.send_command_result(cmd_id, true, yuai::json_escape("Hi Bjarne"));
    std::string refresh_id = extract_json_string(after_cmd, "demand_id");
    vm.send_data_result(refresh_id, true, yuai::json_escape("Hi Bjarne C++"));

    std::string tree2 = vm.tree_json();
    assert(tree2.find("Hi Bjarne C++") != std::string::npos);

    auto snap = vm.snapshot();
    auto signed_snap = yuai::sign_snapshot(snap, "secret-key");
    auto verified = yuai::verify_snapshot(signed_snap, "secret-key");
    assert(verified == snap);

    auto restored = yuai::Vm::restore(bundle, verified);
    assert(restored.tree_json().find("Hi Bjarne C++") != std::string::npos);

    auto env = vm.handoff("secret-key", "/assets/app.ybc", "/_yuai/bridge");
    assert(env.version == 1);
    assert(env.bundle_url == "/assets/app.ybc");
    assert(env.bridge_url == "/_yuai/bridge");
    assert(env.mode == "hydrate");
    std::string env_json = vm.handoff_json("secret-key", "/assets/app.ybc", "/_yuai/bridge");
    assert(env_json.find("\"version\":1") != std::string::npos);
    assert(env_json.find("\"mode\":\"hydrate\"") != std::string::npos);

    auto client_vm = yuai::Vm::restore_from_handoff(bundle, env);
    assert(client_vm.tree_json().find("Hi Bjarne C++") != std::string::npos);

    std::cout << "PASS: C++20 source host + snapshot signing + restore + yuai-wire/v1 handoff verified.\n";
    return 0;
}
