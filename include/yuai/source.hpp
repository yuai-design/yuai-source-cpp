#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

extern "C" {
struct YuaiVmHandle;

uint8_t* yuai_compile(const uint8_t* src_ptr, size_t src_len, size_t* out_len);
YuaiVmHandle* yuai_vm_init_with_target(
    const uint8_t* bundle_ptr, size_t bundle_len,
    const char* route_json, const char* target_json,
    char** out_batch_json);
YuaiVmHandle* yuai_vm_restore(
    const uint8_t* bundle_ptr, size_t bundle_len,
    const uint8_t* snap_ptr, size_t snap_len);
char* yuai_vm_dispatch(YuaiVmHandle* vm, const char* input_json);
char* yuai_vm_set_target(YuaiVmHandle* vm, const char* target_json);
char* yuai_vm_tree_json(const YuaiVmHandle* vm);
char* yuai_vm_stats_json(const YuaiVmHandle* vm);
uint8_t* yuai_vm_snapshot(const YuaiVmHandle* vm, size_t* out_len);
void yuai_vm_free(YuaiVmHandle* vm);
uint8_t* yuai_snapshot_sign(
    const uint8_t* snap_ptr, size_t snap_len,
    const uint8_t* secret_ptr, size_t secret_len,
    size_t* out_len);
uint8_t* yuai_snapshot_verify(
    const uint8_t* signed_ptr, size_t signed_len,
    const uint8_t* secret_ptr, size_t secret_len,
    size_t* out_len);
void yuai_string_free(char* ptr);
void yuai_bytes_free(uint8_t* ptr, size_t len);
}

namespace yuai {

using Bytes = std::vector<uint8_t>;

inline std::string default_web_target_json() {
    return R"({"port":"web","form":"desktop","scheme":"light","width":1280,"capabilities":["hover","pointer","rich_layout"]})";
}

inline std::string default_route_json() {
    return R"({"path":"/","params":{}})";
}

inline std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(c); break;
        }
    }
    out.push_back('"');
    return out;
}

inline std::string base64_encode(const Bytes& data) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= data.size()) {
        uint32_t n = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(kAlphabet[(n >> 18) & 0x3F]);
        out.push_back(kAlphabet[(n >> 12) & 0x3F]);
        out.push_back(kAlphabet[(n >> 6) & 0x3F]);
        out.push_back(kAlphabet[n & 0x3F]);
        i += 3;
    }
    if (i < data.size()) {
        uint32_t n = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < data.size()) {
            n |= static_cast<uint32_t>(data[i + 1]) << 8;
        }
        out.push_back(kAlphabet[(n >> 18) & 0x3F]);
        out.push_back(kAlphabet[(n >> 12) & 0x3F]);
        out.push_back(i + 1 < data.size() ? kAlphabet[(n >> 6) & 0x3F] : '=');
        out.push_back('=');
    }
    return out;
}

inline Bytes base64_decode(std::string_view input) {
    auto decode_char = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    Bytes out;
    out.reserve((input.size() * 3) / 4);
    uint32_t val = 0;
    int bits = -8;
    for (unsigned char c : input) {
        if (c == '=' || c == '\r' || c == '\n' || c == ' ' || c == '\t') {
            if (c == '=') break;
            continue;
        }
        int d = decode_char(c);
        if (d < 0) {
            throw std::runtime_error("yuai::base64_decode: invalid base64 character");
        }
        val = (val << 6) | static_cast<uint32_t>(d);
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<uint8_t>((val >> bits) & 0xFF));
            bits -= 8;
        }
    }
    return out;
}

struct HandoffEnvelope {
    uint32_t version = 1;
    std::string bundle_url;
    std::string snapshot;
    std::string bridge_url;
    std::string mode = "hydrate";

    std::string to_json() const {
        return "{\"version\":" + std::to_string(version) +
               ",\"bundle_url\":" + json_escape(bundle_url) +
               ",\"snapshot\":" + json_escape(snapshot) +
               ",\"bridge_url\":" + json_escape(bridge_url) +
               ",\"mode\":" + json_escape(mode.empty() ? std::string_view("hydrate") : std::string_view(mode)) +
               "}";
    }
};

inline Bytes compile(std::string_view source) {
    if (source.empty()) {
        throw std::runtime_error("yuai::compile: empty source");
    }
    size_t out_len = 0;
    uint8_t* ptr = yuai_compile(
        reinterpret_cast<const uint8_t*>(source.data()), source.size(), &out_len);
    if (!ptr) {
        throw std::runtime_error("yuai::compile: failed to compile source");
    }
    Bytes out(ptr, ptr + out_len);
    yuai_bytes_free(ptr, out_len);
    return out;
}

inline Bytes sign_snapshot(const Bytes& snapshot, std::string_view secret) {
    if (snapshot.empty() || secret.empty()) {
        throw std::runtime_error("yuai::sign_snapshot: snapshot and secret must be non-empty");
    }
    size_t out_len = 0;
    uint8_t* ptr = yuai_snapshot_sign(
        snapshot.data(), snapshot.size(),
        reinterpret_cast<const uint8_t*>(secret.data()), secret.size(),
        &out_len);
    if (!ptr) {
        throw std::runtime_error("yuai::sign_snapshot: failed to sign");
    }
    Bytes out(ptr, ptr + out_len);
    yuai_bytes_free(ptr, out_len);
    return out;
}

inline Bytes verify_snapshot(const Bytes& signed_snap, std::string_view secret) {
    if (signed_snap.empty() || secret.empty()) {
        throw std::runtime_error("yuai::verify_snapshot: signed snapshot and secret must be non-empty");
    }
    size_t out_len = 0;
    uint8_t* ptr = yuai_snapshot_verify(
        signed_snap.data(), signed_snap.size(),
        reinterpret_cast<const uint8_t*>(secret.data()), secret.size(),
        &out_len);
    if (!ptr) {
        throw std::runtime_error("yuai::verify_snapshot: invalid or forged signature");
    }
    Bytes out(ptr, ptr + out_len);
    yuai_bytes_free(ptr, out_len);
    return out;
}

/// RAII wrapper around `YuaiVmHandle*`.
class Vm {
public:
    Vm() = default;
    ~Vm() { close(); }

    Vm(const Vm&) = delete;
    Vm& operator=(const Vm&) = delete;

    Vm(Vm&& other) noexcept : handle_(other.handle_) { other.handle_ = nullptr; }
    Vm& operator=(Vm&& other) noexcept {
        if (this != &other) {
            close();
            handle_ = other.handle_;
            other.handle_ = nullptr;
        }
        return *this;
    }

    static std::pair<Vm, std::string> init(
        const Bytes& bundle,
        const std::string& route_json = default_route_json(),
        const std::string& target_json = default_web_target_json()) {
        if (bundle.empty()) {
            throw std::runtime_error("yuai::Vm::init: empty bundle");
        }
        char* out_batch = nullptr;
        YuaiVmHandle* h = yuai_vm_init_with_target(
            bundle.data(), bundle.size(), route_json.c_str(), target_json.c_str(), &out_batch);
        if (!h) {
            throw std::runtime_error("yuai::Vm::init: failed to initialize VM");
        }
        std::string batch;
        if (out_batch) {
            batch.assign(out_batch);
            yuai_string_free(out_batch);
        }
        Vm vm;
        vm.handle_ = h;
        return {std::move(vm), std::move(batch)};
    }

    static Vm restore(const Bytes& bundle, const Bytes& snapshot) {
        YuaiVmHandle* h = yuai_vm_restore(
            bundle.data(), bundle.size(), snapshot.data(), snapshot.size());
        if (!h) {
            throw std::runtime_error("yuai::Vm::restore: failed to restore VM");
        }
        Vm vm;
        vm.handle_ = h;
        return vm;
    }

    static Vm restore_from_handoff(const Bytes& bundle, std::string_view snapshot_b64) {
        Bytes decoded = base64_decode(snapshot_b64);
        if (decoded.size() > 32) {
            YuaiVmHandle* h = yuai_vm_restore(
                bundle.data(), bundle.size(), decoded.data() + 32, decoded.size() - 32);
            if (h) {
                Vm vm;
                vm.handle_ = h;
                return vm;
            }
        }
        return restore(bundle, decoded);
    }

    static Vm restore_from_handoff(const Bytes& bundle, const HandoffEnvelope& envelope) {
        return restore_from_handoff(bundle, envelope.snapshot);
    }

    void close() noexcept {
        if (handle_) {
            yuai_vm_free(handle_);
            handle_ = nullptr;
        }
    }

    std::string dispatch_json(const std::string& input_json) {
        ensure_open();
        char* out = yuai_vm_dispatch(handle_, input_json.c_str());
        if (!out) return {};
        std::string res(out);
        yuai_string_free(out);
        return res;
    }

    std::string send_user_event(uint32_t node_id, std::string_view event, std::string_view payload_json = "null") {
        std::string msg = "{\"type\":\"user_event\",\"node_id\":" + std::to_string(node_id) +
                          ",\"event\":" + json_escape(event) +
                          ",\"payload\":" + std::string(payload_json) + "}";
        return dispatch_json(msg);
    }

    std::string send_data_result(std::string_view demand_id, bool ok, std::string_view value_json) {
        std::string msg = "{\"type\":\"data_result\",\"demand_id\":" + json_escape(demand_id) +
                          ",\"ok\":" + (ok ? "true" : "false") +
                          ",\"value\":" + std::string(value_json) + "}";
        return dispatch_json(msg);
    }

    std::string send_command_result(uint32_t command_id, bool ok, std::string_view value_json) {
        std::string msg = "{\"type\":\"command_result\",\"command_id\":" + std::to_string(command_id) +
                          ",\"ok\":" + (ok ? "true" : "false") +
                          ",\"value\":" + std::string(value_json) + "}";
        return dispatch_json(msg);
    }

    std::string set_target_json(const std::string& target_json) {
        ensure_open();
        char* out = yuai_vm_set_target(handle_, target_json.c_str());
        if (!out) return {};
        std::string res(out);
        yuai_string_free(out);
        return res;
    }

    std::string tree_json() const {
        ensure_open();
        char* out = yuai_vm_tree_json(handle_);
        if (!out) {
            throw std::runtime_error("yuai::Vm::tree_json: failed");
        }
        std::string res(out);
        yuai_string_free(out);
        return res;
    }

    Bytes snapshot() const {
        ensure_open();
        size_t out_len = 0;
        uint8_t* ptr = yuai_vm_snapshot(handle_, &out_len);
        if (!ptr) {
            throw std::runtime_error("yuai::Vm::snapshot: failed");
        }
        Bytes out(ptr, ptr + out_len);
        yuai_bytes_free(ptr, out_len);
        return out;
    }

    HandoffEnvelope handoff(
        std::string_view secret,
        std::string_view bundle_url,
        std::string_view bridge_url,
        std::string_view mode = "hydrate") const {
        Bytes snap = snapshot();
        Bytes signed_snap = sign_snapshot(snap, secret);
        HandoffEnvelope env;
        env.version = 1;
        env.bundle_url = std::string(bundle_url);
        env.snapshot = base64_encode(signed_snap);
        env.bridge_url = std::string(bridge_url);
        env.mode = mode.empty() ? "hydrate" : std::string(mode);
        return env;
    }

    std::string handoff_json(
        std::string_view secret,
        std::string_view bundle_url,
        std::string_view bridge_url,
        std::string_view mode = "hydrate") const {
        return handoff(secret, bundle_url, bridge_url, mode).to_json();
    }

private:
    void ensure_open() const {
        if (!handle_) {
            throw std::runtime_error("yuai::Vm: handle is closed");
        }
    }

    YuaiVmHandle* handle_ = nullptr;
};

}  // namespace yuai
