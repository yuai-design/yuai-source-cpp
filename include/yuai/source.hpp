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

private:
    void ensure_open() const {
        if (!handle_) {
            throw std::runtime_error("yuai::Vm: handle is closed");
        }
    }

    YuaiVmHandle* handle_ = nullptr;
};

}  // namespace yuai
