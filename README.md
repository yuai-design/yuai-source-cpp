# yuai-source-cpp

Zero-dependency header-only C++20 SDK for [Yuai](https://github.com/yuai-design/yuai) over `libyuai`'s C ABI.

## Usage

```cpp
#include "yuai/source.hpp"

auto bundle = yuai::compile(source);
auto [vm, batch] = yuai::Vm::init(bundle);
auto tree = vm.tree_json();
auto snap = vm.snapshot();
auto signed_snap = yuai::sign_snapshot(snap, "secret-key");
```

## Testing

```bash
c++ -std=c++20 -Iinclude tests/test_source.cpp -L../yuai/target/release -lyuai -Wl,-rpath,../yuai/target/release -o test_source
./test_source
```
