cmake_minimum_required(VERSION 3.20)
project(yuai_source_cpp LANGUAGES CXX)

add_library(yuai_source INTERFACE)
target_include_directories(yuai_source INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_features(yuai_source INTERFACE cxx_std_20)
