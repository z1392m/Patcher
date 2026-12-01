# CMakeLists.txt
cmake_minimum_required(VERSION 3.22)
project(libpatch LANGUAGES CXX)

if(NOT ANDROID_ABI STREQUAL "arm64-v8a")
    message(FATAL_ERROR "arm64-v8a only (got ${ANDROID_ABI})")
endif()

add_library(patch SHARED src/patch.cpp)

target_compile_options(patch PRIVATE
    -std=c++17
    -Wall -Wextra
    -O2
    -ffunction-sections
    -fdata-sections
    -fvisibility=hidden
)

target_link_options(patch PRIVATE
    -Wl,--gc-sections
    -Wl,--strip-debug
)

target_link_libraries(patch android log)

set_target_properties(patch PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
)
