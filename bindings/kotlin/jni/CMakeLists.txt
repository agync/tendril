cmake_minimum_required(VERSION 3.22.1)
project(tendril_jni C)

set(TENDRIL_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../..")

if(ANDROID_ABI STREQUAL "arm64-v8a")
  set(TENDRIL_RUST_TARGET aarch64-linux-android)
elseif(ANDROID_ABI STREQUAL "x86_64")
  set(TENDRIL_RUST_TARGET x86_64-linux-android)
else()
  message(FATAL_ERROR "tendril: no Rust target for ABI ${ANDROID_ABI}")
endif()

add_library(tendril_ffi SHARED IMPORTED)
set_target_properties(tendril_ffi PROPERTIES
  IMPORTED_LOCATION "${TENDRIL_ROOT}/target/${TENDRIL_RUST_TARGET}/release/libtendril_ffi.so"
)

add_library(tendril_jni SHARED tendril_jni.c)
target_include_directories(tendril_jni PRIVATE "${TENDRIL_ROOT}/crates/tendril-ffi/include")
target_compile_options(tendril_jni PRIVATE -Wall -Wextra -Werror)
target_link_options(tendril_jni PRIVATE -Wl,-z,max-page-size=16384)
target_link_libraries(tendril_jni tendril_ffi log)
