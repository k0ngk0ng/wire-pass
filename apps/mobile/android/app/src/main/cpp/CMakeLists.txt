cmake_minimum_required(VERSION 3.22.1)
project(wirepass_jni C)

if(NOT DEFINED WP_FLAVOR)
    set(WP_FLAVOR "offline")
endif()

add_library(wire_pass_ffi STATIC IMPORTED)
set_target_properties(wire_pass_ffi PROPERTIES
    IMPORTED_LOCATION "${CMAKE_CURRENT_SOURCE_DIR}/../../${WP_FLAVOR}/rustLibs/${ANDROID_ABI}/libwire_pass_ffi.a"
)

add_library(wirepass_jni SHARED wirepass_jni.c)
target_include_directories(wirepass_jni PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../../crates/wire-pass-ffi/include"
)
target_link_libraries(wirepass_jni
    wire_pass_ffi
    log
    dl
    m
)
