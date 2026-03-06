cmake_minimum_required(VERSION 3.22.1)
project(fclient)

add_library(fclient SHARED
        native-lib.cpp
)

find_library(log-lib log)

add_library(mbedcrypto SHARED IMPORTED)
set_target_properties(mbedcrypto PROPERTIES
        IMPORTED_LOCATION
        "${CMAKE_CURRENT_SOURCE_DIR}/../nativeLibs/${ANDROID_ABI}/libmbedcrypto.so"
)

target_include_directories(fclient PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../libs/spdlog/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../libs/mbedtls/mbedtls/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../libs/fmt/include"
)
target_compile_definitions(fclient PRIVATE
        SPDLOG_HEADER_ONLY
        
        FMT_HEADER_ONLY
)
target_link_libraries(fclient
        mbedcrypto
        ${log-lib}
)