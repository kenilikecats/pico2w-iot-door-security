# 門禁節點 v1（強化版：mTLS + HMAC 防重送 + TrustZone）— Pico 2 W
cmake_minimum_required(VERSION 3.13)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# == Pico VS Code 擴充用，請勿改動 ==
if(WIN32)
    set(USERHOME $ENV{USERPROFILE})
else()
    set(USERHOME $ENV{HOME})
endif()
set(sdkVersion 2.3.1)
set(toolchainVersion 15_2_Rel1)
set(picotoolVersion 2.3.1)
set(picoVscode ${USERHOME}/.pico-sdk/cmake/pico-vscode.cmake)
if (EXISTS ${picoVscode})
    include(${picoVscode})
endif()
# ====================================
set(PICO_BOARD pico2_w CACHE STRING "Board type")
set(PICO_PLATFORM rp2350-arm-s CACHE STRING "Platform")   # TrustZone 只存在 Arm 核心

include(pico_sdk_import.cmake)
project(door_node_v1 C CXX ASM)
pico_sdk_init()

if (NOT EXISTS ${CMAKE_CURRENT_LIST_DIR}/secrets_gen.h)
    message(FATAL_ERROR "缺少 secrets_gen.h：請先執行 tools/gen-v1-secrets.sh")
endif()
if (NOT EXISTS ${CMAKE_CURRENT_LIST_DIR}/secrets_enc.h)
    message(FATAL_ERROR "缺少 secrets_enc.h：佈建後由 tools/encrypt-secrets.sh 產生（佔位版見 repo）")
endif()

add_executable(door_node_v1
    secure.c
    ns_app.c
    tz_gateway.S
    secrets.c
    ${CMAKE_CURRENT_LIST_DIR}/../common/ota.c
)
target_include_directories(door_node_v1 PRIVATE
    ${CMAKE_CURRENT_LIST_DIR}
    ${CMAKE_CURRENT_LIST_DIR}/../common
)
# v1 OTA：啟用驗簽（SHA-256 + 版本防降級 + ECDSA）
target_compile_definitions(door_node_v1 PRIVATE OTA_VERIFY)

# TrustZone 故障情境測試建置：-DTZ_FAULT_TEST=ON 才加入 tzprobe（模擬 Non-secure 任意讀取漏洞）。
# 輸出改名為 door_node_v1_tztest，避免與正式建置混用。
option(TZ_FAULT_TEST "TrustZone 故障情境測試建置（含 tzprobe，勿用於正式部署）" OFF)
if (TZ_FAULT_TEST)
    target_compile_definitions(door_node_v1 PRIVATE TZ_FAULT_TEST)
    set_target_properties(door_node_v1 PROPERTIES OUTPUT_NAME door_node_v1_tztest)
endif()

# Secure / OTA 以 CMSE 編譯（存取 Secure 資源、mbedTLS 驗簽）；閘道為手寫（見 tz_gateway.S）
set_source_files_properties(secure.c PROPERTIES COMPILE_OPTIONS "-mcmse")
set_source_files_properties(${CMAKE_CURRENT_LIST_DIR}/../common/ota.c PROPERTIES COMPILE_OPTIONS "-mcmse")
# Non-secure：禁止編譯器插入 memcpy/memset 等呼叫（那些在 Secure flash）
set_source_files_properties(ns_app.c PROPERTIES COMPILE_OPTIONS
    "-ffreestanding;-fno-builtin;-fno-stack-protector;-fno-tree-loop-distribute-patterns")

pico_add_linker_script_override_path(door_node_v1 ${CMAKE_CURRENT_LIST_DIR}/ld)

target_link_libraries(door_node_v1
    pico_stdlib
    pico_sha256
    pico_unique_id
    hardware_exception
    hardware_watchdog
    pico_cyw43_arch_lwip_threadsafe_background
    pico_lwip_mqtt
    pico_mbedtls
    pico_lwip_mbedtls
)

# 強制驗證 broker 憑證（lwIP 預設不強制，少了這行 mTLS 形同虛設）
target_compile_definitions(door_node_v1 PRIVATE
    ALTCP_MBEDTLS_AUTHMODE=MBEDTLS_SSL_VERIFY_REQUIRED
)
set_source_files_properties(
    ${PICO_LWIP_PATH}/src/apps/altcp_tls/altcp_tls_mbedtls.c
    PROPERTIES COMPILE_OPTIONS "-Wno-unused-result"
)

pico_enable_stdio_usb(door_node_v1 1)
pico_enable_stdio_uart(door_node_v1 0)
pico_add_extra_outputs(door_node_v1)
