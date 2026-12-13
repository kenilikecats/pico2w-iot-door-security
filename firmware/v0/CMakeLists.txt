# 門禁節點 v0（脆弱版）— Pico 2 W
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

include(pico_sdk_import.cmake)

project(door_node_v0 C CXX ASM)

pico_sdk_init()

add_executable(door_node_v0
    door_node_v0.c
    ${CMAKE_CURRENT_LIST_DIR}/../common/ota.c
)

# lwipopts.h 與 config.h 在本目錄；ota.h 在 ../common
target_include_directories(door_node_v0 PRIVATE
    ${CMAKE_CURRENT_LIST_DIR}
    ${CMAKE_CURRENT_LIST_DIR}/../common
)
# v0 不定義 OTA_VERIFY → OTA 不驗簽（CWE-494 標靶）

target_link_libraries(door_node_v0
    pico_stdlib
    pico_sha256
    pico_cyw43_arch_lwip_threadsafe_background
    pico_lwip_mqtt
)

# log 走 USB 序列埠（方便除錯；UART 關閉）
pico_enable_stdio_usb(door_node_v0 1)
pico_enable_stdio_uart(door_node_v0 0)

pico_add_extra_outputs(door_node_v0)
