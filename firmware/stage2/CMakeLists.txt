# stage-2 loader（RP2350 / Pico 2 W）：等效 Secure Boot，驗簽主韌體後以 rom_chain_image 交棒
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
set(PICO_PLATFORM rp2350-arm-s CACHE STRING "Platform")

include(pico_sdk_import.cmake)
project(stage2_loader C CXX ASM)
pico_sdk_init()

if (NOT EXISTS ${CMAKE_CURRENT_LIST_DIR}/boot_pubkey.h)
    message(FATAL_ERROR "缺少 boot_pubkey.h：請先執行 tools/gen-s2-pubkey.sh")
endif()

add_executable(stage2_loader loader.c)
target_include_directories(stage2_loader PRIVATE ${CMAKE_CURRENT_LIST_DIR} ${CMAKE_CURRENT_LIST_DIR}/../common)
target_link_libraries(stage2_loader
    pico_stdlib
    pico_mbedtls
    hardware_watchdog
)

pico_enable_stdio_usb(stage2_loader 1)
pico_enable_stdio_uart(stage2_loader 0)
pico_add_extra_outputs(stage2_loader)
