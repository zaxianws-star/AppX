cmake_minimum_required(VERSION 3.22.1)
project(devled C)

add_library(devled SHARED
    devled.c
)

find_library(log-lib log)

target_link_libraries(devled
    ${log-lib}
)

target_compile_options(devled PRIVATE
    -O2
    -fvisibility=hidden
    -fstack-protector-strong
    -Wall
    -Wextra
)
