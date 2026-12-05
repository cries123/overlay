cmake_minimum_required(VERSION 3.20)
project(overlay LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "" FORCE)
endif()

add_executable(overlay WIN32 main.cpp)
target_link_libraries(overlay PRIVATE ntdll d3d11 dxgi d2d1 dwrite dcomp user32 shell32)
