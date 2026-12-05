cmake_minimum_required(VERSION 3.20)
project(overlay LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(overlay WIN32 main.cpp)
target_link_libraries(overlay PRIVATE ntdll d3d11 dxgi d2d1 dwrite user32)
