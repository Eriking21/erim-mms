cmake_minimum_required(VERSION 3.28.0)
project(erim_mms VERSION 1.0.0 LANGUAGES C CXX)

option(ERIM_PORTABLE_DIST "Build portable binaries with static CRT for distribution" OFF)
set(ERIM_TARGET_ARCH "native" CACHE STRING "Target CPU architecture: native, x86-64, or i686")
set(ERIM_OUTPUT_DIR "" CACHE PATH "Override output directory for built executables")

if(ERIM_PORTABLE_DIST AND WIN32)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_C_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

include(CMake/compiler_options.cmake)
include(CMake/platform.cmake)

if(ERIM_OUTPUT_DIR)
    set(ERIM_RUNTIME_OUT_DIR "${ERIM_OUTPUT_DIR}")
elseif(ERIM_PORTABLE_DIST)
    set(ERIM_RUNTIME_OUT_DIR "${PROJECT_SOURCE_DIR}/dist")
else()
    set(ERIM_RUNTIME_OUT_DIR "${PROJECT_SOURCE_DIR}/bin")
endif()

set(ERIM_TICKETS_BUILD_SHARED ON CACHE BOOL "" FORCE)
set(ERIM_SNAPSHOT_BUILD_SHARED ON CACHE BOOL "" FORCE)
set(ERIM_OUTPUT_DIR "${ERIM_RUNTIME_OUT_DIR}" CACHE PATH "" FORCE)

include(CMake/dependencies.cmake)

add_subdirectory(driver)
add_subdirectory(cli)
add_subdirectory(gui)

install(TARGETS erim-mms-cli erim-mms-gui RUNTIME DESTINATION bin)
add_custom_target(${PROJECT_NAME} DEPENDS erim-mms-cli erim-mms-gui erim_mms_driver)
