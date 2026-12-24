cmake_minimum_required(VERSION 3.28.0)
project(erim_mms VERSION 1.2.0 LANGUAGES C CXX)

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

set(srcs_dir "${PROJECT_SOURCE_DIR}/srcs")
set(includes_dir "${PROJECT_SOURCE_DIR}/includes")
set(deps_dir "${PROJECT_SOURCE_DIR}/dependencies")

if(ERIM_OUTPUT_DIR)
    set(ERIM_RUNTIME_OUT_DIR "${ERIM_OUTPUT_DIR}")
elseif(ERIM_PORTABLE_DIST)
    set(ERIM_RUNTIME_OUT_DIR "${PROJECT_SOURCE_DIR}/dist")
else()
    set(ERIM_RUNTIME_OUT_DIR "${PROJECT_SOURCE_DIR}/bin")
endif()
set(ERIM_OUTPUT_DIR "${ERIM_RUNTIME_OUT_DIR}" CACHE PATH "Override output directory for built executables" FORCE)

include(CMake/compiler_options.cmake)
include(CMake/platform.cmake)
include(CMake/dependencies.cmake)

set(WORKSPACE_INCLUDES
    "${includes_dir}"
    "${deps_dir}"
    "${PROJECT_SOURCE_DIR}"
)

file(GLOB_RECURSE CORE_SRCS CONFIGURE_DEPENDS
    RELATIVE "${PROJECT_SOURCE_DIR}" "${srcs_dir}/*")
list(FILTER CORE_SRCS INCLUDE REGEX "^srcs/.*\\.(cpp|CPP|cc|CC|cxx|CXX)$")
list(FILTER CORE_SRCS EXCLUDE REGEX "(^|/)(main|gui_main)\\.cpp$")
list(FILTER CORE_SRCS EXCLUDE REGEX "(^|/)gui_")
list(FILTER CORE_SRCS EXCLUDE REGEX "^srcs/drivers/")
erim_filter_platform_sources(CORE_SRCS)

file(GLOB_RECURSE GUI_SRCS CONFIGURE_DEPENDS
    RELATIVE "${PROJECT_SOURCE_DIR}" "${srcs_dir}/gui_*")
list(FILTER GUI_SRCS INCLUDE REGEX "^srcs/.*\\.(cpp|CPP|cc|CC|cxx|CXX)$")
list(FILTER GUI_SRCS EXCLUDE REGEX "(^|/)gui_main\\.cpp$")
erim_filter_platform_sources(GUI_SRCS)

# ==============================================================================
# BIBLIOTECA COMPARTILHADA DO NUCLEO (ASN.1 BER / OSI / ISO 9506 MMS / VMD AST)
# ==============================================================================
add_library(erim_mms_core STATIC ${CORE_SRCS})
target_include_directories(erim_mms_core PUBLIC ${WORKSPACE_INCLUDES})
target_link_libraries(erim_mms_core PUBLIC erim_mms_deps)
erim_apply_compiler_options(erim_mms_core)
erim_apply_platform_libs(erim_mms_core)

# ==============================================================================
# 1. BINARIO CLI: erim-mms-cli
# ==============================================================================
if(WIN32)
    add_executable(erim-mms-cli srcs/main.cpp resources/erim_mms.rc)
else()
    add_executable(erim-mms-cli srcs/main.cpp)
endif()
target_link_libraries(erim-mms-cli PRIVATE erim_mms_core)
erim_apply_compiler_options(erim-mms-cli)

# ==============================================================================
# 2. BINARIO GUI: erim-mms-gui
# ==============================================================================
if(WIN32)
    add_executable(erim-mms-gui WIN32 srcs/gui_main.cpp ${GUI_SRCS} resources/erim_mms.rc)
else()
    add_executable(erim-mms-gui srcs/gui_main.cpp ${GUI_SRCS})
endif()
target_link_libraries(erim-mms-gui PRIVATE erim_mms_core)
erim_apply_compiler_options(erim-mms-gui)
erim_apply_gui_libs(erim-mms-gui)

foreach(tgt erim-mms-cli erim-mms-gui)
    set_target_properties(${tgt} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${ERIM_RUNTIME_OUT_DIR}"
        RUNTIME_OUTPUT_DIRECTORY_DEBUG "${ERIM_RUNTIME_OUT_DIR}"
        RUNTIME_OUTPUT_DIRECTORY_RELEASE "${ERIM_RUNTIME_OUT_DIR}"
        RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}"
        RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${ERIM_RUNTIME_OUT_DIR}"
    )
endforeach()

# ==============================================================================
# 3. DRIVER PLUGIN: drivers/mms.dll (contrato erim_snapshot/device_plugin.hpp)
# ==============================================================================
include("${deps_dir}/erim_cmake_configs/build_targets.cmake")
erim_set_build_targets("srcs/drivers")
foreach(drv IN LISTS ERIM_BUILD_TARGETS)
    target_link_libraries(${drv} PRIVATE erim_mms_core)
    erim_apply_compiler_options(${drv})
    set_target_properties(${drv} PROPERTIES
        PREFIX ""
        RUNTIME_OUTPUT_DIRECTORY "${ERIM_RUNTIME_OUT_DIR}/drivers"
        RUNTIME_OUTPUT_DIRECTORY_DEBUG "${ERIM_RUNTIME_OUT_DIR}/drivers"
        RUNTIME_OUTPUT_DIRECTORY_RELEASE "${ERIM_RUNTIME_OUT_DIR}/drivers"
        RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}/drivers"
        RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${ERIM_RUNTIME_OUT_DIR}/drivers"
        LIBRARY_OUTPUT_DIRECTORY "${ERIM_RUNTIME_OUT_DIR}/drivers"
        LIBRARY_OUTPUT_DIRECTORY_DEBUG "${ERIM_RUNTIME_OUT_DIR}/drivers"
        LIBRARY_OUTPUT_DIRECTORY_RELEASE "${ERIM_RUNTIME_OUT_DIR}/drivers"
        LIBRARY_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}/drivers"
        LIBRARY_OUTPUT_DIRECTORY_MINSIZEREL "${ERIM_RUNTIME_OUT_DIR}/drivers"
    )
endforeach()
install(TARGETS erim-mms-cli erim-mms-gui RUNTIME DESTINATION bin)

add_custom_target(${PROJECT_NAME} DEPENDS erim-mms-cli erim-mms-gui ${ERIM_BUILD_TARGETS})
