set(ERIM_PRIMITIVES_DIR   "${PROJECT_SOURCE_DIR}/../erim-primitives"   CACHE PATH "Path to erim-primitives repository")
set(ERIM_UNIFIED_CORE_DIR "${PROJECT_SOURCE_DIR}/../erim-unified-core" CACHE PATH "Path to erim-unified-core repository")

if(NOT TARGET erim::unified_core_headers)
    set(ERIM_UNIFIED_CORE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    if(EXISTS "${ERIM_UNIFIED_CORE_DIR}/CMakeLists.txt")
        add_subdirectory("${ERIM_UNIFIED_CORE_DIR}" "${CMAKE_BINARY_DIR}/erim_unified_core")
    else()
        message(FATAL_ERROR "[erim-mms] erim-unified-core not found at '${ERIM_UNIFIED_CORE_DIR}'.")
    endif()
endif()

add_library(erim_mms_deps INTERFACE)

target_include_directories(erim_mms_deps INTERFACE
    "${PROJECT_SOURCE_DIR}/dependencies"
)

target_link_libraries(erim_mms_deps INTERFACE
    erim::snapshots_headers
    erim::pools_headers
    erim::primitives
)

if(EXISTS "${PROJECT_SOURCE_DIR}/dependencies/nlohmann/json.hpp")
    message(STATUS "[erim-mms] Found vendored nlohmann/json.hpp in dependencies/")
else()
    find_package(nlohmann_json CONFIG REQUIRED)
    target_link_libraries(erim_mms_deps INTERFACE nlohmann_json::nlohmann_json)
endif()
