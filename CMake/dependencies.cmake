set(ERIM_PRIMITIVES_DIR "${PROJECT_SOURCE_DIR}/../erim-primitives" CACHE PATH "Path to erim_primitives repository")
set(ERIM_POOLS_DIR      "${PROJECT_SOURCE_DIR}/../erim-pools"      CACHE PATH "Path to erim_pools repository")
set(ERIM_SNAPSHOTS_DIR  "${PROJECT_SOURCE_DIR}/../erim-snapshots"  CACHE PATH "Path to erim_snapshots repository")
set(ERIM_TICKETS_DIR    "${ERIM_POOLS_DIR}"                        CACHE PATH "Path to erim_pools repository")
set(ERIM_SNAPSHOT_DIR   "${ERIM_SNAPSHOTS_DIR}"                    CACHE PATH "Path to erim_snapshots repository")

if(NOT TARGET erim::snapshots_headers)
    if(EXISTS "${ERIM_SNAPSHOT_DIR}/CMakeLists.txt")
        add_subdirectory("${ERIM_SNAPSHOT_DIR}" "${CMAKE_BINARY_DIR}/erim_snapshot")
    else()
        message(FATAL_ERROR "[erim-mms] erim-snapshots not found at '${ERIM_SNAPSHOT_DIR}'.")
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
