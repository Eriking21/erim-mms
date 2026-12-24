# ==============================================================================
# Custom CMake Module: Project Dependencies (erim_primitives, erim_tickets, erim_snapshot, json)
# ==============================================================================

set(ERIM_PRIMITIVES_DIR "${PROJECT_SOURCE_DIR}/../erim-primitives" CACHE PATH "Path to erim_primitives repository")
set(ERIM_TICKETS_DIR    "${PROJECT_SOURCE_DIR}/../erim-tickets"    CACHE PATH "Path to erim_tickets repository")
set(ERIM_SNAPSHOT_DIR    "${PROJECT_SOURCE_DIR}/../erim-snapshot"    CACHE PATH "Path to erim_snapshot repository")

if(NOT TARGET erim::snapshot)
    if(EXISTS "${ERIM_SNAPSHOT_DIR}/CMakeLists.txt")
        add_subdirectory("${ERIM_SNAPSHOT_DIR}" "${CMAKE_BINARY_DIR}/erim_snapshot")
    else()
        message(FATAL_ERROR "[erim-mms] erim_snapshot not found at '${ERIM_SNAPSHOT_DIR}'. Set ERIM_SNAPSHOT_DIR or clone erim_snapshot alongside erim-mms.")
    endif()
endif()

add_library(erim_mms_deps INTERFACE)

target_include_directories(erim_mms_deps INTERFACE
    "${PROJECT_SOURCE_DIR}/dependencies"
)

target_link_libraries(erim_mms_deps INTERFACE
    erim::snapshot
    erim::tickets
    erim::primitives
)

if(EXISTS "${PROJECT_SOURCE_DIR}/dependencies/nlohmann/json.hpp")
    message(STATUS "[erim-mms] Found vendored nlohmann/json.hpp in dependencies/")
else()
    find_package(nlohmann_json CONFIG REQUIRED)
    target_link_libraries(erim_mms_deps INTERFACE nlohmann_json::nlohmann_json)
endif()
