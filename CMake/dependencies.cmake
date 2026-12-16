# ==============================================================================
# Custom CMake Module: Project Dependencies (erim_primitives, erim_tickets, erim_gallery, json)
# ==============================================================================

set(ERIM_PRIMITIVES_DIR "${PROJECT_SOURCE_DIR}/../erim-primitives" CACHE PATH "Path to erim_primitives repository")
set(ERIM_TICKETS_DIR    "${PROJECT_SOURCE_DIR}/../erim-tickets"    CACHE PATH "Path to erim_tickets repository")
set(ERIM_GALLERY_DIR    "${PROJECT_SOURCE_DIR}/../erim-gallery"    CACHE PATH "Path to erim_gallery repository")

if(NOT TARGET erim::gallery)
    if(EXISTS "${ERIM_GALLERY_DIR}/CMakeLists.txt")
        add_subdirectory("${ERIM_GALLERY_DIR}" "${CMAKE_BINARY_DIR}/erim_gallery")
    else()
        message(FATAL_ERROR "[erim-mms] erim_gallery not found at '${ERIM_GALLERY_DIR}'. Set ERIM_GALLERY_DIR or clone erim_gallery alongside erim-mms.")
    endif()
endif()

add_library(erim_mms_deps INTERFACE)

target_include_directories(erim_mms_deps INTERFACE
    "${PROJECT_SOURCE_DIR}/dependencies"
)

target_link_libraries(erim_mms_deps INTERFACE
    erim::gallery
    erim::tickets
    erim::primitives
)

if(EXISTS "${PROJECT_SOURCE_DIR}/dependencies/nlohmann/json.hpp")
    message(STATUS "[erim-mms] Found vendored nlohmann/json.hpp in dependencies/")
else()
    find_package(nlohmann_json CONFIG REQUIRED)
    target_link_libraries(erim_mms_deps INTERFACE nlohmann_json::nlohmann_json)
endif()
