if(WIN32)
    target_sources(${erim_target_name} PRIVATE "${PROJECT_SOURCE_DIR}/resources/erim_mms.rc")
endif()
target_link_libraries(${erim_target_name} PRIVATE erim_mms_app_common erim_mms_core)
erim_apply_compiler_options(${erim_target_name})

set_target_properties(${erim_target_name} PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY                "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_DEBUG          "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE        "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL     "${ERIM_RUNTIME_OUT_DIR}"
)
