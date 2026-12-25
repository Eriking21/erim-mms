set(ERIM_MMS_APP_SRCS
    "${CMAKE_CURRENT_SOURCE_DIR}/srcs/activity_log.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/srcs/cli.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/srcs/client_daemon.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/srcs/daemon_launcher.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/srcs/mms_daemon.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/srcs/registry.cpp"
)
if(WIN32)
    list(APPEND ERIM_MMS_APP_SRCS
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/ipc_channel.win.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/process_mgr.win.cpp"
    )
else()
    list(APPEND ERIM_MMS_APP_SRCS
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/ipc_channel.unix.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/process_mgr.unix.cpp"
    )
endif()

add_library(erim_mms_app_common STATIC ${ERIM_MMS_APP_SRCS})
target_include_directories(erim_mms_app_common PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/includes"
    "${PROJECT_SOURCE_DIR}/dependencies"
)
target_link_libraries(erim_mms_app_common PUBLIC erim_mms_core)
erim_apply_compiler_options(erim_mms_app_common)

if(WIN32)
    add_executable(erim-mms-cli
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/main.cpp"
        "${PROJECT_SOURCE_DIR}/resources/erim_mms.rc"
    )
else()
    add_executable(erim-mms-cli "${CMAKE_CURRENT_SOURCE_DIR}/srcs/main.cpp")
endif()
target_link_libraries(erim-mms-cli PRIVATE erim_mms_app_common erim_mms_core)
erim_apply_compiler_options(erim-mms-cli)

set_target_properties(erim-mms-cli PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY                "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_DEBUG          "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE        "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL     "${ERIM_RUNTIME_OUT_DIR}"
)
