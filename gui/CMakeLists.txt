if(WIN32)
    add_executable(erim-mms-gui WIN32
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/gui_main.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/gui_app.win.cpp"
        "${PROJECT_SOURCE_DIR}/resources/erim_mms.rc"
    )
else()
    add_executable(erim-mms-gui
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/gui_main.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/gui_app.unix.cpp"
    )
endif()

target_include_directories(erim-mms-gui PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/includes"
    "${PROJECT_SOURCE_DIR}/dependencies"
)
target_link_libraries(erim-mms-gui PRIVATE erim_mms_app_common erim_mms_core)
erim_apply_compiler_options(erim-mms-gui)
erim_apply_gui_libs(erim-mms-gui)

set_target_properties(erim-mms-gui PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY                "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_DEBUG          "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE        "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL     "${ERIM_RUNTIME_OUT_DIR}"
)
