erim_configure_driver(${erim_target_name})
add_library(erim::mms_driver ALIAS ${erim_target_name})
target_link_libraries(${erim_target_name} PRIVATE erim_mms_core)
if(WIN32)
    target_sources(${erim_target_name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/srcs/mms/mms.def")
    target_compile_definitions(${erim_target_name} PRIVATE
        UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS
    )
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(${erim_target_name} PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()
