erim_configure_driver(${erim_target_name})
add_library(erim::mms_driver ALIAS ${erim_target_name})
target_link_libraries(${erim_target_name} PRIVATE erim_mms_core)
if(EXISTS "${PROJECT_SOURCE_DIR}/../erim-dns/driver/includes/dns_driver.hpp")
    target_include_directories(${erim_target_name} PRIVATE
        "${PROJECT_SOURCE_DIR}/../erim-dns/driver/includes"
    )
endif()
# Optional header-only erim-tls integration (0 link dependency on tls.dll)
if(EXISTS "${CMAKE_CURRENT_LIST_DIR}/../../../../erim-tls/driver/includes/tls_driver.hpp")
    target_include_directories(${erim_target_name} PRIVATE
        "${CMAKE_CURRENT_LIST_DIR}/../../../../erim-tls/driver/includes"
    )
    target_compile_definitions(${erim_target_name} PRIVATE
        ERIM_MMS_HAS_TLS_DRIVER=1
    )
endif()
if(WIN32)
    target_sources(${erim_target_name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/srcs/mms/mms.def")
    target_compile_definitions(${erim_target_name} PRIVATE
        UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS
    )
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(${erim_target_name} PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()
