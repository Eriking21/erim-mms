add_library(erim::mms_core ALIAS ${erim_target_name})
target_include_directories(${erim_target_name} PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/includes")
target_link_libraries(${erim_target_name} PUBLIC
    erim::snapshots_headers
    erim::pools_headers
    erim::primitives
)
target_compile_features(${erim_target_name} PUBLIC cxx_std_23)

if(WIN32)
    target_compile_definitions(${erim_target_name} PUBLIC
        WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00 SECURITY_WIN32 _CRT_SECURE_NO_WARNINGS
    )
    target_link_libraries(${erim_target_name} PUBLIC
        ws2_32 secur32 crypt32 ncrypt bcrypt
    )
else()
    find_package(OpenSSL QUIET)
    if(OpenSSL_FOUND)
        target_compile_definitions(${erim_target_name} PUBLIC ERIM_HAS_OPENSSL=1)
        target_link_libraries(${erim_target_name} PUBLIC OpenSSL::SSL OpenSSL::Crypto)
    endif()
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(${erim_target_name} PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()
