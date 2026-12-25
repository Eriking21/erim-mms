if(NOT TARGET erim_mms_core)
    set(ERIM_MMS_CORE_SRCS
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/ber.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/mms_pdu.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/vmd_ast.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/mms_transport.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/mms_client.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/mms_gallery.cpp"
    )
    if(WIN32)
        list(APPEND ERIM_MMS_CORE_SRCS
            "${CMAKE_CURRENT_SOURCE_DIR}/srcs/net_socket.win.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/srcs/tls_transport.win.cpp"
        )
    else()
        list(APPEND ERIM_MMS_CORE_SRCS
            "${CMAKE_CURRENT_SOURCE_DIR}/srcs/net_socket.unix.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/srcs/tls_transport.unix.cpp"
        )
    endif()

    add_library(erim_mms_core STATIC ${ERIM_MMS_CORE_SRCS})
    add_library(erim::mms_core ALIAS erim_mms_core)
    target_include_directories(erim_mms_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/includes")
    target_link_libraries(erim_mms_core PUBLIC erim::snapshot erim::tickets erim::primitives)
    target_compile_features(erim_mms_core PUBLIC cxx_std_23)

    if(WIN32)
        target_compile_definitions(erim_mms_core PUBLIC
            WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00 SECURITY_WIN32
        )
        target_link_libraries(erim_mms_core PUBLIC
            ws2_32 secur32 crypt32 ncrypt bcrypt
        )
    else()
        find_package(OpenSSL QUIET)
        if(OpenSSL_FOUND)
            target_compile_definitions(erim_mms_core PUBLIC ERIM_HAS_OPENSSL=1)
            target_link_libraries(erim_mms_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)
        endif()
    endif()

    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(erim_mms_core PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endif()

if(NOT TARGET erim_mms_driver)
    add_library(erim_mms_driver SHARED "${CMAKE_CURRENT_SOURCE_DIR}/srcs/shared.cpp")
    add_library(erim::mms_driver ALIAS erim_mms_driver)
    target_include_directories(erim_mms_driver PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/includes")
    target_link_libraries(erim_mms_driver PRIVATE
        erim_mms_core
        erim::snapshot
        erim::tickets
        erim::primitives
    )
    target_compile_features(erim_mms_driver PRIVATE cxx_std_23)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(erim_mms_driver PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    set_target_properties(erim_mms_driver PROPERTIES
        OUTPUT_NAME "mms"
        PREFIX ""
    )
    if(DEFINED ERIM_RUNTIME_OUT_DIR AND NOT "${ERIM_RUNTIME_OUT_DIR}" STREQUAL "")
        set_target_properties(erim_mms_driver PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY                "${ERIM_RUNTIME_OUT_DIR}/drivers"
            RUNTIME_OUTPUT_DIRECTORY_DEBUG          "${ERIM_RUNTIME_OUT_DIR}/drivers"
            RUNTIME_OUTPUT_DIRECTORY_RELEASE        "${ERIM_RUNTIME_OUT_DIR}/drivers"
            RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}/drivers"
            RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL     "${ERIM_RUNTIME_OUT_DIR}/drivers"
            LIBRARY_OUTPUT_DIRECTORY                "${ERIM_RUNTIME_OUT_DIR}/drivers"
            LIBRARY_OUTPUT_DIRECTORY_DEBUG          "${ERIM_RUNTIME_OUT_DIR}/drivers"
            LIBRARY_OUTPUT_DIRECTORY_RELEASE        "${ERIM_RUNTIME_OUT_DIR}/drivers"
            LIBRARY_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}/drivers"
            LIBRARY_OUTPUT_DIRECTORY_MINSIZEREL     "${ERIM_RUNTIME_OUT_DIR}/drivers"
        )
    endif()
endif()
