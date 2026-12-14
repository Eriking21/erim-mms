# ==============================================================================
# Custom CMake Module: Cross-Platform Filtering & OS Libraries (.win. / .unix.)
# ==============================================================================

find_package(Threads REQUIRED)

function(erim_filter_platform_sources sources_var)
    set(filtered "${${sources_var}}")
    if(WIN32)
        list(FILTER filtered EXCLUDE REGEX "\\.unix\\.")
    else()
        list(FILTER filtered EXCLUDE REGEX "\\.win\\.")
    endif()
    set(${sources_var} "${filtered}" PARENT_SCOPE)
endfunction()

function(erim_apply_platform_libs target_name)
    target_link_libraries(${target_name} PUBLIC Threads::Threads)
    if(WIN32)
        target_compile_definitions(${target_name} PUBLIC
            WIN32_LEAN_AND_MEAN
            NOMINMAX
            _WIN32_WINNT=0x0A00
            NTDDI_VERSION=0x0A000005
            _CRT_SECURE_NO_WARNINGS
            _ALLOW_COMPILER_AND_STL_VERSION_MISMATCH
            SECURITY_WIN32
        )
        target_link_libraries(${target_name} PUBLIC
            ws2_32
            secur32
            crypt32
            ncrypt
            bcrypt
        )
    else()
        find_package(OpenSSL QUIET)
        if(OpenSSL_FOUND)
            target_compile_definitions(${target_name} PUBLIC ERIM_HAS_OPENSSL=1)
            target_link_libraries(${target_name} PUBLIC OpenSSL::SSL OpenSSL::Crypto)
        endif()
    endif()
endfunction()

function(erim_apply_gui_libs target_name)
    if(WIN32)
        target_compile_definitions(${target_name} PRIVATE UNICODE _UNICODE)
        target_link_libraries(${target_name} PRIVATE
            user32
            gdi32
            gdiplus
            comctl32
            shell32
            ole32
            uuid
            dwmapi
            uxtheme
        )
        target_link_options(${target_name} PRIVATE
            "-Wl,/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'"
        )
        if(MINGW)
            target_link_options(${target_name} PRIVATE -municode)
        endif()
    endif()
endfunction()
