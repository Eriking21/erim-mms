if(NOT COMMAND erim_set_build_targets)
    include("${CMAKE_CURRENT_SOURCE_DIR}/../../erim-cmake-configs/build_targets.cmake")
endif()
erim_set_build_targets("srcs" "erim-mms-gui")
