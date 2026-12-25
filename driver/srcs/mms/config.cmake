erim_configure_driver(${erim_target_name})
add_library(erim::mms_driver ALIAS ${erim_target_name})
target_link_libraries(${erim_target_name} PRIVATE erim_mms_core)
