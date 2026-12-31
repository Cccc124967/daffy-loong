include_guard(DIRECTORY)
find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)
get_filename_component(fc_source_root "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
file(GLOB fc_packs CONFIGURE_DEPENDS "${fc_source_root}/locales/*/*.json")
set(fc_generator "${fc_source_root}/tools/compile_locales.py")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${fc_packs} "${fc_generator}")
execute_process(COMMAND "${Python3_EXECUTABLE}" "${fc_generator}"
    "${CMAKE_CURRENT_BINARY_DIR}/locales/fc_locale_catalog.inc" COMMAND_ERROR_IS_FATAL ANY)
include_directories("${CMAKE_CURRENT_BINARY_DIR}/locales")
