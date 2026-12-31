include_guard(GLOBAL)
enable_language(C)
get_filename_component(fc_yaml_root "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
set(fc_libyaml "${fc_yaml_root}/third_party/libyaml")
add_library(fc_yaml_reader STATIC
    "${fc_libyaml}/src/api.c" "${fc_libyaml}/src/parser.c"
    "${fc_libyaml}/src/reader.c" "${fc_libyaml}/src/scanner.c")
target_include_directories(fc_yaml_reader PUBLIC "${fc_libyaml}/include")
target_compile_definitions(fc_yaml_reader PUBLIC YAML_DECLARE_STATIC PRIVATE
    YAML_VERSION_MAJOR=0 YAML_VERSION_MINOR=2 YAML_VERSION_PATCH=5 YAML_VERSION_STRING="0.2.5")
if(MSVC)
    target_compile_definitions(fc_yaml_reader PRIVATE _CRT_SECURE_NO_WARNINGS _CRT_NONSTDC_NO_WARNINGS)
endif()

add_library(fc_yaml_import STATIC "${fc_yaml_root}/src/yaml_import.cpp"
    "${fc_yaml_root}/src/yaml_patch.cpp" "${fc_yaml_root}/src/client_yaml.cpp")
add_library(fc::yaml_import ALIAS fc_yaml_import)
target_include_directories(fc_yaml_import PUBLIC "${fc_yaml_root}/src")
target_link_libraries(fc_yaml_import PRIVATE fc_yaml_reader)
target_compile_features(fc_yaml_import PUBLIC cxx_std_20)
target_compile_definitions(fc_yaml_import PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
if(MSVC)
    target_compile_options(fc_yaml_import PRIVATE /utf-8 /W4)
endif()
