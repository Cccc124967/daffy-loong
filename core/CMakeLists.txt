cmake_minimum_required(VERSION 3.28)
project(FuckingClashCore LANGUAGES CXX)

function(core_target target)
    target_compile_features(${target} PUBLIC cxx_std_20)
    if(NOT PROJECT_IS_TOP_LEVEL)
        set_property(TARGET ${target} PROPERTY EXCLUDE_FROM_ALL TRUE)
    endif()
    if(MSVC)
        target_compile_options(${target} PRIVATE /utf-8 /permissive- /W4 /bigobj)
        target_compile_definitions(${target} PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endfunction()

find_package(Threads REQUIRED)

# The SDK ships the C library separately. A standalone build can use a system yyjson.
if(TARGET saya::json_raw)
    set(core_json saya::json_raw)
else()
    include(../cmake/JmnSdkRoot.cmake)
    find_path(YYJSON_INCLUDE_DIR yyjson.h HINTS "${JMN_SDK_ROOT}"
        PATH_SUFFIXES include/kit/saya_json/third_party/yyjson/src include REQUIRED)
    find_library(YYJSON_LIBRARY NAMES yyjson saya_json_raw HINTS "${JMN_SDK_ROOT}" PATH_SUFFIXES lib REQUIRED)
    add_library(fc_core_json UNKNOWN IMPORTED)
    set_target_properties(fc_core_json PROPERTIES IMPORTED_LOCATION "${YYJSON_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${YYJSON_INCLUDE_DIR}")
    set(core_json fc_core_json)
    # Match the prebuilt SDK's /MD in standalone MSVC builds, including Debug.
    if(MSVC AND PROJECT_IS_TOP_LEVEL AND YYJSON_LIBRARY MATCHES "saya_json_raw" AND
       NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY)
        set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreadedDLL)
    endif()
endif()

if(NOT TARGET fc_strict)
    add_subdirectory(../strict strict)
endif()

# Pure analysis can also be used with fabricated observations in a UI preview.
add_library(fc_core_conflicts STATIC src/conflicts.cpp src/conflict_proxy.cpp)
add_library(fc::core_conflicts ALIAS fc_core_conflicts)
core_target(fc_core_conflicts)
target_include_directories(fc_core_conflicts PUBLIC include)
if(WIN32)
    target_link_libraries(fc_core_conflicts PRIVATE ws2_32)
endif()

add_library(fc_core STATIC src/manager.cpp src/host.cpp)
add_library(fc::core ALIAS fc_core)
core_target(fc_core)
target_include_directories(fc_core PUBLIC include)
target_link_libraries(fc_core PUBLIC fc_network_control fc_strict_profile fc_core_conflicts PRIVATE Threads::Threads ${core_json})

if(WIN32)
    # Only zlib's public headers are needed alongside the SDK's static C library.
    if(TARGET saya_net_zlib)
        set(core_zlib saya_net_zlib)
    else()
        find_library(FC_SDK_ZLIB NAMES saya_net_zlib HINTS "${JMN_SDK_ROOT}" PATH_SUFFIXES lib)
        if(FC_SDK_ZLIB)
            set(core_zlib "${FC_SDK_ZLIB}")
        else()
            find_package(ZLIB REQUIRED)
            set(core_zlib ZLIB::ZLIB)
        endif()
    endif()
    add_library(fc_core_update STATIC src/updater.cpp src/update_release.cpp src/update_archive.cpp
        src/update_hash.cpp src/update_store.cpp)
    add_library(fc::core_update ALIAS fc_core_update)
    core_target(fc_core_update)
    target_include_directories(fc_core_update PUBLIC include PRIVATE ../strict/include)
    if(NOT core_zlib STREQUAL "ZLIB::ZLIB")
        target_include_directories(fc_core_update SYSTEM PRIVATE third_party/zlib)
    endif()
    target_link_libraries(fc_core_update PRIVATE Threads::Threads ${core_json} ${core_zlib} bcrypt)

    # Download transport lives exclusively in this opt-in production target.
    add_library(fc_core_download STATIC src/windows_download.cpp)
    add_library(fc::core_download ALIAS fc_core_download)
    core_target(fc_core_download)
    target_link_libraries(fc_core_download PUBLIC fc_core_update PRIVATE winhttp)

    add_library(fc_core_windows STATIC src/windows_process.cpp src/windows_platform.cpp src/windows_host.cpp
        src/windows_conflicts.cpp src/windows_conflict_routes.cpp)
    add_library(fc::core_windows ALIAS fc_core_windows)
    core_target(fc_core_windows)
    target_link_libraries(fc_core_windows PUBLIC fc_core fc_core_download PRIVATE fc_strict_windows fc_hotspot_windows
        ws2_32 iphlpapi winhttp bcrypt ole32)
    # Compile/link check only. Never registered with CTest.
    add_executable(core_windows_link tests/windows_link.cpp)
    core_target(core_windows_link)
    target_link_libraries(core_windows_link PRIVATE fc_core_windows)
endif()

if(PROJECT_IS_TOP_LEVEL)
    enable_testing()
    set(core_tests http manager routes conflicts conflict_proxy conflict_routes)
    if(WIN32)
        list(APPEND core_tests update_archive update_url update_store updater)
    endif()
    foreach(name IN LISTS core_tests)
        add_executable(core_${name}_tests tests/${name}.cpp)
        core_target(core_${name}_tests)
        target_include_directories(core_${name}_tests PRIVATE include src ../strict/include)
        add_test(NAME offline_core_${name} COMMAND core_${name}_tests)
        set_tests_properties(offline_core_${name} PROPERTIES TIMEOUT 30)
    endforeach()
    target_link_libraries(core_manager_tests PRIVATE fc_core fc_hotspot_preview)
    target_link_libraries(core_http_tests PRIVATE ${core_json})
    target_link_libraries(core_conflicts_tests PRIVATE fc_core_conflicts)
    target_link_libraries(core_conflict_proxy_tests PRIVATE fc_core_conflicts)
    if(WIN32)
        target_link_libraries(core_update_archive_tests PRIVATE fc_core_update)
        target_link_libraries(core_update_store_tests PRIVATE fc_core_update)
        target_link_libraries(core_updater_tests PRIVATE fc_core_update)
    endif()
endif()

if(PROJECT_IS_TOP_LEVEL AND WIN32)
    # Compile the fixture's absolute path and post-link hash into the test.
    # Never search PATH, accept a runtime override, or load a managed core.
    set(precheck_dir "${CMAKE_CURRENT_BINARY_DIR}/precheck/$<CONFIG>")
    set(pin_header "${precheck_dir}/validation_pin.h")
    add_executable(core_validation_fixture tests/validation_fixture.cpp)
    core_target(core_validation_fixture)
    set_target_properties(core_validation_fixture PROPERTIES
        OUTPUT_NAME "mihomo-fc-validation-fixture" RUNTIME_OUTPUT_DIRECTORY "${precheck_dir}")
    if(MINGW)
        target_link_options(core_validation_fixture PRIVATE -municode)
    endif()
    add_custom_command(TARGET core_validation_fixture POST_BUILD
        COMMAND "${CMAKE_COMMAND}" "-DFIXTURE=$<TARGET_FILE:core_validation_fixture>"
            "-DOUTPUT=${pin_header}" -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/validation_pin.cmake"
        BYPRODUCTS "${pin_header}" VERBATIM)

    add_executable(core_precheck_tests tests/precheck.cpp src/windows_process.cpp src/update_hash.cpp)
    core_target(core_precheck_tests)
    add_dependencies(core_precheck_tests core_validation_fixture)
    target_include_directories(core_precheck_tests PRIVATE include src ../strict/include "${precheck_dir}")
    target_link_libraries(core_precheck_tests PRIVATE bcrypt psapi)
    add_test(NAME offline_core_precheck COMMAND core_precheck_tests)
    set_tests_properties(offline_core_precheck PROPERTIES TIMEOUT 30
        ENVIRONMENT "CLASH_FIXTURE_SENTINEL=must-not-be-inherited")
endif()
