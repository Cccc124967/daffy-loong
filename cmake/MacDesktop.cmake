# Build the shared desktop application by default. The isolated loopback lab
# remains available as a separate build configuration.
set(JMN_SDK_ROOT "$ENV{JMN_SDK_ROOT}" CACHE PATH "JMN Public SDK for macOS")
if(NOT EXISTS "${JMN_SDK_ROOT}/cmake/JmnSDK.cmake")
    message(FATAL_ERROR "Set JMN_SDK_ROOT to the macOS JMN Public SDK directory")
endif()
find_package(Threads REQUIRED)
find_package(OpenSSL 3 REQUIRED)
include("${JMN_SDK_ROOT}/cmake/JmnSDK.cmake")
include(cmake/Locales.cmake)
include(cmake/YamlImport.cmake)
add_subdirectory(core)
enable_testing()
add_executable(HookTimerTests tests/hook_timer.cpp src/hook_timer.cpp)
target_include_directories(HookTimerTests PRIVATE src)
target_compile_features(HookTimerTests PRIVATE cxx_std_20)
add_test(NAME offline_hook_timer COMMAND HookTimerTests)

add_executable(HookSettingsTests tests/hook_settings.cpp src/hook_settings.cpp
    src/desktop_hooks_mac.mm src/mac_protection.cpp)
target_include_directories(HookSettingsTests PRIVATE src)
target_compile_features(HookSettingsTests PRIVATE cxx_std_20)
target_compile_definitions(HookSettingsTests PRIVATE FC_MAC_DEVELOPMENT_KEYFILE=1)
target_compile_options(HookSettingsTests PRIVATE "$<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>")
target_link_libraries(HookSettingsTests PRIVATE "-framework CoreFoundation" "-framework Foundation"
    "-framework Security" "-framework AppKit" "-framework Network" "-framework UniformTypeIdentifiers")
add_test(NAME offline_hook_settings COMMAND HookSettingsTests)

option(DAFFY_MAC_LAB "Build the dedicated loopback test panel instead of the desktop" OFF)
option(DAFFY_WSM_GUEST "Exclude the WSM guest management subnet from TUN" OFF)
if(DAFFY_WSM_GUEST)
    target_compile_definitions(fc_core PRIVATE DAFFY_WSM_GUEST=1)
endif()
option(DAFFY_MAC_ACCEPTANCE "Build the opt-in native desktop acceptance driver" OFF)
option(FC_MAC_DEVELOPMENT_KEYFILE "Use a local private key for development signing" OFF)
if(DAFFY_MAC_LAB)
add_library(daffy_mac_runtime STATIC src/home_runtime.cpp src/mac_session.cpp)
target_link_libraries(daffy_mac_runtime PUBLIC fc::core fc::yaml_import PRIVATE fc_yaml_reader saya::json_raw)
target_compile_features(daffy_mac_runtime PUBLIC cxx_std_20)
target_compile_options(daffy_mac_runtime PRIVATE -Wall -Wextra)

jmn_add_application(daffy-loong ui/mac_main.jmn)
set_source_files_properties("${JMN_SDK_ROOT}/share/jmn/ui_application_main.cpp" PROPERTIES HEADER_FILE_ONLY TRUE)
set_property(SOURCE src/mac_main.cpp APPEND PROPERTY OBJECT_DEPENDS
    "${CMAKE_CURRENT_BINARY_DIR}/jmn-generated/daffy-loong/jmn_application.jmn.h")
target_sources(daffy-loong PRIVATE src/mac_main.cpp src/mac_window.mm src/artwork.cpp src/proxy_sky.cpp)
target_include_directories(daffy-loong PRIVATE src assets)
target_link_libraries(daffy-loong PRIVATE daffy_mac_runtime "-framework CoreFoundation"
    "-framework CoreGraphics" "-framework ImageIO")
set_target_properties(daffy-loong PROPERTIES
    MACOSX_BUNDLE_GUI_IDENTIFIER "org.daffy-loong.desktop"
    MACOSX_BUNDLE_BUNDLE_VERSION "${PROJECT_VERSION}"
    MACOSX_BUNDLE_SHORT_VERSION_STRING "${PROJECT_VERSION}")
else()
    add_executable(daffy-core-guard src/mac_core_guard.cpp)
    add_executable(MacReadCommandTests EXCLUDE_FROM_ALL tests/mac_read_command.cpp)
    target_include_directories(MacReadCommandTests PRIVATE src)
    target_compile_features(MacReadCommandTests PRIVATE cxx_std_20)
    add_test(NAME offline_MacReadCommandTests COMMAND MacReadCommandTests)
    set_tests_properties(offline_MacReadCommandTests PROPERTIES TIMEOUT 15)
    include(cmake/ProfileWatch.cmake)
    include(cmake/ProfileSyncTest.cmake)
    include(cmake/ProxyTools.cmake)
    target_compile_features(daffy-core-guard PRIVATE cxx_std_20)
    jmn_add_application(daffy-loong ui/main.jmn)
    add_dependencies(daffy-loong daffy-core-guard)
    include(cmake/Diagnostics.cmake)
    target_link_libraries(daffy-loong PRIVATE fc_profile_watch)
    set_source_files_properties("${JMN_SDK_ROOT}/share/jmn/ui_application_main.cpp" PROPERTIES HEADER_FILE_ONLY TRUE)
    set_property(SOURCE src/main.cpp APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_BINARY_DIR}/jmn-generated/daffy-loong/jmn_application.jmn.h")
    target_sources(daffy-loong PRIVATE
        src/main.cpp src/mac_window.mm src/desktop_core.cpp src/home_model.cpp src/home_proxy.cpp src/home_runtime.cpp
        src/desktop_mac.cpp src/mac_platform.mm src/route_nodes.cpp src/catalog_seed.cpp src/proxy_measure.cpp
        src/preferences.cpp src/tray_mac.mm src/autostart_mac.mm src/artwork.cpp src/proxy_sky.cpp src/daffy_background.cpp
        src/relaunch.cpp src/runtime_reload.cpp src/shortcut_settings.cpp src/desktop_hooks.cpp src/desktop_hooks_mac.mm
        src/log_settings.cpp src/hook_settings.cpp src/hook_timer.cpp src/hook_timer_desktop.cpp src/network_settings.cpp src/hotspot_settings.cpp
        src/system_proxy.cpp src/system_proxy_mac.mm src/system_info_mac.mm src/lan_notices.cpp src/lan_table.cpp src/lan_table_mac.cpp
        src/feed_store.cpp src/feeds.cpp src/feeds_mac.mm src/feed_fetch.cpp src/feed_fetch_mac.cpp
        src/feed_parse.cpp src/node_credentials.cpp src/mac_protection.cpp
        src/ip_report.cpp src/ip_key.cpp src/ip_mac.cpp src/speed.cpp src/speed_mac.cpp
        src/traffic.cpp src/traffic_live.cpp src/mihomo_profile.cpp src/yaml_documents.cpp src/profile_sync.cpp)
    set_source_files_properties(src/preferences.cpp src/log_settings.cpp PROPERTIES LANGUAGE OBJCXX)
    add_executable(HomeRuntimeTests EXCLUDE_FROM_ALL tests/home_runtime.cpp src/home_runtime.cpp src/mihomo_profile.cpp src/protected_yaml.cpp)
    target_include_directories(HomeRuntimeTests PRIVATE src)
    target_compile_features(HomeRuntimeTests PRIVATE cxx_std_20)
    target_link_libraries(HomeRuntimeTests PRIVATE fc_yaml_reader fc::yaml_import fc::strict "$<COMPILE_ONLY:fc::core>" "-framework CoreFoundation")
    add_test(NAME offline_HomeRuntimeTests COMMAND HomeRuntimeTests)
    add_executable(IpSessionTests EXCLUDE_FROM_ALL tests/ip_session.cpp src/ip_report.cpp src/ip_key.cpp
        src/home_model.cpp src/feed_store.cpp src/node_credentials.cpp tests/catalog_seed.cpp src/mac_protection.cpp)
    target_include_directories(IpSessionTests PRIVATE src)
    target_compile_features(IpSessionTests PRIVATE cxx_std_20)
    target_compile_definitions(IpSessionTests PRIVATE FC_MAC_DEVELOPMENT_KEYFILE=1)
    target_link_libraries(IpSessionTests PRIVATE saya::json_raw "-framework CoreFoundation" "-framework Security")
    add_test(NAME offline_IpSessionTests COMMAND IpSessionTests)
    add_executable(RuntimeReloadTests EXCLUDE_FROM_ALL tests/runtime_reload.cpp src/runtime_reload.cpp
        src/preferences.cpp src/log_settings.cpp src/shortcut_settings.cpp src/home_model.cpp
        src/catalog_seed.cpp src/feed_store.cpp src/node_credentials.cpp src/mac_protection.cpp)
    target_include_directories(RuntimeReloadTests PRIVATE src)
    target_compile_features(RuntimeReloadTests PRIVATE cxx_std_20)
    target_compile_definitions(RuntimeReloadTests PRIVATE FC_MAC_DEVELOPMENT_KEYFILE=1)
    target_compile_options(RuntimeReloadTests PRIVATE "$<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>")
    target_link_libraries(RuntimeReloadTests PRIVATE "$<COMPILE_ONLY:cat_ui>" "-framework CoreFoundation"
        "-framework Foundation" "-framework AppKit" "-framework Security")
    add_test(NAME offline_RuntimeReloadTests COMMAND RuntimeReloadTests)
    if(DAFFY_WSM_GUEST)
        target_compile_definitions(daffy-loong PRIVATE DAFFY_WSM_GUEST=1)
    endif()
    target_compile_options(daffy-loong PRIVATE "$<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>")
    target_compile_definitions(daffy-loong PRIVATE FC_APP_VERSION="${PROJECT_VERSION}"
        $<$<BOOL:${FC_MAC_DEVELOPMENT_KEYFILE}>:FC_MAC_DEVELOPMENT_KEYFILE=1>)
    target_include_directories(daffy-loong PRIVATE src assets core/src strict/include)
    target_link_libraries(daffy-loong PRIVATE fc::core fc::yaml_import fc_yaml_reader fc_network_preview
        fc_hotspot_preview saya::json_raw "-framework CoreFoundation" "-framework CoreGraphics"
        "-framework ImageIO" "-framework Security" "-framework SystemConfiguration" "-framework Carbon"
        "-framework QuartzCore" "-framework AppKit" "-framework Foundation" "-framework ServiceManagement" "-framework Network" "-framework CFNetwork" "-framework UniformTypeIdentifiers" curl)
    if(DAFFY_MAC_ACCEPTANCE)
        target_sources(daffy-loong PRIVATE tests/mac_acceptance.mm)
        target_compile_definitions(daffy-loong PRIVATE DAFFY_MAC_ACCEPTANCE=1)
    endif()
    set_target_properties(daffy-loong PROPERTIES
        MACOSX_BUNDLE_GUI_IDENTIFIER "org.daffy-loong.desktop"
        MACOSX_BUNDLE_BUNDLE_VERSION "${PROJECT_VERSION}"
        MACOSX_BUNDLE_SHORT_VERSION_STRING "${PROJECT_VERSION}")
endif()
file(GLOB_RECURSE artwork CONFIGURE_DEPENDS RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}" "assets/*.png" "assets/licenses/*" "assets/flag-icons.LICENSE.txt" "core/third_party/zlib/LICENSE" "third_party/libyaml/License")
if(NOT DAFFY_MAC_LAB)
    file(GLOB clips CONFIGURE_DEPENDS RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}"
        "assets/daffy-loong/proxy-off.mp4" "assets/daffy-loong/proxy-on.mp4"
        "assets/daffy-loong/proxy-activate.mp4" "assets/daffy-loong/proxy-deactivate.mp4")
    list(APPEND artwork ${clips})
endif()
foreach(resource IN LISTS artwork)
    get_filename_component(folder "${resource}" DIRECTORY)
    set_source_files_properties("${resource}" PROPERTIES MACOSX_PACKAGE_LOCATION "Resources/${folder}")
endforeach()
target_sources(daffy-loong PRIVATE ${artwork})

# The WSM developer bundle includes a separately signed probe. Seal the
# container after the probe copy, including on incremental rebuilds.
if(DAFFY_WSM_GUEST AND NOT DAFFY_MAC_LAB)
    add_custom_command(TARGET daffy-loong POST_BUILD
        COMMAND /usr/bin/codesign --force --sign - --timestamp=none "$<TARGET_BUNDLE_DIR:daffy-loong>"
        COMMAND /usr/bin/codesign --verify --deep --strict "$<TARGET_BUNDLE_DIR:daffy-loong>"
        VERBATIM)
endif()

if(DAFFY_MAC_LAB)
foreach(test IN ITEMS yaml_import config_demo proxy_sky)
    add_executable(test_${test} tests/${test}.cpp)
    target_link_libraries(test_${test} PRIVATE daffy_mac_runtime)
    add_test(NAME offline_${test} COMMAND test_${test})
endforeach()
add_test(NAME offline_mac_route COMMAND daffy-loong --route 18415 18416)
set_tests_properties(offline_mac_route PROPERTIES PASS_REGULAR_EXPRESSION "dialer-proxy")

endif()
