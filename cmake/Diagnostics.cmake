# Separate OS process. No UI, subscriptions, or controller credentials.
add_executable(daffy-probe src/diagnostic_child.cpp)
target_compile_features(daffy-probe PRIVATE cxx_std_20)
target_include_directories(daffy-probe PRIVATE src core/src core/include)
if(APPLE)
    set(diag_host daffy-loong)
    target_link_libraries(daffy-probe PRIVATE curl "-framework CoreFoundation" "-framework CFNetwork")
    # Keep the helper with the desktop executable after the bundle is moved.
    set_property(TARGET daffy-loong APPEND PROPERTY LINK_DEPENDS "$<TARGET_FILE:daffy-probe>")
    add_custom_command(TARGET daffy-loong POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:daffy-probe>" "$<TARGET_FILE_DIR:daffy-loong>/daffy-probe"
        COMMAND /usr/bin/codesign --force --sign - --timestamp=none "$<TARGET_FILE_DIR:daffy-loong>/daffy-probe"
        VERBATIM)
else()
    set(diag_host FuckingClash)
    target_compile_definitions(daffy-probe PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_compile_options(daffy-probe PRIVATE /utf-8 /W4)
    target_link_libraries(daffy-probe PRIVATE winhttp iphlpapi ws2_32)
endif()
add_dependencies(${diag_host} daffy-probe)
target_sources(${diag_host} PRIVATE src/diagnostics.cpp src/diagnostic_evidence.cpp src/diagnostic_process.cpp)

add_proxy_tool_test(TraceCoreTests ../core/tests/trace_core)
add_proxy_tool_test(DiagnosticEvidenceTests diagnostic_evidence)
target_sources(DiagnosticEvidenceTests PRIVATE src/diagnostic_evidence.cpp src/ip_report.cpp)
