# Test the real Windows resource + system decoder path without shipping test media.
# FFmpeg is optional and only generates small local fixtures.
find_program(DAFFY_TEST_FFMPEG ffmpeg)
if(NOT DAFFY_TEST_FFMPEG)
    return()
endif()

function(add_daffy_video_test target source directory)
    set(fixtures "${CMAKE_CURRENT_BINARY_DIR}/${directory}")
    file(MAKE_DIRECTORY "${fixtures}/daffy-loong")
    configure_file(assets/daffy_background.rc "${fixtures}/clips.rc" COPYONLY)
    set(clips)
    set(colour_off red)
    set(colour_on blue)
    set(colour_activate lime)
    set(colour_deactivate yellow)
    foreach(state IN LISTS ARGN)
        set(duration 0.4)
        set(marker "")
        if(state STREQUAL "activate" OR state STREQUAL "deactivate")
            set(duration 0.6)
            # A centre mark for the first 0.2 s makes a restarted transition detectable.
            set(marker -vf "drawbox=x=60:y=25:w=40:h=40:color=black:t=fill:enable='lt(n,3)'")
        endif()
        set(clip "${fixtures}/daffy-loong/proxy-${state}.mp4")
        add_custom_command(OUTPUT "${clip}"
            COMMAND "${DAFFY_TEST_FFMPEG}" -nostdin -loglevel error -y -f lavfi
                -i "color=c=${colour_${state}}:s=160x90:r=15:d=${duration}" ${marker}
                -an -c:v libx264 -pix_fmt yuv420p "${clip}"
            VERBATIM)
        list(APPEND clips "${clip}")
        string(TOUPPER "${state}" flag)
        set_property(SOURCE "${fixtures}/clips.rc" APPEND PROPERTY COMPILE_DEFINITIONS DAFFY_CLIP_${flag})
    endforeach()
    add_executable(${target} EXCLUDE_FROM_ALL tests/${source}.cpp src/daffy_background.cpp
        "${fixtures}/clips.rc" ${clips})
    target_include_directories(${target} PRIVATE src "${fixtures}")
    target_compile_definitions(${target} PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(${target} PRIVATE cat_ui)
    set_target_properties(${target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/tests")
    add_test(NAME offline_${target} COMMAND ${target})
    set_tests_properties(offline_${target} PROPERTIES TIMEOUT 25)
endfunction()

add_daffy_video_test(DaffyBackgroundTests daffy_background background-test off on)
add_daffy_video_test(DaffyTransitionTests daffy_transitions transition-test off on activate deactivate)
