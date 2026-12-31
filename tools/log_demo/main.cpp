#include "jmn_application.jmn.h"
#include <dsl/runtime/application.h>
#include <windows.h>

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    using namespace saya::jmn;
    set_application_render({RenderBackend::Software, RenderFallback::None});
    return jmn::dsl_runtime::run_application<JmnApplicationEntry>();
}
