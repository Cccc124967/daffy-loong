#include "jmn_application.jmn.h"
#include "mac_session.h"
#include <dsl/runtime/application.h>
#include <string_view>

int main(int argc, char** argv) {
    if (argc == 4 && std::string_view(argv[1]) == "--route")
        return fc::mac::emit_route(argv[2], argv[3]);
    if (argc == 2 && std::string_view(argv[1]) == "--check")
        return fc::mac::check_session() ? 0 : 1;
    return ::jmn::dsl_runtime::run_application<JmnApplicationEntry>();
}
