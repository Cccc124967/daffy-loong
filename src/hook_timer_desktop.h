#pragma once
#include "home_model.h"
#include "title_feedback.h"

namespace fc {
// Called from the native UI timer even when JMN is not presenting frames.
// True requests a normal exit through the same path as the tray menu.
bool poll_hook_timer(const std::function<Home()>& read, const std::function<void(Home)>& publish,
                     const TitleFeedback& feedback);
}
