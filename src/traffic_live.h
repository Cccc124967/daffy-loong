#pragma once
#include "traffic_meter.h"
namespace fc {
// UI-owned copy, published once per dashboard tick. Generated images
// capture their own copy to avoid sampling live state during rasterisation.
struct TrafficFrame {
    StreamMeter stream;
    MemoryReading memory;
    bool core = false;
};
const TrafficFrame& traffic_frame();
}
