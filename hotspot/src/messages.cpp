#include <fc/hotspot.h>

namespace fc::hotspot {

const char* describe(Error code) noexcept {
    switch (code) {
    case Error::none: return "完成";
    case Error::invalid_input: return "请检查 TUN 标识、热点名称、密码和频段";
    case Error::busy: return "热点正在使用或处理其他操作";
    case Error::access_denied: return "系统权限或管理策略不允许共享";
    case Error::unavailable: return "当前连接无法共享或能力未知";
    case Error::no_profile: return "没有找到指定网卡的活动 Windows 连接配置";
    case Error::unsupported: return "设备或系统不支持所选热点设置";
    case Error::radio_failed: return "无法读取 Windows 热点状态";
    case Error::configure_failed: return "无法安全应用或确认热点设置";
    case Error::start_failed: return "Windows 未能启动热点";
    case Error::stop_failed: return "Windows 未确认热点已关闭";
    case Error::timeout: return "等待系统操作超时，需核对清理状态";
    case Error::sharing_query: return "无法完整读取 Internet 连接共享状态";
    case Error::adapter_query: return "无法读取网络接口";
    case Error::tun_missing: return "指定的虚拟隧道接口不可用";
    case Error::tun_untrusted: return "当前内核未确认该 TUN 属于本次会话";
    case Error::hotspot_busy: return "系统热点已在使用或正在切换";
    case Error::sharing_busy: return "Windows 已有网络共享，未强制接管";
    case Error::unstable: return "网络接口正在变化，请稍后重试";
    case Error::topology_mismatch: return "热点的上下游与预期不符";
    case Error::lost_uplink: return "已失去原有的 TUN 上行";
    case Error::ownership_lost: return "热点归属已改变，未强制操作，请检查系统热点";
    case Error::restore_conflict: return "热点设置已被外部更改，未覆盖新设置";
    case Error::not_running: return "热点当前未运行";
    case Error::cancelled: return "已取消启动";
    case Error::internal: return "热点后台操作异常";
    case Error::forwarding_denied: return "严格网络锁未允许热点转发";
    }
    return "未知热点错误";
}

} // namespace fc::hotspot
