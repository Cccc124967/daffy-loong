#include "system_proxy.h"
#include "desktop_core.h"
#include "mac_storage.h"
#include <fc/health_timing.h>

#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <arpa/inet.h>
#include "mac_listener.h"
#include <fcntl.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <utility>

namespace fc {
namespace {
using namespace proxy_detail;
constexpr size_t max_record = 32768;
constexpr auto apply_arg = "--fc-mac-proxy-apply";
constexpr auto revert_arg = "--fc-mac-proxy-restore";
constexpr auto guard_arg = "--fc-restore-mac";

// Only these fields are managed. Bypass lists, PAC URLs, usernames and all
// other settings stay in SystemConfiguration, never in the recovery journal.
NSArray<NSArray<NSString*>*>* groups() {
    return @[@[@"HTTPEnable", @"HTTPProxy", @"HTTPPort"],
             @[@"HTTPSEnable", @"HTTPSProxy", @"HTTPSPort"],
             @[@"SOCKSEnable", @"SOCKSProxy", @"SOCKSPort"],
             @[@"ProxyAutoConfigEnable"], @[@"ProxyAutoDiscoveryEnable"]];
}
NSDictionary* managed(NSDictionary* full) {
    NSMutableDictionary* result = [NSMutableDictionary dictionary];
    for (NSArray* group in groups())
        for (NSString* key in group) if (full[key]) result[key] = full[key];
    return result;
}
NSDictionary* installed(uint16_t port) {
    NSMutableDictionary* result = [NSMutableDictionary dictionary];
    for (NSArray* group in groups()) {
        if (group.count == 3) {
            result[group[0]] = @1;
            result[group[1]] = @"127.0.0.1";
            result[group[2]] = @(port);
        } else result[group[0]] = @0;
    }
    return result;
}

NSData* encode(NSDictionary* map) {
    return [NSPropertyListSerialization dataWithPropertyList:map format:NSPropertyListBinaryFormat_v1_0
                                                    options:0 error:nullptr];
}
NSDictionary* decode(NSData* bytes) {
    if (!bytes.length || bytes.length > max_record) return nil;
    id map = [NSPropertyListSerialization propertyListWithData:bytes options:NSPropertyListImmutable
                                                       format:nullptr error:nullptr];
    return [map isKindOfClass:NSDictionary.class] ? map : nil;
}
NSDictionary* unpack(const Settings& s) {
    return decode([NSData dataWithBytes:s.properties.data() length:s.properties.size()]);
}
Settings snapshot(NSString* service, NSDictionary* selected) {
    NSData* bytes = encode(selected);
    return {service.UTF8String, std::string(static_cast<const char*>(bytes.bytes), bytes.length)};
}
bool validService(NSString* service) {
    return [service isKindOfClass:NSString.class] && [[NSUUID alloc] initWithUUIDString:service] != nil;
}
bool eligible(NSDictionary* map) {
    if (!map || ![managed(map) isEqualToDictionary:map]) return false;
    for (NSArray* group in groups()) {
        id enabled = map[group[0]];
        if (enabled && (![enabled isKindOfClass:NSNumber.class] ||
                        (![enabled isEqual:@0] && ![enabled isEqual:@1]))) return false;
        if (group.count == 1) continue;
        if ([enabled boolValue]) return false;
        id host = map[group[1]], port = map[group[2]];
        if (host && ![host isKindOfClass:NSString.class]) return false;
        if (port && (![port isKindOfClass:NSNumber.class] || [port doubleValue] < 0 ||
                     [port doubleValue] > 65535)) return false;
    }
    return true;
}
NSData* journalData(const Record& r) {
    NSString* service = [NSString stringWithUTF8String:r.before.service.c_str()];
    NSDictionary* before = unpack(r.before);
    if (!r.port || !validService(service) || !eligible(before)) return nil;
    return encode(@{@"version":@1, @"service":service, @"port":@(r.port), @"before":before});
}
std::optional<Record> journalRecord(NSData* data) {
    NSDictionary* map = decode(data);
    NSString* service = map[@"service"];
    NSNumber* port = map[@"port"];
    NSDictionary* before = map[@"before"];
    if (![map[@"version"] isEqual:@1] || !validService(service) ||
        ![port isKindOfClass:NSNumber.class] || !port.unsignedShortValue ||
        port.doubleValue != port.unsignedShortValue || ![before isKindOfClass:NSDictionary.class] ||
        !eligible(before)) return {};
    return Record{snapshot(service, before), port.unsignedShortValue};
}

NSString* primaryService() {
    auto store = SCDynamicStoreCreate(nullptr, CFSTR("daffy-loong"), nullptr, nullptr);
    if (!store) return nil;
    NSString* service = nil;
    for (NSString* key in @[@"State:/Network/Global/IPv4", @"State:/Network/Global/IPv6"]) {
        NSDictionary* state = CFBridgingRelease(SCDynamicStoreCopyValue(store, (__bridge CFStringRef)key));
        if ([state isKindOfClass:NSDictionary.class] && validService(state[@"PrimaryService"])) {
            service = state[@"PrimaryService"];
            break;
        }
    }
    CFRelease(store);
    return service;
}

// Read the configured service rather than the flattened effective dictionary.
// The UUID also pins rollback to the original service after a network switch.
struct Preferences {
    SCPreferencesRef ref = SCPreferencesCreate(nullptr, CFSTR("daffy-loong"), nullptr);
    bool locked = false;
    ~Preferences() {
        if (locked) SCPreferencesUnlock(ref);
        if (ref) CFRelease(ref);
    }
    bool lock() {
        if (!ref || !SCPreferencesLock(ref, false)) return false;
        locked = true;
        SCPreferencesSynchronize(ref);
        return true;
    }
    SCNetworkProtocolRef protocol(NSString* service) const {
        if (!ref || !validService(service)) return nullptr;
        auto network = SCNetworkServiceCopy(ref, (__bridge CFStringRef)service);
        if (!network) return nullptr;
        auto proto = SCNetworkServiceCopyProtocol(network, kSCNetworkProtocolTypeProxies);
        CFRelease(network);
        return proto;
    }
    NSDictionary* read(NSString* service, bool allowDisabled = false) const {
        auto proto = protocol(service);
        if (!proto) return nil;
        NSDictionary* value = (__bridge NSDictionary*)SCNetworkProtocolGetConfiguration(proto);
        NSDictionary* result = (allowDisabled || SCNetworkProtocolGetEnabled(proto)) ? (value ?: @{}) : nil;
        CFRelease(proto);
        return result;
    }
    bool write(NSString* service, NSDictionary* value) {
        auto proto = protocol(service);
        if (!proto) return false;
        const bool ok = SCNetworkProtocolSetConfiguration(proto, (__bridge CFDictionaryRef)value) &&
                        SCPreferencesCommitChanges(ref) && SCPreferencesApplyChanges(ref);
        CFRelease(proto);
        return ok;
    }
};

bool equals(id a, id b) { return a == b || [a isEqual:b]; }
// Groups are independent. If another client changed HTTP, leave that entire
// triple alone and restore any HTTPS/SOCKS endpoints that still belong to us.
NSDictionary* restored(NSDictionary* current, const Record& record, bool& changed) {
    NSDictionary* before = unpack(record.before);
    NSDictionary* ours = installed(record.port);
    NSMutableDictionary* result = current.mutableCopy;
    for (NSArray* group in groups()) {
        bool same = true, old = true;
        for (NSString* key in group) {
            same &= equals(current[key], ours[key]);
            old &= equals(current[key], before[key]);
        }
        if (!same) {
            if (!old) changed = true;
            continue;
        }
        for (NSString* key in group) result[key] = before[key]; // nil removes absent keys.
    }
    return result;
}

// No shell or user-supplied commands. Re-read under the system preferences
// lock so an intervening change cannot be overwritten by the privileged side.
int transaction(const Record& r, bool restore) {
    if (geteuid() != 0) return 1;
    NSString* service = [NSString stringWithUTF8String:r.before.service.c_str()];
    Preferences prefs;
    if (!prefs.lock()) return 2;
    NSDictionary* current = prefs.read(service, restore);
    if (!current) return 3;
    bool changed = false;
    NSDictionary* target;
    if (restore) {
        target = restored(current, r, changed);
    } else {
        if (![service isEqual:primaryService()] ||
            ![managed(current) isEqualToDictionary:unpack(r.before)]) return 4;
        NSMutableDictionary* merged = current.mutableCopy;
        [merged addEntriesFromDictionary:installed(r.port)];
        target = merged;
    }
    if (![current isEqualToDictionary:target] && !prefs.write(service, target)) return 5;
    return changed ? 6 : 0;
}

NSString* executable() {
    char path[PROC_PIDPATHINFO_MAXSIZE] = {};
    if (proc_pidpath(getpid(), path, sizeof(path)) <= 0) return nil;
    return [NSString stringWithUTF8String:path];
}
NSTask* task(NSString* path, NSArray<NSString*>* args) {
    if (!path) return nil;
    NSTask* t = [NSTask new];
    t.executableURL = [NSURL fileURLWithPath:path];
    t.arguments = args;
    t.standardInput = NSFileHandle.fileHandleWithNullDevice;
    t.standardOutput = NSFileHandle.fileHandleWithNullDevice;
    t.standardError = NSFileHandle.fileHandleWithNullDevice;
    return t;
}

// NSTask's waitUntilExit runs the calling thread's run loop. On the UI thread
// that can poll HomeProxy again while the first poll is still acquiring the
// proxy. Wait for the task's termination callback without dispatching timers.
bool runHelper(NSTask* child) {
    auto done = dispatch_semaphore_create(0);
    child.terminationHandler = ^(NSTask*) { dispatch_semaphore_signal(done); };
    {
        fc::core::health::Span span("task.launch");
        if (![child launchAndReturnError:nullptr]) return false;
    }
    {
        fc::core::health::Span span("task.wait");
        dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    }
    return child.terminationReason == NSTaskTerminationReasonExit;
}

int apply(const Record& record, bool restore) {
    if (geteuid() == 0) return transaction(record, restore);
    NSString* path = executable();
    NSData* bytes = journalData(record);
    if (!path || !bytes.length || bytes.length > max_record) return 1;
    // An anonymous file avoids putting even dormant server names in argv.
    FILE* file = tmpfile();
    if (!file) return 1;
    int rc = 1;
    if (fwrite(bytes.bytes, 1, bytes.length, file) == bytes.length && !fflush(file) && !fseek(file, 0, SEEK_SET)) {
        NSTask* helper = task(@"/usr/bin/sudo", @[@"-n", @"--", path,
                                 restore ? @"--fc-mac-proxy-restore" : @"--fc-mac-proxy-apply"]);
        helper.standardInput = [[NSFileHandle alloc] initWithFileDescriptor:fileno(file) closeOnDealloc:NO];
        if (runHelper(helper)) rc = helper.terminationStatus;
    }
    fclose(file);
    return rc;
}

struct MacProxy final : Platform {
    std::optional<Record> record;
    bool refused = false;
    NSTask* guard = nil;
    NSPipe* shutdown = nil;
    int lock = -1;
    NSString* path = nil;

    ~MacProxy() override { unlock(); }
    void unlock() {
        if (lock != -1) { close(lock); lock = -1; }
    }
    bool acquire() {
        if (lock != -1) return true;
        const auto root = mac_storage::root();
        if (!mac_storage::ensure(root)) return false;
        NSString* folder = [NSString stringWithUTF8String:root.c_str()];
        if (!folder) return false;
        path = [folder stringByAppendingPathComponent:@"system-proxy.plist"];
        NSString* claim = [path stringByAppendingString:@".lock"];
        lock = open(claim.fileSystemRepresentation, O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC, 0600);
        if (lock < 0) return false;
        if (flock(lock, LOCK_EX|LOCK_NB) == 0) return true;
        unlock();
        return false;
    }
    std::optional<Settings> read() override { return readSettings(false); }
    std::optional<Settings> readSettings(bool allowDisabled) {
        @autoreleasepool {
            NSString* service = record ? [NSString stringWithUTF8String:record->before.service.c_str()] : primaryService();
            NSDictionary* full = Preferences{}.read(service, allowDisabled);
            if (!full) return {};
            return snapshot(service, managed(full));
        }
    }
    bool write(const Settings& value) override {
        @autoreleasepool {
            if (!record || value != proxy_detail::applied(*record)) return false;
            const int rc = apply(*record, false);
            // The helper detected an intervening edit under the lock, before
            // modifying any field. Even matching automatic flags are theirs.
            refused = rc == 4;
            return rc == 0;
        }
    }
    bool restore_managed(const Record& original, bool& changed) override {
        @autoreleasepool {
            if (refused) { changed = true; return true; }
            auto current = readSettings(true);
            if (!current) return false;
            auto initial = unpack(*current);
            auto target = restored(initial, original, changed);
            if ([target isEqualToDictionary:initial]) return true;
            const int rc = apply(original, true);
            if (rc == 6) changed = true;
            else if (rc != 0) return false;
            const auto actual = readSettings(true);
            if (!actual) return false;
            auto verified = unpack(*actual);
            return [restored(verified, original, changed) isEqualToDictionary:verified];
        }
    }
    bool load(std::optional<Record>& result) override {
        @autoreleasepool {
            if (!acquire()) return false;
            int fd = open(path.fileSystemRepresentation, O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
            if (fd < 0) {
                const bool empty = errno == ENOENT;
                unlock();
                return empty;
            }
            struct stat st{};
            if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
                st.st_nlink != 1 || (st.st_mode & 0077) || st.st_size <= 0 || st.st_size > max_record) {
                close(fd); unlock(); return false;
            }
            NSFileHandle* input = [[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES];
            result = journalRecord([input readDataOfLength:max_record]);
            if (!result) { unlock(); return false; }
            record = result;
            return true;
        }
    }
    bool save(const Record& next) override {
        @autoreleasepool {
            NSData* bytes = journalData(next);
            if (!bytes.length || bytes.length > max_record || !acquire()) return false;
            std::string_view data{static_cast<const char*>(bytes.bytes), bytes.length};
            if (!mac_storage::write(path.fileSystemRepresentation, data, false)) { unlock(); return false; }
            record = next;
            return true;
        }
    }
    bool clear() override {
        @autoreleasepool {
            bool ok = lock >= 0 && (unlink(path.fileSystemRepresentation) == 0 || errno == ENOENT);
            record.reset();
            refused = false;
            // The worker only wakes on EOF. Release the lock after deleting
            // the record and before signalling the end of the session.
            unlock();
            if (guard.running) [guard terminate];
            if (shutdown) [shutdown.fileHandleForWriting closeFile];
            guard = nil;
            shutdown = nil;
            return ok;
        }
    }
    bool watch(const SpeedRoute&) override {
        @autoreleasepool {
            if (guard.running) return true;
            guard = task(executable(), @[@"--fc-restore-mac"]);
            shutdown = [NSPipe pipe];
            NSPipe* ready = [NSPipe pipe];
            guard.standardInput = shutdown;
            guard.standardOutput = ready;
            if (![guard launchAndReturnError:nullptr]) return false;
            pollfd ack{ready.fileHandleForReading.fileDescriptor, POLLIN, 0};
            char token = 0;
            return ::poll(&ack, 1, 3000) == 1 && (ack.revents & POLLIN) &&
                   ::read(ack.fd, &token, 1) == 1 && token == '1' && guard.running;
        }
    }
    bool watching() override { return guard.running; }
    bool owns(const SpeedRoute& route, bool reloading) override {
        return reloading ? has_loopback_listener(route) : owns_speed_listener(route);
    }
};
} // namespace

namespace proxy_detail {
bool Settings::operator==(const Settings& other) const {
    @autoreleasepool {
        return service == other.service && [unpack(*this) isEqualToDictionary:unpack(other)];
    }
}
bool available(const Settings& s) {
    @autoreleasepool { return eligible(unpack(s)); }
}
Settings applied(const Record& r) {
    @autoreleasepool {
        return snapshot([NSString stringWithUTF8String:r.before.service.c_str()], installed(r.port));
    }
}
} // namespace proxy_detail

bool has_loopback_listener(const SpeedRoute& route) {
    return mac::loopback(route.pid, route.port, mac::socket_deadline(), route.lan);
}
bool owns_speed_listener(const SpeedRoute& route) {
    return route.instance && route.applied && desktop_core().speed_route() == route && has_loopback_listener(route);
}

SystemProxy& system_proxy() {
    static MacProxy native;
    static SystemProxy instance{native};
    return instance;
}
bool run_proxy_recovery(std::string_view arg) {
    if (arg != guard_arg) return false;
    struct stat context{};
    if (fstat(STDIN_FILENO, &context) || !S_ISFIFO(context.st_mode) ||
        ::write(STDOUT_FILENO, "1", 1) != 1) return true;
    char signal = 0;
    ssize_t count = 0;
    do { count = ::read(STDIN_FILENO, &signal, 1); } while (count < 0 && errno == EINTR);
    if (count == 0) {
        // An abnormal exit closes the pipe as well as the parent's journal lock.
        // Allow a short grace period for the kernel to reclaim all file handles.
        for (int n = 0; n < 12; ++n) {
            const auto issue = system_proxy().recover();
            if (issue.empty() || issue == "sysproxy.changed") break;
            usleep(150000);
        }
    }
    return true;
}
int mac_proxy_helper(std::string_view argument) {
    @autoreleasepool {
        if (run_proxy_recovery(argument)) return 0;
        if (argument != apply_arg && argument != revert_arg) return -1;
        if (geteuid() != 0) return 1;
        const auto record = journalRecord([NSFileHandle.fileHandleWithStandardInput readDataOfLength:max_record+1]);
        return record ? transaction(*record, argument == revert_arg) : 1;
    }
}
} // namespace fc
