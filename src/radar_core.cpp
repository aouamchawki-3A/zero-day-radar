// Zero-Day Radar - Core Engine v3.3.1
// Detection engine. Emits one JSON object per line (JSON Lines) on stdout and,
// if LOG_FILE is set, appends the same lines to that file. Diagnostics: stderr.
//
// Detectors:
//   decoy    - honeypot file access/tamper (inotify)
//   listener - new/closed TCP listening ports (/proc/net/tcp{,6})
//   scanner  - high-entropy files recently modified under SCAN_PATH
//
// Config:  ./radar.conf (or RADAR_CONF_PATH)   Rules: ./rules.txt (or RADAR_RULES_PATH)
// Decoy path precedence: argv[1] > RADAR_MONITOR_PATH > DECOY_PATH > /tmp/decoy_passwords.txt
#include "file_entropy.hpp"
#include <sys/stat.h>
#include <sys/inotify.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <libgen.h>

#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

std::atomic<bool> g_stop{false};
void onSignal(int) { g_stop = true; }

// ---------------------------------------------------------------- helpers
std::string trim(const std::string& s) {
    const char* ws = " \t\r\n";
    auto b = s.find_first_not_of(ws);
    if (b == std::string::npos) return "";
    return s.substr(b, s.find_last_not_of(ws) - b + 1);
}

std::string expandHome(const std::string& p) {
    if (!p.empty() && p[0] == '~' && (p.size() == 1 || p[1] == '/')) {
        if (const char* h = std::getenv("HOME")) return std::string(h) + p.substr(1);
    }
    return p;
}

std::string dirOf(const std::string& path) { std::string t = path; return dirname(&t[0]); }
std::string baseOf(const std::string& path) { std::string t = path; return basename(&t[0]); }

std::string isoNow() {
    timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    tm utc{};
    gmtime_r(&ts.tv_sec, &utc);
    char buf[64];
    std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
                  utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                  utc.tm_hour, utc.tm_min, utc.tm_sec,
                  static_cast<int>(ts.tv_nsec / 1000000));
    return buf;
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); out += b; }
                else out += static_cast<char>(c);
        }
    }
    return out;
}

// ----------------------------------------------------------------- config
struct Config {
    std::string scanPath, quarantineDir, logFile, decoyPath;
    std::string decoyTrustState;
    bool trustConfigured = false;
    int scanInterval = 5;            // seconds
    double entropyThreshold = 7.5;   // bits per byte (max 8)
};
Config g_cfg;

void loadConfig(const std::string& path, bool required) {
    std::ifstream in(path);

    if (!in) {
        std::cerr << (required ? "[!] " : "[*] ")
                  << "No config file (" << path
                  << "): file scanner disabled, no log file\n";
        return;
    }

    std::string line;
    int lineNo = 0;

    while (std::getline(in, line)) {
        ++lineNo;
        line = trim(line);

        if (line.empty() || line[0] == '#')
            continue;

        auto eq = line.find('=');

        if (eq == std::string::npos) {
            std::cerr << "[!] config:" << lineNo
                      << ": expected KEY=VALUE\n";
            continue;
        }

        std::string key = trim(line.substr(0, eq));
        std::string val = trim(line.substr(eq + 1));

        if (val.size() >= 2 &&
            ((val.front() == '"' && val.back() == '"') ||
             (val.front() == '\'' && val.back() == '\''))) {
            val = val.substr(1, val.size() - 2);
        }

        val = expandHome(val);

        try {
            if (key == "SCAN_PATH") {
                g_cfg.scanPath = val;
            } else if (key == "QUARANTINE_DIR") {
                g_cfg.quarantineDir = val;
            } else if (key == "LOG_FILE") {
                g_cfg.logFile = val;
            } else if (key == "DECOY_PATH") {
                g_cfg.decoyPath = val;
            } else if (key == "DECOY_TRUST_STATE") {
                g_cfg.trustConfigured = true;
                g_cfg.decoyTrustState = val;
            } else if (key == "SCAN_INTERVAL") {
                size_t pos = 0;
                int v = std::stoi(val, &pos);

                if (pos != val.size() || v < 1 || v > 3600)
                    throw std::out_of_range("invalid SCAN_INTERVAL");

                g_cfg.scanInterval = v;
            } else if (key == "ENTROPY_THRESHOLD") {
                size_t pos = 0;
                double v = std::stod(val, &pos);

                if (pos != val.size() ||
                    !std::isfinite(v) ||
                    v <= 0.0 ||
                    v > 8.0) {
                    throw std::out_of_range("invalid ENTROPY_THRESHOLD");
                }

                g_cfg.entropyThreshold = v;
            } else {
                std::cerr << "[!] config:" << lineNo
                          << ": unknown key '" << key << "'\n";
            }
        } catch (const std::exception&) {
            std::cerr << "[!] config:" << lineNo
                      << ": invalid value for " << key
                      << " ('" << val << "'), keeping default\n";
        }
    }

    if (in.bad()) {
        std::cerr << "[!] Error while reading config file: "
                  << path << "\n";
    }
}
// ------------------------------------------------------------------ rules
struct Rule { std::string level, desc; };
std::map<std::string, Rule> g_rules;

void loadRules(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        std::cerr << "[!] Rules file not found (" << path << "): all events default to MEDIUM\n";
        return;
    }
    std::string line;
    int lineNo = 0, loaded = 0;
    while (std::getline(in, line)) {
        ++lineNo;
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;
        auto p1 = line.find('|');
        auto p2 = (p1 == std::string::npos) ? p1 : line.find('|', p1 + 1);
        if (p2 == std::string::npos) {
            std::cerr << "[!] rules:" << lineNo << ": expected 'LEVEL | KEY | DESC'\n";
            continue;
        }
        std::string level = trim(line.substr(0, p1));
        for (auto& c : level) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        std::string key = trim(line.substr(p1 + 1, p2 - p1 - 1));
        if ((level != "HIGH" && level != "MEDIUM" && level != "LOW") || key.empty()) {
            std::cerr << "[!] rules:" << lineNo << ": bad level or empty key, skipped\n";
            continue;
        }
        g_rules[key] = {level, trim(line.substr(p2 + 1))};
        ++loaded;
    }
    std::cerr << "[*] Loaded " << loaded << " rules from " << path << "\n";
}

std::string ruleKeyFor(const std::string& source, const std::string& event) {
    if (source == "decoy") {
        if (event == "access" || event == "open") return "decoy_read";
        if (event == "overflow" || event == "watch_lost" || event == "trust_invalid") return "events_lost";
        return "decoy_tamper";
    }
    if (source == "listener") return event == "opened" ? "new_listener" : "listener_closed";
    if (source == "scanner") return "high_entropy";
    return "unknown";
}

// ----------------------------------------------------------------- output
class TrustFd {
public:
    explicit TrustFd(int fd) : value(fd) {}
    ~TrustFd() { if (value >= 0) close(value); }
    TrustFd(const TrustFd&) = delete;
    TrustFd& operator=(const TrustFd&) = delete;
    int value;
};

std::mutex g_outMu;
TrustFd g_log(-1);

void openLog(const std::string& path);

void emit(const std::string& source, const std::string& event, const std::string& detail) {
    const std::string key = ruleKeyFor(source, event);
    auto it = g_rules.find(key);
    const std::string level = (it != g_rules.end()) ? it->second.level : "MEDIUM";
    const std::string desc  = (it != g_rules.end()) ? it->second.desc : "";

    std::ostringstream o;
    o << "{\"ts\":\"" << isoNow() << "\",\"source\":\"" << source
      << "\",\"event\":\"" << event << "\",\"rule\":\"" << key
      << "\",\"level\":\"" << level << "\",\"desc\":\"" << jsonEscape(desc)
      << "\",\"detail\":\"" << jsonEscape(detail) << "\"}";

    std::lock_guard<std::mutex> lk(g_outMu);
    std::cout << o.str() << std::endl;
    if (g_log.value >= 0) {
        const std::string line = o.str() + '\n';
        size_t done = 0;

        while (done < line.size()) {
            const ssize_t n = write(
                g_log.value,
                line.data() + done,
                line.size() - done
            );

            if (n < 0 && errno == EINTR)
                continue;

            if (n <= 0) {
                std::cerr << "[!] LOG_FILE write failed\n";
                close(g_log.value);
                g_log.value = -1;
                break;
            }

            done += static_cast<size_t>(n);
        }
    }
}

// ------------------------------------------------------- decoy (inotify)
const char* eventName(uint32_t mask) {
    if (mask & IN_ACCESS)     return "access";
    if (mask & IN_OPEN)       return "open";
    if (mask & IN_MODIFY)     return "modify";
    if (mask & IN_ATTRIB)     return "attrib";
    if (mask & IN_DELETE)     return "delete";
    if (mask & IN_MOVED_FROM) return "moved_from";
    if (mask & IN_MOVED_TO)   return "moved_to";
    if (mask & IN_CREATE)     return "create";
    return nullptr;
}



bool sameIdentity(const struct stat& a,
                  const struct stat& b) {
    return a.st_dev == b.st_dev &&
           a.st_ino == b.st_ino &&
           a.st_uid == b.st_uid &&
           a.st_mode == b.st_mode;
}

bool safeDirectory(const struct stat& info,
                   bool final,
                   bool allowStickyFinal) {
    if (!S_ISDIR(info.st_mode))
        return false;

    const uid_t uid = geteuid();

    const bool writable =
        (info.st_mode & 0022) != 0;

    const bool rootSticky =
        info.st_uid == 0 &&
        (info.st_mode & S_ISVTX) != 0;

    if (final) {
        return (info.st_uid == uid && !writable) ||
               (allowStickyFinal && rootSticky);
    }

    return (info.st_uid == 0 || info.st_uid == uid) &&
           (!writable || rootSticky);
}

int openSecureDirectory(const fs::path& path,
                        bool allowStickyFinal = false) {
    std::error_code ec;
    const auto absolute = fs::absolute(path, ec);

    if (ec || !absolute.is_absolute())
        return -1;

    const int flags =
        O_RDONLY | O_DIRECTORY |
        O_NOFOLLOW | O_CLOEXEC;

    TrustFd current(open("/", flags));
    struct stat info{};

    if (current.value < 0 ||
        fstat(current.value, &info) < 0 ||
        !safeDirectory(info, false, false))
        return -1;

    for (const auto& part : absolute.relative_path()) {
        if (part.empty() || part == ".")
            continue;

        if (part == "..")
            return -1;

        const int child = openat(
            current.value, part.c_str(), flags
        );

        if (child < 0)
            return -1;

        close(current.value);
        current.value = child;

        if (fstat(current.value, &info) < 0 ||
            !safeDirectory(info, false, false))
            return -1;
    }

    if (!safeDirectory(info, true, allowStickyFinal))
        return -1;

    const int result = current.value;
    current.value = -1;
    return result;
}

bool directoryMatches(const fs::path& path,
                      const struct stat& expected,
                      bool allowStickyFinal = false) {
    TrustFd fd(
        openSecureDirectory(path, allowStickyFinal)
    );

    struct stat current{};

    return fd.value >= 0 &&
           fstat(fd.value, &current) == 0 &&
           sameIdentity(current, expected);
}


bool safeLogInfo(const struct stat& info) {
    return S_ISREG(info.st_mode) &&
           info.st_uid == geteuid() &&
           (info.st_mode & 07777) == 0600 &&
           info.st_nlink == 1;
}

void openLog(const std::string& path) {
    if (path.empty()) return;

    const auto reject = []() {
        std::cerr << "[!] Cannot open LOG_FILE: "
                  << "unsafe path or I/O failure\n";
    };

    const fs::path target(path);
    const std::string name =
        target.filename().string();

    if (name.empty() || name == "." || name == "..")
        return reject();

    const fs::path parent =
        target.has_parent_path()
        ? target.parent_path() : fs::path(".");

    TrustFd dir(openSecureDirectory(parent));
    struct stat parentInfo{};

    if (dir.value < 0 ||
        fstat(dir.value, &parentInfo) < 0)
        return reject();

    const int flags =
        O_WRONLY | O_APPEND | O_NOFOLLOW |
        O_CLOEXEC | O_NONBLOCK;

    TrustFd log(-1);
    struct stat before{}, current{};

    const auto matches = [&](const std::string& entry,
                             const struct stat& expected) {
        struct stat actual{};

        return fstatat(dir.value, entry.c_str(),
                       &actual, AT_SYMLINK_NOFOLLOW) == 0 &&
               safeLogInfo(actual) &&
               sameIdentity(actual, expected);
    };

    bool create = false;

    if (fstatat(dir.value, name.c_str(), &before,
                AT_SYMLINK_NOFOLLOW) == 0) {

        if (!safeLogInfo(before))
            return reject();

        log.value = openat(
            dir.value, name.c_str(), flags
        );

        if (log.value < 0 ||
            fstat(log.value, &current) < 0 ||
            !safeLogInfo(current) ||
            !sameIdentity(before, current))
            return reject();

        if (current.st_size > 5 * 1024 * 1024) {
            const std::string backup = name + ".1";
            struct stat previous{};

            if (fstatat(dir.value, backup.c_str(),
                        &previous,
                        AT_SYMLINK_NOFOLLOW) == 0) {
                if (!safeLogInfo(previous))
                    return reject();
            } else if (errno != ENOENT) {
                return reject();
            }

            if (!directoryMatches(parent, parentInfo) ||
                !matches(name, current))
                return reject();

            if (renameat(dir.value, name.c_str(),
                         dir.value, backup.c_str()) < 0)
                return reject();

            if (!matches(backup, current))
                return reject();

            close(log.value);
            log.value = -1;
            create = true;
        }

    } else {
        if (errno != ENOENT)
            return reject();

        create = true;
    }

    if (create) {
        log.value = openat(
            dir.value, name.c_str(),
            flags | O_CREAT | O_EXCL, 0600
        );

        if (log.value < 0 ||
            fstat(log.value, &current) < 0 ||
            !S_ISREG(current.st_mode) ||
            current.st_uid != geteuid() ||
            current.st_nlink != 1 ||
            fchmod(log.value, 0600) < 0)
            return reject();
    }

    if (fstat(log.value, &current) < 0 ||
        !safeLogInfo(current) ||
        !matches(name, current) ||
        !directoryMatches(parent, parentInfo))
        return reject();

    g_log.value = log.value;
    log.value = -1;
}

bool sameTrustSnapshot(
    const struct stat& current,
    const struct stat& expected) {

    return S_ISREG(current.st_mode) &&
           sameIdentity(current, expected) &&
           current.st_gid == expected.st_gid &&
           current.st_nlink == 1 &&
           expected.st_nlink == 1 &&
           current.st_size == expected.st_size &&
           current.st_mtim.tv_sec ==
               expected.st_mtim.tv_sec &&
           current.st_mtim.tv_nsec ==
               expected.st_mtim.tv_nsec &&
           current.st_ctim.tv_sec ==
               expected.st_ctim.tv_sec &&
           current.st_ctim.tv_nsec ==
               expected.st_ctim.tv_nsec;
}

bool fileSnapshotMatches(
    int parent,
    const std::string& name,
    const struct stat& expected) {

    struct stat current{};

    return fstatat(
               parent, name.c_str(),
               &current, AT_SYMLINK_NOFOLLOW
           ) == 0 &&
           sameTrustSnapshot(current, expected);
}

bool createTrustFile(
    int parent,
    const std::string& name,
    const std::string& data,
    struct stat& created) {

    TrustFd fd(openat(parent, name.c_str(),
        O_WRONLY | O_CREAT | O_EXCL |
        O_NOFOLLOW | O_CLOEXEC, 0600));

    if (fd.value < 0 ||
        fchmod(fd.value, 0600) < 0)
        return false;

    size_t done = 0;

    while (done < data.size()) {
        ssize_t n = write(
            fd.value,
            data.data() + done,
            data.size() - done
        );

        if (n < 0 && errno == EINTR)
            continue;

        if (n <= 0)
            return false;

        done += static_cast<size_t>(n);
    }

    if (fsync(fd.value) < 0 ||
        fsync(parent) < 0)
        return false;

    struct stat snapshot{};

    if (fstat(fd.value, &snapshot) < 0 ||
        !S_ISREG(snapshot.st_mode) ||
        snapshot.st_uid != geteuid() ||
        (snapshot.st_mode & 07777) != 0600 ||
        snapshot.st_nlink != 1 ||
        snapshot.st_size !=
            static_cast<off_t>(data.size()))
        return false;

    if (!fileSnapshotMatches(
            parent, name, snapshot))
        return false;

    created = snapshot;

    return true;
}

bool verifyTrustFile(int parent, const std::string& name,
                     const std::string& expected,
                     struct stat& info) {
    TrustFd fd(openat(parent, name.c_str(),
        O_RDONLY | O_NOFOLLOW |
        O_NONBLOCK | O_CLOEXEC));

    if (fd.value < 0 || fstat(fd.value, &info) < 0)
        return false;

    if (!S_ISREG(info.st_mode) ||
        (info.st_mode & 07777) != 0600 ||
        info.st_uid != geteuid() ||
        info.st_nlink != 1 ||
        info.st_size != static_cast<off_t>(expected.size()))
        return false;

    std::string actual;
    char buffer[256];

    while (actual.size() <= expected.size()) {
        ssize_t n = read(fd.value, buffer, sizeof buffer);

        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return false;
        if (n == 0) break;

        actual.append(buffer, static_cast<size_t>(n));
    }

    struct stat current{};

    return actual == expected &&
        fstatat(parent, name.c_str(), &current,
                AT_SYMLINK_NOFOLLOW) == 0 &&
        sameIdentity(info, current) &&
        current.st_nlink == 1 &&
        current.st_size == info.st_size &&
        current.st_mtim.tv_sec == info.st_mtim.tv_sec &&
        current.st_mtim.tv_nsec == info.st_mtim.tv_nsec &&
        current.st_ctim.tv_sec == info.st_ctim.tv_sec &&
        current.st_ctim.tv_nsec == info.st_ctim.tv_nsec;
}

bool persistentTrust(const std::string& target,
                     bool enroll,
                     struct stat* verifiedFile = nullptr) {
    const fs::path decoy(target);
    const fs::path state(g_cfg.decoyTrustState);

    if (!state.is_absolute() ||
        decoy.filename().empty() ||
        state.filename().empty())
        return false;

    const fs::path parent = decoy.has_parent_path()
        ? decoy.parent_path() : fs::path(".");

    const fs::path trustParent = state.parent_path();

    TrustFd d(openSecureDirectory(parent));

    TrustFd t(openSecureDirectory(trustParent));

    struct stat di{}, ti{}, fi{}, si{};
    struct stat createdDecoy{}, createdState{};

    if (d.value < 0 || t.value < 0 ||
        fstat(d.value, &di) < 0 ||
        fstat(t.value, &ti) < 0)
        return false;

    if (di.st_uid != geteuid() ||
        (di.st_mode & 0022) != 0 ||
        ti.st_uid != geteuid() ||
        (ti.st_mode & 07777) != 0700)
        return false;

    std::error_code ec1, ec2;
    auto a = fs::canonical(parent, ec1);
    auto b = fs::canonical(trustParent, ec2);

    if (ec1 || ec2) return false;

    auto relative = b.lexically_relative(a);

    if (!relative.empty() &&
        *relative.begin() != "..")
        return false;

    auto directoriesValid = [&]() {
        return directoryMatches(parent, di) &&
               directoryMatches(trustParent, ti) &&
               directoryMatches(a, di) &&
               directoryMatches(b, ti);
    };

    if (!directoriesValid()) return false;

    const std::string dn = decoy.filename().string();
    const std::string sn = state.filename().string();
    const std::string pending = sn + ".pending";

    struct stat pendingInfo{};

    const auto absent = [](int fd,
                           const std::string& name) {
        struct stat info{};

        if (fstatat(fd, name.c_str(), &info,
                    AT_SYMLINK_NOFOLLOW) == 0)
            return false;

        return errno == ENOENT;
    };

    if (!absent(t.value, pending)) {
        std::cerr
            << "[!] Pending enrollment exists or "
            << "cannot be checked; trust rejected\n";
        return false;
    }

    const std::string bait =
        "decoy-user:NOT-A-REAL-CREDENTIAL\n"
        "backup-user:NOT-A-REAL-CREDENTIAL\n";

    if (enroll) {
        if (fstatat(t.value, sn.c_str(), &si,
                    AT_SYMLINK_NOFOLLOW) == 0 ||
            errno != ENOENT)
            return false;

        if (!absent(d.value, dn))
            return false;

        if (!createTrustFile(
                t.value, pending,
                "zero-day-radar-enrollment-pending-v1\n",
                pendingInfo))
            return false;

        if (!directoriesValid())
            return false;

        if (!createTrustFile(
                d.value, dn, bait, createdDecoy))
            return false;
    }

    if (!verifyTrustFile(d.value, dn, bait, fi))
        return false;

    if (enroll &&
        !sameTrustSnapshot(fi, createdDecoy))
        return false;

    auto identity = [](const struct stat& st) {
        return std::to_string(st.st_dev) + ":" +
               std::to_string(st.st_ino) + ":" +
               std::to_string(st.st_uid) + ":" +
               std::to_string(st.st_mode) + "\n";
    };

    const std::string record =
        "zero-day-radar-trust-v1\n" +
        a.string() + "/" + dn + "\n" +
        identity(di) + identity(fi);

    if (!directoriesValid()) return false;

    if (enroll &&
        !createTrustFile(
            t.value, sn, record, createdState))
        return false;

    if (!verifyTrustFile(t.value, sn, record, si))
        return false;

    if (enroll &&
        !sameTrustSnapshot(si, createdState))
        return false;

    if (!directoriesValid())
        return false;

    if (!fileSnapshotMatches(d.value, dn, fi) ||
        !fileSnapshotMatches(t.value, sn, si))
        return false;

    if (!directoriesValid())
        return false;

    if (enroll) {
        if (!fileSnapshotMatches(
                t.value, pending, pendingInfo) ||
            !fileSnapshotMatches(d.value, dn, fi) ||
            !fileSnapshotMatches(t.value, sn, si) ||
            !directoriesValid())
            return false;

        if (unlinkat(t.value, pending.c_str(), 0) < 0)
            return false;

        if (fsync(t.value) < 0) {
            // Best effort: restore the pending marker
            // if completion durability is uncertain.
            struct stat restored{};

            if (!createTrustFile(
                    t.value, pending,
                    "zero-day-radar-enrollment-pending-v1\n",
                    restored)) {
                std::cerr
                    << "[!] Cannot restore pending marker\n";
            }

            std::cerr
                << "[!] Enrollment durability uncertain\n";

            return false;
        }

    } else if (!absent(t.value, pending)) {
        return false;
    }

    if (verifiedFile)
        *verifiedFile = fi;

    return true;
}

bool ensureDecoy(const std::string& path,
                 struct stat& parentSnapshot,
                 struct stat& fileSnapshot) {
    const fs::path decoy(path);

    const fs::path parent = decoy.has_parent_path()
        ? decoy.parent_path() : fs::path(".");

    const std::string name =
        decoy.filename().string();

    if (name.empty() || name == "." || name == "..")
        return false;

    TrustFd dir(openSecureDirectory(parent, true));

    struct stat di{}, fi{}, existing{};
    struct stat createdFile{};
    bool created = false;

    if (dir.value < 0 ||
        fstat(dir.value, &di) < 0)
        return false;

    if (!directoryMatches(parent, di, true))
        return false;

    const std::string bait =
        "decoy-user:NOT-A-REAL-CREDENTIAL\n"
        "backup-user:NOT-A-REAL-CREDENTIAL\n";

    if (fstatat(dir.value, name.c_str(), &existing,
                AT_SYMLINK_NOFOLLOW) < 0) {

        if (errno != ENOENT)
            return false;

        if (!createTrustFile(
                dir.value, name, bait, createdFile))
            return false;

        created = true;

    } else if (!S_ISREG(existing.st_mode)) {
        std::cerr << "[!] Invalid decoy file type\n";
        return false;
    }

    if (!verifyTrustFile(dir.value, name, bait, fi) ||
        (created &&
         !sameTrustSnapshot(fi, createdFile)) ||
        !directoryMatches(parent, di, true)) {
        std::cerr << "[!] Decoy integrity validation failed\n";
        return false;
    }

    parentSnapshot = di;
    fileSnapshot = fi;

    return true;
}

bool defaultDecoyUnchanged(
    const std::string& path,
    const struct stat& parentSnapshot,
    const struct stat& fileSnapshot) {

    const fs::path decoy(path);
    const fs::path parent = decoy.has_parent_path()
        ? decoy.parent_path() : fs::path(".");

    TrustFd dir(openSecureDirectory(parent, true));

    struct stat di{}, fi{};

    if (dir.value < 0 ||
        fstat(dir.value, &di) < 0 ||
        !sameIdentity(di, parentSnapshot))
        return false;

    if (fstatat(dir.value,
                decoy.filename().c_str(),
                &fi, AT_SYMLINK_NOFOLLOW) < 0)
        return false;

    return sameIdentity(fi, fileSnapshot) &&
           S_ISREG(fi.st_mode) &&
           fi.st_gid == fileSnapshot.st_gid &&
           fi.st_nlink == 1 &&
           fi.st_size == fileSnapshot.st_size &&
           fi.st_mtim.tv_sec ==
               fileSnapshot.st_mtim.tv_sec &&
           fi.st_mtim.tv_nsec ==
               fileSnapshot.st_mtim.tv_nsec &&
           fi.st_ctim.tv_sec ==
               fileSnapshot.st_ctim.tv_sec &&
           fi.st_ctim.tv_nsec ==
               fileSnapshot.st_ctim.tv_nsec &&
           directoryMatches(parent, di, true);
}



// -------------------------------------------------- listeners (/proc/net)
bool listeningPorts(std::set<int>& ports) {
    std::set<int> detected;

    for (const char* file : {"/proc/net/tcp", "/proc/net/tcp6"}) {
        std::ifstream in(file);

        if (!in.is_open()) {
            std::cerr << "[!] Cannot read " << file << "\n";
            return false;
        }

        std::string line;

        if (!std::getline(in, line)) {
            std::cerr << "[!] Invalid or empty file: " << file << "\n";
            return false;
        }

        while (std::getline(in, line)) {
            std::istringstream ss(line);
            std::string sl, local, remote, state;

            if (!(ss >> sl >> local >> remote >> state))
                continue;

            if (state != "0A")
                continue;

            auto colon = local.rfind(':');
            if (colon == std::string::npos)
                continue;

            try {
                const std::string portText = local.substr(colon + 1);
                size_t pos = 0;
                int port = std::stoi(portText, &pos, 16);

                if (pos != portText.size() || port < 0 || port > 65535)
                    continue;

                detected.insert(port);
            } catch (const std::exception&) {
                continue;
            }
        }

        if (in.bad()) {
            std::cerr << "[!] Error while reading " << file << "\n";
            return false;
        }
    }

    ports = std::move(detected);
    return true;
}

void diffListeners(std::set<int>& known) {
    std::set<int> now;

    if (!listeningPorts(now)) {
        std::cerr << "[!] Listener scan skipped; keeping previous baseline\n";
        return;
    }

    for (int p : now) {
        if (!known.count(p)) {
            emit("listener", "opened", "tcp/" + std::to_string(p));
        }
    }

    for (int p : known) {
        if (!now.count(p)) {
            emit("listener", "closed", "tcp/" + std::to_string(p));
        }
    }

    known = std::move(now);
}


// ------------------------------------------- scanner (high-entropy files)
bool skipExtension(const fs::path& p) {
    static const std::set<std::string> kCompressed = {
        ".zip", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".7z", ".rar", ".jpg", ".jpeg",
        ".png", ".gif", ".webp", ".mp3", ".mp4", ".mkv", ".avi", ".mov", ".ogg",
        ".flac", ".pdf", ".apk", ".deb", ".rpm", ".jar", ".whl", ".woff", ".woff2",
        ".sqlite", ".iso"};
    std::string e = p.extension().string();
    for (auto& c : e) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return kCompressed.count(e) > 0;
}

bool skipDirName(const std::string& n) {
    static const std::set<std::string> kSkip = {".git", "node_modules", ".cache", "__pycache__"};
    return kSkip.count(n) > 0;
}

bool isDecoyFile(const fs::path& candidate,
                 const fs::path& decoy) {
    std::error_code ec1, ec2;

    const auto a = fs::absolute(candidate, ec1);
    const auto b = fs::absolute(decoy, ec2);

    if (!ec1 && !ec2 &&
        a.lexically_normal() == b.lexically_normal()) {
        return true;
    }

    std::error_code ec;
    return fs::equivalent(candidate, decoy, ec) && !ec;
}

void scanLoop(fs::path root, fs::path decoy,
              struct stat decoyIdentity) {
    using Clock = fs::file_time_type::clock;

    constexpr size_t kMaxVisited = 50000;
    auto lastScan = Clock::now();

    std::map<std::string, fs::file_time_type> alerted;
    bool warnedCap = false;
    bool warnedScanError = false;

    while (!g_stop) {
        for (int i = 0; i < g_cfg.scanInterval * 10 && !g_stop; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }

        if (g_stop) break;

        const auto passStart = Clock::now();
        size_t visited = 0;
        bool complete = true;

        std::error_code ec;
        fs::recursive_directory_iterator it(
            root, fs::directory_options::skip_permission_denied, ec
        );
        const fs::recursive_directory_iterator end;

        if (ec) {
            complete = false;
        }

        while (complete && !g_stop && it != end) {
            if (++visited > kMaxVisited) {
                complete = false;

                if (!warnedCap) {
                    std::cerr << "[!] scanner: SCAN_PATH exceeds "
                              << kMaxVisited
                              << " entries; scan incomplete\n";
                    warnedCap = true;
                }
                break;
            }

            const fs::directory_entry& entry = *it;
            std::error_code entryError;

            const bool isLink = entry.is_symlink(entryError);

            if (entryError) {
                complete = false;
            } else if (!isLink) {
                const bool isDirectory = entry.is_directory(entryError);

                if (entryError) {
                    complete = false;
                } else if (isDirectory &&
                           skipDirName(entry.path().filename().string())) {
                    it.disable_recursion_pending();
                } else if (!isDirectory) {
                    const bool isRegular = entry.is_regular_file(entryError);

                    if (entryError) {
                        complete = false;
                    } else if (isRegular && !skipExtension(entry.path())) {
                        struct stat expected{};

                        const bool snapshotOk =
                            lstat(entry.path().c_str(),
                                  &expected) == 0 &&
                            S_ISREG(expected.st_mode);

                        const auto mt =
                            entry.last_write_time(entryError);

                        if (!snapshotOk || entryError) {
                            complete = false;
                        } else if (mt > lastScan) {
                            const std::string key = entry.path().string();
                            const auto prev = alerted.find(key);

                            double entropy = 0.0;

                            if ((prev == alerted.end() || prev->second != mt) &&
                                !isDecoyFile(entry.path(), decoy) &&
                                radar::fileEntropy(
                                    entry.path(), entropy,
                                    &expected, &decoyIdentity) &&
                                entropy >= g_cfg.entropyThreshold) {

                                char value[16];
                                std::snprintf(value, sizeof(value), "%.2f", entropy);

                                emit(
                                    "scanner",
                                    "high_entropy",
                                    key + " (entropy " + value + ")"
                                );

                                alerted[key] = mt;

                                if (alerted.size() > 10000) {
                                    alerted.clear();
                                }
                            }
                        }
                    }
                }
            }

            it.increment(ec);

            if (ec) {
                complete = false;
            }
        }

        if (complete && !g_stop) {
            lastScan = passStart;
            warnedScanError = false;
        } else if (!g_stop && !warnedScanError) {
            std::cerr << "[!] scanner: incomplete scan; "
                      << "keeping previous scan baseline\n";
            warnedScanError = true;
        }
    }
}

// ------------------------------------------------------------------- main
int run(const std::string& target) {
    struct stat defaultParent{}, defaultFile{};
    const char* rp = std::getenv("RADAR_RULES_PATH");
    loadRules((rp && *rp) ? rp : "rules.txt");
    if (g_cfg.trustConfigured) {
        if (!persistentTrust(target, false)) {
            std::cerr << "[!] Decoy trust validation failed\n";
            emit("decoy", "trust_invalid", target);
            return 1;
        }
    } else if (!ensureDecoy(
        target, defaultParent, defaultFile)) {
        return 1;
    }

    const std::string dir = dirOf(target), name = baseOf(target);

    int fd = inotify_init1(IN_CLOEXEC);
    if (fd < 0) {
        std::cerr << "[!] inotify_init1 failed: " << std::strerror(errno) << "\n";
        return 1;
    }
    const uint32_t mask = (g_cfg.trustConfigured ? 0u : (IN_ACCESS | IN_OPEN)) |
                          IN_MODIFY | IN_ATTRIB |
                          IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO |
                          IN_DELETE_SELF | IN_MOVE_SELF;
    int wd = inotify_add_watch(
        fd, dir.c_str(),
        mask | IN_ONLYDIR | IN_DONT_FOLLOW);
    if (wd < 0) {
        std::cerr << "[!] Cannot watch " << dir << ": " << std::strerror(errno) << "\n";
        close(fd);
        return 1;
    }
    if (!g_cfg.trustConfigured) {
        if (!defaultDecoyUnchanged(
                target, defaultParent, defaultFile) ||
            inotify_add_watch(
                fd, dir.c_str(),
                mask | IN_MASK_ADD |
                IN_ONLYDIR | IN_DONT_FOLLOW) != wd ||
            !defaultDecoyUnchanged(
                target, defaultParent, defaultFile)) {

            std::cerr
                << "[!] Decoy changed during watch setup\n";

            emit("decoy", "watch_lost", target);
            close(fd);
            return 1;
        }
    }

    int trustWd = -1;
    if (g_cfg.trustConfigured) {
        trustWd = inotify_add_watch(fd,
            fs::path(g_cfg.decoyTrustState).parent_path().c_str(),
            IN_MODIFY | IN_ATTRIB | IN_CREATE | IN_DELETE |
            IN_MOVED_FROM | IN_MOVED_TO | IN_DELETE_SELF |
            IN_MOVE_SELF | IN_ONLYDIR | IN_DONT_FOLLOW);
        if (trustWd < 0 || trustWd == wd) {
            emit("decoy", "trust_invalid", target);
            close(fd);
            return 1;
        }
    }

    if (g_cfg.trustConfigured &&
        !persistentTrust(target, false, &defaultFile)) {
        emit("decoy", "trust_invalid", target);
        close(fd);
        return 1;
    }

    if (g_cfg.trustConfigured) {
        const auto trustParent =
            fs::path(g_cfg.decoyTrustState)
                .parent_path();

        const int confirmedTrustWd =
            inotify_add_watch(
                fd, trustParent.c_str(),
                IN_MODIFY | IN_ATTRIB |
                IN_CREATE | IN_DELETE |
                IN_MOVED_FROM | IN_MOVED_TO |
                IN_DELETE_SELF | IN_MOVE_SELF |
                IN_MASK_ADD |
                IN_ONLYDIR | IN_DONT_FOLLOW
            );

        if (confirmedTrustWd < 0 ||
            confirmedTrustWd != trustWd ||
            confirmedTrustWd == wd) {

            std::cerr
                << "[!] Trust watch identity mismatch\n";

            emit("decoy", "trust_invalid", target);

            close(fd);
            return 1;
        }
    }

    if (g_cfg.trustConfigured &&
        inotify_add_watch(fd, dir.c_str(),
            IN_ACCESS | IN_OPEN | IN_MASK_ADD |
            IN_ONLYDIR | IN_DONT_FOLLOW) != wd) {
        emit("decoy", "trust_invalid", target);
        close(fd);
        return 1;
    }

    std::cerr << "[*] Zero-Day Radar Core v3.3.1 watching decoy: " << target << "\n";

    std::thread scanner;
    if (!g_cfg.scanPath.empty()) {
        std::error_code ec;
        if (fs::is_directory(g_cfg.scanPath, ec)) {
            std::cerr << "[*] Entropy scanner on " << g_cfg.scanPath << " every "
                      << g_cfg.scanInterval << "s (threshold " << g_cfg.entropyThreshold << ")\n";
            scanner = std::thread(
                scanLoop,
                fs::path(g_cfg.scanPath),
                fs::path(target),
                defaultFile
            );
        } else {
            std::cerr << "[!] SCAN_PATH is not a directory (" << g_cfg.scanPath << "): scanner disabled\n";
        }
    }
    if (!g_cfg.quarantineDir.empty())
        std::cerr << "[*] QUARANTINE_DIR is set but automatic quarantine is not implemented: alerts only\n";

    bool watchLost = false;

    auto loseWatch = [&]() {
        emit("decoy", "watch_lost", target);
        watchLost = true;
        g_stop = true;
    };
    alignas(inotify_event) char buf[16 * 1024];
    pollfd pfd{fd, POLLIN, 0};
    std::set<int> knownPorts;

if (!listeningPorts(knownPorts)) {
    std::cerr << "[!] Initial listener scan failed; monitoring will retry\n";
}
    auto lastScan = std::chrono::steady_clock::now();

    while (!g_stop) {
        int pr = poll(&pfd, 1, 1000);
        if (pr < 0) {
            if (errno == EINTR) continue;
            std::cerr << "[!] poll: " << std::strerror(errno) << "\n";
            loseWatch();
            break;
        }
        if (std::chrono::steady_clock::now() - lastScan >= std::chrono::seconds(2)) {
            diffListeners(knownPorts);
            lastScan = std::chrono::steady_clock::now();
        }
        if (pr == 0) continue;

        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) ||
            !(pfd.revents & POLLIN)) {
            std::cerr << "[!] poll revents: "
                      << pfd.revents << "\n";
            loseWatch();
            break;
        }

        ssize_t len = read(fd, buf, sizeof buf);
        if (len < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            std::cerr << "[!] read: " << std::strerror(errno) << "\n";
            loseWatch();
            break;
        }
        if (len == 0) {
            std::cerr << "[!] Unexpected inotify EOF\n";
            loseWatch();
            break;
        }
        for (char* p = buf; p < buf + len;) {
            auto* ev = reinterpret_cast<inotify_event*>(p);
            p += sizeof(inotify_event) + ev->len;
            if (ev->mask & IN_Q_OVERFLOW) {
                std::cerr << "[!] inotify queue overflow: events were lost\n";
                emit("decoy", "overflow", target);
                watchLost = true;
                g_stop = true;
                break;
            }
            if (trustWd >= 0 && ev->wd == trustWd) {
                const std::string stateName =
                    fs::path(g_cfg.decoyTrustState)
                        .filename().string();

                const std::string pendingName =
                    stateName + ".pending";

                const bool trustEntryChanged =
                    ev->len > 0 &&
                    (stateName == ev->name ||
                     pendingName == ev->name);

                if ((ev->mask & (IN_DELETE_SELF |
                                 IN_MOVE_SELF |
                                 IN_IGNORED |
                                 IN_UNMOUNT)) ||
                    (ev->len == 0 &&
                     (ev->mask & IN_ATTRIB)) ||
                    trustEntryChanged) {
                    emit("decoy", "trust_invalid", target);
                    watchLost = true;
                    g_stop = true;
                    break;
                }
                continue;
            }
            if (ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF |
                            IN_IGNORED | IN_UNMOUNT)) {
                loseWatch();
                break;
            }
            if (ev->len == 0 || name != ev->name) continue;
            if (const char* en = eventName(ev->mask)) emit("decoy", en, target);
        }
    }

    std::cerr << "[*] Shutting down\n";
    g_stop = true;
    if (scanner.joinable()) scanner.join();
    inotify_rm_watch(fd, wd);
    close(fd);
    return watchLost ? 1 : 0;
}

}  // namespace

int main(int argc, char** argv) {
    struct sigaction sa{};
    sa.sa_handler = onSignal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    const char* cp = std::getenv("RADAR_CONF_PATH");
    const bool explicitConf = cp && *cp;
    loadConfig(explicitConf ? cp : "radar.conf", explicitConf);

    std::string target = "/tmp/decoy_passwords.txt";
    if (!g_cfg.decoyPath.empty()) target = g_cfg.decoyPath;
    if (const char* env = std::getenv("RADAR_MONITOR_PATH"); env && *env) target = env;
    if (argc == 2 && std::string(argv[1]) == "--print-decoy-trust-state") {
        if (g_cfg.trustConfigured) {
            if (!fs::path(g_cfg.decoyTrustState).is_absolute()) return 1;
            std::cout << g_cfg.decoyTrustState;
        }
        std::cout << std::endl;
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--print-decoy-path") {
        std::cout << target << std::endl;
        return 0;
    }
    if (argc == 2 &&
        std::string(argv[1]) == "--enroll-decoy") {
        if (!g_cfg.trustConfigured ||
            !persistentTrust(target, true)) {
            std::cerr << "[!] Decoy enrollment rejected\n";
            return 1;
        }
        std::cerr << "[*] Decoy enrollment completed\n";
        return 0;
    }
    if (argc > 1 && argv[1][0] == '-') {
        std::cerr << "Unknown option\n";
        return 2;
    }
    if (argc > 1 && argv[1][0] != '\0') target = argv[1];

    openLog(g_cfg.logFile);
    return run(target);
}
