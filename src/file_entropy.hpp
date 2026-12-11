#pragma once

#include <cmath>
#include <cstddef>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

namespace radar {

class EntropyFd {
public:
    explicit EntropyFd(int fd) : value(fd) {}

    ~EntropyFd() {
        if (value >= 0)
            close(value);
    }

    EntropyFd(const EntropyFd&) = delete;
    EntropyFd& operator=(const EntropyFd&) = delete;

    int value;
};

inline bool sameEntropyIdentity(
    const struct stat& a,
    const struct stat& b
) {
    return a.st_dev == b.st_dev &&
           a.st_ino == b.st_ino;
}

inline bool sameEntropySnapshot(
    const struct stat& a,
    const struct stat& b
) {
    return sameEntropyIdentity(a, b) &&
           a.st_mode == b.st_mode &&
           a.st_uid == b.st_uid &&
           a.st_gid == b.st_gid &&
           a.st_nlink == b.st_nlink &&
           a.st_size == b.st_size &&
           a.st_mtim.tv_sec == b.st_mtim.tv_sec &&
           a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
           a.st_ctim.tv_sec == b.st_ctim.tv_sec &&
           a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}

// Resolve path components without following symlinks.
inline int openEntropyPath(
    const std::filesystem::path& path
) {
    if (path.empty())
        return -1;

    std::error_code ec;
    const auto absolute =
        std::filesystem::absolute(path, ec);

    if (ec || !absolute.is_absolute())
        return -1;

    const auto name = absolute.filename();

    if (name.empty() || name == "." || name == "..")
        return -1;

    const int flags =
        O_PATH | O_DIRECTORY |
        O_NOFOLLOW | O_CLOEXEC;

    EntropyFd dir(open("/", flags));

    if (dir.value < 0)
        return -1;

    const auto parent = absolute.parent_path();

    for (const auto& part : parent.relative_path()) {
        if (part.empty() || part == ".")
            continue;

        if (part == "..")
            return -1;

        const int child = openat(
            dir.value, part.c_str(), flags
        );

        if (child < 0)
            return -1;

        close(dir.value);
        dir.value = child;
    }

    return openat(
        dir.value, name.c_str(),
        O_PATH | O_NOFOLLOW | O_CLOEXEC
    );
}

// Shannon entropy of the first 64 KiB.
// Content is never logged.
inline bool fileEntropy(
    const std::filesystem::path& path,
    double& out,
    const struct stat* expected = nullptr,
    const struct stat* excluded = nullptr
) {
    EntropyFd pinned(openEntropyPath(path));

    struct stat before{}, opened{}, after{};

    if (pinned.value < 0 ||
        fstat(pinned.value, &before) < 0 ||
        !S_ISREG(before.st_mode))
        return false;

    if (expected &&
        !sameEntropySnapshot(before, *expected))
        return false;

    if (excluded &&
        sameEntropyIdentity(before, *excluded))
        return false;

    if (before.st_size < 1024)
        return false;

    // Reopen the pinned inode, not the original path.
    const std::string fdPath =
        "/proc/self/fd/" +
        std::to_string(pinned.value);

    EntropyFd input(open(
        fdPath.c_str(),
        O_RDONLY | O_NONBLOCK | O_CLOEXEC
    ));

    if (input.value < 0 ||
        fstat(input.value, &opened) < 0 ||
        !S_ISREG(opened.st_mode) ||
        !sameEntropySnapshot(before, opened))
        return false;

    std::vector<unsigned char> buf(64 * 1024);
    std::size_t n = 0;

    while (n < buf.size()) {
        const ssize_t count = read(
            input.value,
            buf.data() + n,
            buf.size() - n
        );

        if (count < 0 && errno == EINTR)
            continue;

        if (count < 0)
            return false;

        if (count == 0)
            break;

        n += static_cast<std::size_t>(count);
    }

    if (n < 1024 ||
        fstat(input.value, &after) < 0 ||
        !sameEntropySnapshot(opened, after))
        return false;

    std::size_t cnt[256] = {0};

    for (std::size_t i = 0; i < n; ++i)
        ++cnt[buf[i]];

    double h = 0.0;

    for (std::size_t c : cnt) {
        if (!c)
            continue;

        const double pr =
            static_cast<double>(c) /
            static_cast<double>(n);

        h -= pr * std::log2(pr);
    }

    out = h;
    return true;
}

} // namespace radar
