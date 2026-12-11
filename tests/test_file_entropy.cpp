#include "../src/file_entropy.hpp"
#include <iostream>
#include <cstdlib>
#include <string>
#include <cerrno>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>

int main() {
    char temp[] = "/tmp/radar-entropy-XXXXXX";
    if (!mkdtemp(temp)) return 1;

    auto path = std::filesystem::path(temp) / "sample.bin";
    double entropy = 0.0;
    int failed = 0;

    auto check = [&](bool ok, const char* name) {
        std::cout << (ok ? "[PASS] " : "[FAIL] ")
                  << name << '\n';
        if (!ok) ++failed;
    };

    auto test = [&](std::string data, double expected,
                    const char* name) {
        std::ofstream out(path, std::ios::binary);
        out.write(data.data(), data.size());
        out.close();

        if (!out) {
            check(false, name);
            return;
        }

        bool ok = radar::fileEntropy(path, entropy);

        check(expected < 0 ? !ok :
              ok && std::abs(entropy - expected) < 1e-9,
              name);
    };

    check(!radar::fileEntropy(path, entropy),
          "Missing file");

    test("", -1, "Empty file");
    test(std::string(1023, 'A'), -1, "Small file");
    test(std::string(1024, 'A'), 0, "Repeated bytes");
    test(std::string(512, 'A') + std::string(512, 'B'),
         1, "Two byte values");

    std::string uniform;
    for (int i = 0; i < 65536; ++i)
        uniform += static_cast<char>(i % 256);

    test(uniform, 8, "Maximum entropy");
    test(uniform + std::string(65536, 'A'),
         8, "64 KiB sample limit");


    // Reject symbolic links to regular files.
    const auto link =
        std::filesystem::path(temp) / "alias.bin";

    std::filesystem::create_symlink(path, link);

    check(!radar::fileEntropy(link, entropy),
          "Reject file symlink");

    // Reject symbolic links in ancestor directories.
    const auto dirLink =
        std::filesystem::path(temp) / "alias-dir";

    std::filesystem::create_directory_symlink(
        std::filesystem::path(temp), dirLink
    );

    check(!radar::fileEntropy(
              dirLink / "sample.bin", entropy),
          "Reject ancestor symlink");

    // Reject FIFO without blocking the scanner.
    const auto fifo =
        std::filesystem::path(temp) / "pipe.bin";

    if (mkfifo(fifo.c_str(), 0600) != 0) {
        check(false, "Create test FIFO");
    } else {
        const pid_t child = fork();

        if (child == 0) {
            alarm(2);

            double value = 0.0;

            const bool accepted =
                radar::fileEntropy(fifo, value);

            _exit(accepted ? 1 : 0);
        }

        int status = 0;
        pid_t waited = -1;

        if (child > 0) {
            do {
                waited = waitpid(child, &status, 0);
            } while (waited < 0 && errno == EINTR);
        }

        check(
            child > 0 &&
            waited == child &&
            WIFEXITED(status) &&
            WEXITSTATUS(status) == 0,
            "Reject FIFO without blocking"
        );
    }


    // Verify expected and excluded file identities.
    const auto identityPath =
        std::filesystem::path(temp) / "identity.bin";

    {
        std::ofstream out(
            identityPath, std::ios::binary
        );
        out.write(uniform.data(), uniform.size());
        out.close();

        if (!out) {
            std::filesystem::remove_all(temp);
            return 1;
        }
    }

    struct stat expected{};

    if (stat(identityPath.c_str(), &expected) != 0) {
        std::filesystem::remove_all(temp);
        return 1;
    }

    check(
        radar::fileEntropy(
            identityPath, entropy, &expected
        ) && std::abs(entropy - 8.0) < 1e-9,
        "Accept matching file snapshot"
    );

    // Modify the same inode after taking its snapshot.
    {
        std::ofstream out(
            identityPath,
            std::ios::binary | std::ios::app
        );
        out << "SYNTHETIC_CHANGE";
        out.close();

        if (!out) {
            std::filesystem::remove_all(temp);
            return 1;
        }
    }

    check(
        !radar::fileEntropy(
            identityPath, entropy, &expected
        ),
        "Reject changed file metadata"
    );

    if (stat(identityPath.c_str(), &expected) != 0) {
        std::filesystem::remove_all(temp);
        return 1;
    }

    // Preserve the original inode to avoid inode reuse.
    const auto retained =
        std::filesystem::path(temp) / "retained.bin";

    std::filesystem::rename(identityPath, retained);

    {
        std::ofstream out(
            identityPath, std::ios::binary
        );
        out.write(uniform.data(), uniform.size());
        out.close();

        if (!out) {
            std::filesystem::remove_all(temp);
            return 1;
        }
    }

    check(
        !radar::fileEntropy(
            identityPath, entropy, &expected
        ),
        "Reject replaced file identity"
    );

    // Exclude an inode even through another filename.
    const auto hardlink =
        std::filesystem::path(temp) / "hardlink.bin";

    std::filesystem::create_hard_link(
        identityPath, hardlink
    );

    struct stat excluded{}, aliasInfo{};

    if (stat(identityPath.c_str(), &excluded) != 0 ||
        stat(hardlink.c_str(), &aliasInfo) != 0) {
        std::filesystem::remove_all(temp);
        return 1;
    }

    check(
        radar::sameEntropyIdentity(
            excluded, aliasInfo
        ) &&
        !radar::fileEntropy(
            hardlink, entropy,
            &aliasInfo, &excluded
        ),
        "Reject excluded hardlink identity"
    );

    std::filesystem::remove_all(temp);

    return failed ? 1 : 0;
}
