#pragma once

#include "adapter_traits.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <io.h>
#include <mutex>
#include <string>

namespace wdbg {

// -----------------------------------------------------------------------------
// Standard DAP Content-Length Framing over stdin / stdout
// -----------------------------------------------------------------------------
template <typename Traits>
class StdioDapTransport {
public:
    void Init() {
        _setmode(_fileno(stdin), _O_BINARY);
        _setmode(_fileno(stdout), _O_BINARY);
    }

    bool ReadMessage(Json& outMsg) {
        int contentLength = -1;
        std::string line;

        while (true) {
            line.clear();
            int ch = 0;
            while ((ch = std::fgetc(stdin)) != EOF) {
                if (ch == '\n') break;
                if (ch != '\r') line.push_back(static_cast<char>(ch));
            }
            if (ch == EOF && line.empty()) {
                return false;
            }
            if (line.empty()) {
                if (contentLength >= 0) break;
                continue;
            }
            const std::string prefix = "Content-Length:";
            if (line.size() >= prefix.size() && _strnicmp(line.c_str(), prefix.c_str(), prefix.size()) == 0) {
                contentLength = std::atoi(line.c_str() + prefix.size());
            }
        }

        if (contentLength <= 0 || contentLength > 32 * 1024 * 1024) {
            return false;
        }

        std::string body(static_cast<size_t>(contentLength), '\0');
        size_t readTotal = 0;
        while (readTotal < static_cast<size_t>(contentLength)) {
            size_t n = std::fread(body.data() + readTotal, 1, static_cast<size_t>(contentLength) - readTotal, stdin);
            if (n == 0) return false;
            readTotal += n;
        }

        return Json::Parse(body, outMsg);
    }

    void WriteMessage(const Json& msg) {
        std::string body = msg.Dump();
        std::string header = "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n";

        std::lock_guard<std::mutex> lk(m_stdoutMtx);
        std::fwrite(header.data(), 1, header.size(), stdout);
        std::fwrite(body.data(), 1, body.size(), stdout);
        std::fflush(stdout);
    }

private:
    std::mutex m_stdoutMtx;
};

} // namespace wdbg
