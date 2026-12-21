#pragma once

// Best-effort `#define` lookup for data tips (PDBs carry no macro information).
//
// Scans the current frame's source file and the headers it includes (to a bounded depth) for an object-like
// `#define NAME body`. No preprocessing: #if/#ifdef are not honoured, so the first textual definition wins.
// OS-free; file access goes through an injectable reader so unit tests can feed in-memory files.

#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace wdbg::macro {

struct MacroDef {
    std::string name;
    std::string body;  // trimmed, comments removed, line continuations joined
    int line = 0;      // 1-based
};

struct ScannedFile {
    std::vector<MacroDef> defines;
    struct Include {
        std::string path;
        bool angled = false;
    };
    std::vector<Include> includes;
};

struct MacroHit {
    std::string name;
    std::string body;       // as written (after following alias chains: the final body)
    std::string file;
    int line = 0;
    bool numeric = false;   // body parsed as an integer literal
    uint64_t value = 0;
    bool isUnsigned = false;
};

inline std::string_view TrimView(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return s;
}

inline bool IsIdentStart(char c) { return std::isalpha(static_cast<unsigned char>(c)) || c == '_'; }
inline bool IsIdentChar(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; }

// Strips // and /* */ comments (not inside string/char literals). `inBlock` carries a /* across lines.
inline std::string StripComments(std::string_view line, bool& inBlock) {
    std::string out;
    out.reserve(line.size());
    char quote = 0;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (inBlock) {
            if (c == '*' && i + 1 < line.size() && line[i + 1] == '/') {
                inBlock = false;
                ++i;
                out.push_back(' ');
            }
            continue;
        }
        if (quote) {
            out.push_back(c);
            if (c == '\\' && i + 1 < line.size()) {
                out.push_back(line[++i]);
            } else if (c == quote) {
                quote = 0;
            }
            continue;
        }
        if (c == '"' || c == '\'') {
            quote = c;
            out.push_back(c);
            continue;
        }
        if (c == '/' && i + 1 < line.size() && line[i + 1] == '/') break;
        if (c == '/' && i + 1 < line.size() && line[i + 1] == '*') {
            inBlock = true;
            ++i;
            continue;
        }
        out.push_back(c);
    }
    return out;
}

inline ScannedFile ScanText(std::string_view text) {
    ScannedFile out;
    bool inBlock = false;
    int lineNo = 0;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        std::string_view raw = text.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
        pos = (nl == std::string_view::npos) ? text.size() + 1 : nl + 1;
        ++lineNo;
        const int startLine = lineNo;

        std::string logical = StripComments(raw, inBlock);
        // Join backslash continuations.
        auto endsWithBackslash = [](const std::string& s) {
            std::string_view t = TrimView(s);
            return !t.empty() && t.back() == '\\';
        };
        while (endsWithBackslash(logical) && pos <= text.size()) {
            std::string_view t = TrimView(logical);
            logical = std::string(t.substr(0, t.size() - 1)) + " ";
            size_t nl2 = text.find('\n', pos);
            std::string_view raw2 =
                text.substr(pos, nl2 == std::string_view::npos ? std::string_view::npos : nl2 - pos);
            pos = (nl2 == std::string_view::npos) ? text.size() + 1 : nl2 + 1;
            ++lineNo;
            logical += StripComments(raw2, inBlock);
        }

        std::string_view s = TrimView(logical);
        if (s.empty() || s.front() != '#') continue;
        s.remove_prefix(1);
        s = TrimView(s);
        if (s.rfind("define", 0) == 0 && s.size() > 6 && std::isspace(static_cast<unsigned char>(s[6]))) {
            s.remove_prefix(6);
            s = TrimView(s);
            size_t n = 0;
            if (s.empty() || !IsIdentStart(s[0])) continue;
            while (n < s.size() && IsIdentChar(s[n])) ++n;
            if (n < s.size() && s[n] == '(') continue;  // function-like macro: not supported
            MacroDef d;
            d.name = std::string(s.substr(0, n));
            d.body = std::string(TrimView(s.substr(n)));
            d.line = startLine;
            out.defines.push_back(std::move(d));
        } else if (s.rfind("include", 0) == 0) {
            s.remove_prefix(7);
            s = TrimView(s);
            if (s.size() < 2) continue;
            char open = s[0];
            char close = open == '"' ? '"' : (open == '<' ? '>' : 0);
            if (!close) continue;
            size_t end = s.find(close, 1);
            if (end == std::string_view::npos) continue;
            out.includes.push_back({std::string(s.substr(1, end - 1)), open == '<'});
        }
    }
    return out;
}

// Parses an integer literal body such as `42`, `0x1F`, `(0xD3D12u)`, `-1`, `0b101`, `0755`, `100ULL`, `1'000`.
inline bool ParseIntegerLiteral(std::string_view body, uint64_t& outValue, bool& outUnsigned) {
    std::string_view s = TrimView(body);
    // Strip balanced outer parentheses.
    while (s.size() >= 2 && s.front() == '(' && s.back() == ')') s = TrimView(s.substr(1, s.size() - 2));
    bool neg = false;
    if (!s.empty() && (s.front() == '-' || s.front() == '+')) {
        neg = s.front() == '-';
        s = TrimView(s.substr(1));
        while (s.size() >= 2 && s.front() == '(' && s.back() == ')') s = TrimView(s.substr(1, s.size() - 2));
    }
    if (s.empty() || !std::isdigit(static_cast<unsigned char>(s.front()))) return false;

    unsigned base = 10;
    size_t i = 0;
    if (s.size() > 1 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        i = 2;
    } else if (s.size() > 1 && s[0] == '0' && (s[1] == 'b' || s[1] == 'B')) {
        base = 2;
        i = 2;
    } else if (s.size() > 1 && s[0] == '0') {
        base = 8;
        i = 1;
    }
    uint64_t v = 0;
    size_t digits = 0;
    for (; i < s.size(); ++i) {
        char c = s[i];
        if (c == '\'') continue;
        unsigned d = 0;
        if (c >= '0' && c <= '9') d = static_cast<unsigned>(c - '0');
        else if (c >= 'a' && c <= 'f') d = static_cast<unsigned>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = static_cast<unsigned>(c - 'A' + 10);
        else break;
        if (d >= base) {
            // `e`/`E` in a decimal literal (float exponent) or a stray digit: not an integer literal.
            if (base == 10 || base == 8) return false;
            break;
        }
        v = v * base + d;
        ++digits;
    }
    if (digits == 0 && base != 8) return false;
    // Suffix: u, l, ll, i64, in any order/case.
    bool isU = false;
    std::string_view suf = s.substr(i);
    for (size_t k = 0; k < suf.size(); ++k) {
        char c = static_cast<char>(std::tolower(static_cast<unsigned char>(suf[k])));
        if (c == 'u') {
            isU = true;
        } else if (c == 'l') {
        } else if (c == 'i' && suf.substr(k).size() >= 3 && suf.substr(k + 1, 2) == "64") {
            k += 2;
        } else {
            return false;  // '.', 'f', operators, ...: not a plain integer literal
        }
    }
    outValue = neg ? static_cast<uint64_t>(-static_cast<int64_t>(v)) : v;
    outUnsigned = isU || base != 10;
    return true;
}

class MacroScanner {
public:
    // Reads a file; returns false if it doesn't exist. `stamp` changes when the file does (mtime).
    using ReadFileFn = std::function<bool(const std::string& path, std::string& outText, int64_t& outStamp)>;
    // Cheap existence + stamp probe (no read). Returns false if the file doesn't exist.
    using StampFn = std::function<bool(const std::string& path, int64_t& outStamp)>;

    MacroScanner() : m_read(DefaultRead), m_stamp(DefaultStamp) {}
    MacroScanner(ReadFileFn read, StampFn stamp) : m_read(std::move(read)), m_stamp(std::move(stamp)) {}

    static constexpr int kMaxDepth = 3;
    static constexpr size_t kMaxFiles = 400;

    // `searchDirs`: extra directories for include resolution (e.g. the module's source directories).
    bool Find(const std::string& rootFile, const std::string& name, const std::vector<std::string>& searchDirs,
              MacroHit& out) {
        if (rootFile.empty() || name.empty() || !IsIdentStart(name[0])) return false;
        for (char c : name) {
            if (!IsIdentChar(c)) return false;
        }
        std::string curName = name;
        std::unordered_set<std::string> seenNames;
        MacroHit hit;
        bool any = false;
        // Follow alias chains: #define A B / #define B 4
        for (int hop = 0; hop < 4; ++hop) {
            if (!seenNames.insert(curName).second) break;
            MacroHit h;
            if (!FindOne(rootFile, curName, searchDirs, h)) break;
            if (!any) {
                hit = h;
                any = true;
            } else {
                hit.body = h.body;
            }
            std::string_view b = TrimView(h.body);
            bool isIdent = !b.empty() && IsIdentStart(b[0]);
            for (char c : b) isIdent = isIdent && IsIdentChar(c);
            if (!isIdent) break;
            curName = std::string(b);
        }
        if (!any) return false;
        hit.name = name;
        hit.numeric = ParseIntegerLiteral(hit.body, hit.value, hit.isUnsigned);
        out = std::move(hit);
        return true;
    }

private:
    struct CacheEntry {
        int64_t stamp = 0;
        ScannedFile scan;
    };

    static std::string DirOf(const std::string& p) {
        size_t s = p.find_last_of("\\/");
        return s == std::string::npos ? std::string() : p.substr(0, s);
    }
    static std::string Join(const std::string& dir, const std::string& rel) {
        if (dir.empty()) return rel;
        char last = dir.back();
        return (last == '\\' || last == '/') ? dir + rel : dir + "\\" + rel;
    }

    const ScannedFile* Load(const std::string& path) {
        int64_t stamp = 0;
        if (!m_stamp(path, stamp)) return nullptr;
        auto it = m_cache.find(path);
        if (it != m_cache.end() && it->second.stamp == stamp) return &it->second.scan;
        std::string text;
        if (!m_read(path, text, stamp)) return nullptr;
        CacheEntry& e = m_cache[path];
        e.stamp = stamp;
        e.scan = ScanText(text);
        return &e.scan;
    }

    std::string Resolve(const std::string& fromFile, const ScannedFile::Include& inc,
                        const std::vector<std::string>& searchDirs) {
        // Cached (including misses): probing every search dir for every include on every hover is too slow.
        const std::string key = (inc.angled ? "<" : DirOf(fromFile) + "|") + inc.path;
        if (auto it = m_resolveCache.find(key); it != m_resolveCache.end()) return it->second;
        std::string found;
        int64_t st = 0;
        if (!inc.angled) {
            std::string p = Join(DirOf(fromFile), inc.path);
            if (m_stamp(p, st)) found = p;
        }
        for (size_t i = 0; found.empty() && i < searchDirs.size(); ++i) {
            std::string p = Join(searchDirs[i], inc.path);
            if (m_stamp(p, st)) found = p;
        }
        m_resolveCache[key] = found;
        return found;
    }

    bool FindOne(const std::string& rootFile, const std::string& name, const std::vector<std::string>& searchDirs,
                 MacroHit& out) {
        // Breadth-first: the current file's own definitions beat its headers', nearer headers beat deeper ones.
        std::vector<std::pair<std::string, int>> queue{{rootFile, 0}};
        std::unordered_set<std::string> visited{rootFile};
        for (size_t qi = 0; qi < queue.size() && qi < kMaxFiles; ++qi) {
            const auto [file, depth] = queue[qi];
            const ScannedFile* sf = Load(file);
            if (!sf) continue;
            for (const auto& d : sf->defines) {
                if (d.name == name) {
                    out.body = d.body;
                    out.file = file;
                    out.line = d.line;
                    return true;
                }
            }
            if (depth >= kMaxDepth) continue;
            for (const auto& inc : sf->includes) {
                std::string r = Resolve(file, inc, searchDirs);
                if (!r.empty() && visited.insert(r).second) queue.emplace_back(r, depth + 1);
            }
        }
        return false;
    }

    static std::filesystem::path U8Path(const std::string& path) {
        return std::filesystem::path(std::u8string(path.begin(), path.end()));
    }
    static bool DefaultStamp(const std::string& path, int64_t& outStamp) {
        std::error_code ec;
        auto p = U8Path(path);
        if (!std::filesystem::is_regular_file(p, ec)) return false;
        auto t = std::filesystem::last_write_time(p, ec);
        if (ec) return false;
        outStamp = static_cast<int64_t>(t.time_since_epoch().count());
        return true;
    }
    static bool DefaultRead(const std::string& path, std::string& outText, int64_t& outStamp) {
        if (!DefaultStamp(path, outStamp)) return false;
        std::ifstream f(U8Path(path), std::ios::binary);
        if (!f) return false;
        std::ostringstream ss;
        ss << f.rdbuf();
        outText = ss.str();
        return true;
    }

    ReadFileFn m_read;
    StampFn m_stamp;
    std::unordered_map<std::string, CacheEntry> m_cache;
    std::unordered_map<std::string, std::string> m_resolveCache;
};

} // namespace wdbg::macro
