#pragma once

#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <sstream>
#include <string>
#include <variant>
#include <vector>

namespace wdbg {

class Json {
public:
    using Array = std::vector<Json>;
    using Object = std::map<std::string, Json>;

    enum class Kind { Null, Bool, Int, Double, String, Array, Object };

    Json() : m_val(std::monostate{}) {}
    Json(std::nullptr_t) : m_val(std::monostate{}) {}
    Json(bool b) : m_val(b) {}
    Json(int v) : m_val(static_cast<int64_t>(v)) {}
    Json(uint32_t v) : m_val(static_cast<int64_t>(v)) {}
    Json(int64_t v) : m_val(v) {}
    Json(uint64_t v) : m_val(static_cast<int64_t>(v)) {}
    Json(double v) : m_val(v) {}
    Json(const char* s) : m_val(std::string(s ? s : "")) {}
    Json(std::string s) : m_val(std::move(s)) {}
    Json(Array a) : m_val(std::move(a)) {}
    Json(Object o) : m_val(std::move(o)) {}

    static Json MakeArray() { return Json(Array{}); }
    static Json MakeObject() { return Json(Object{}); }

    bool IsNull() const { return std::holds_alternative<std::monostate>(m_val); }
    bool IsBool() const { return std::holds_alternative<bool>(m_val); }
    bool IsInt() const { return std::holds_alternative<int64_t>(m_val); }
    bool IsDouble() const { return std::holds_alternative<double>(m_val); }
    bool IsNumber() const { return IsInt() || IsDouble(); }
    bool IsString() const { return std::holds_alternative<std::string>(m_val); }
    bool IsArray() const { return std::holds_alternative<Array>(m_val); }
    bool IsObject() const { return std::holds_alternative<Object>(m_val); }

    bool AsBool(bool def = false) const { return IsBool() ? std::get<bool>(m_val) : def; }
    int64_t AsInt(int64_t def = 0) const {
        if (IsInt()) return std::get<int64_t>(m_val);
        if (IsDouble()) return static_cast<int64_t>(std::get<double>(m_val));
        return def;
    }
    double AsDouble(double def = 0.0) const {
        if (IsDouble()) return std::get<double>(m_val);
        if (IsInt()) return static_cast<double>(std::get<int64_t>(m_val));
        return def;
    }
    const std::string& AsString() const {
        static const std::string kEmpty;
        return IsString() ? std::get<std::string>(m_val) : kEmpty;
    }
    std::string AsStringOr(const std::string& def) const {
        return IsString() ? std::get<std::string>(m_val) : def;
    }
    const Array& AsArray() const {
        static const Array kEmpty;
        return IsArray() ? std::get<Array>(m_val) : kEmpty;
    }
    Array& AsArrayMut() {
        if (!IsArray()) m_val = Array{};
        return std::get<Array>(m_val);
    }
    const Object& AsObject() const {
        static const Object kEmpty;
        return IsObject() ? std::get<Object>(m_val) : kEmpty;
    }
    Object& AsObjectMut() {
        if (!IsObject()) m_val = Object{};
        return std::get<Object>(m_val);
    }

    Json& operator[](const std::string& key) {
        return AsObjectMut()[key];
    }

    const Json* Find(const std::string& key) const {
        if (!IsObject()) return nullptr;
        const auto& obj = std::get<Object>(m_val);
        auto it = obj.find(key);
        return (it != obj.end()) ? &it->second : nullptr;
    }

    bool Contains(const std::string& key) const {
        return Find(key) != nullptr;
    }

    void PushBack(Json v) {
        AsArrayMut().push_back(std::move(v));
    }

    std::string Dump() const {
        std::string out;
        DumpTo(out);
        return out;
    }

    static bool Parse(const std::string& input, Json& out) {
        Parser p(input);
        if (!p.ParseValue(out)) return false;
        p.SkipWs();
        return p.pos == p.s.size();
    }

private:
    static void EscapeString(const std::string& s, std::string& out) {
        out.push_back('"');
        for (unsigned char c : s) {
            switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
            }
        }
        out.push_back('"');
    }

    void DumpTo(std::string& out) const {
        if (IsNull()) {
            out += "null";
        } else if (IsBool()) {
            out += std::get<bool>(m_val) ? "true" : "false";
        } else if (IsInt()) {
            out += std::to_string(std::get<int64_t>(m_val));
        } else if (IsDouble()) {
            double d = std::get<double>(m_val);
            if (!std::isfinite(d)) {
                out += "null";
            } else {
                char buf[64];
                std::snprintf(buf, sizeof(buf), "%.17g", d);
                out += buf;
            }
        } else if (IsString()) {
            EscapeString(std::get<std::string>(m_val), out);
        } else if (IsArray()) {
            out.push_back('[');
            const auto& arr = std::get<Array>(m_val);
            for (size_t i = 0; i < arr.size(); ++i) {
                if (i > 0) out.push_back(',');
                arr[i].DumpTo(out);
            }
            out.push_back(']');
        } else if (IsObject()) {
            out.push_back('{');
            const auto& obj = std::get<Object>(m_val);
            bool first = true;
            for (const auto& [k, v] : obj) {
                if (!first) out.push_back(',');
                first = false;
                EscapeString(k, out);
                out.push_back(':');
                v.DumpTo(out);
            }
            out.push_back('}');
        }
    }

    struct Parser {
        const std::string& s;
        size_t pos = 0;

        explicit Parser(const std::string& str) : s(str) {}

        void SkipWs() {
            while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n')) {
                ++pos;
            }
        }

        bool ParseValue(Json& out) {
            SkipWs();
            if (pos >= s.size()) return false;
            char c = s[pos];
            if (c == 'n') return ParseLiteral("null", Json(nullptr), out);
            if (c == 't') return ParseLiteral("true", Json(true), out);
            if (c == 'f') return ParseLiteral("false", Json(false), out);
            if (c == '"') {
                std::string str;
                if (!ParseString(str)) return false;
                out = Json(std::move(str));
                return true;
            }
            if (c == '[') return ParseArray(out);
            if (c == '{') return ParseObject(out);
            if (c == '-' || (c >= '0' && c <= '9')) return ParseNumber(out);
            return false;
        }

        bool ParseLiteral(const char* lit, Json val, Json& out) {
            size_t len = std::strlen(lit);
            if (s.compare(pos, len, lit) != 0) return false;
            pos += len;
            out = std::move(val);
            return true;
        }

        bool ParseString(std::string& out) {
            if (pos >= s.size() || s[pos] != '"') return false;
            ++pos;
            out.clear();
            while (pos < s.size()) {
                char c = s[pos++];
                if (c == '"') return true;
                if (c == '\\') {
                    if (pos >= s.size()) return false;
                    char e = s[pos++];
                    switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (pos + 4 > s.size()) return false;
                        auto parseHex4 = [&](unsigned& outVal) -> bool {
                            outVal = 0;
                            for (int i = 0; i < 4; ++i) {
                                char h = s[pos++];
                                outVal <<= 4;
                                if (h >= '0' && h <= '9') outVal |= static_cast<unsigned>(h - '0');
                                else if (h >= 'a' && h <= 'f') outVal |= static_cast<unsigned>(10 + h - 'a');
                                else if (h >= 'A' && h <= 'F') outVal |= static_cast<unsigned>(10 + h - 'A');
                                else return false;
                            }
                            return true;
                        };
                        unsigned code = 0;
                        if (!parseHex4(code)) return false;
                        // Decode UTF-16 surrogate pair (\uD800..\uDBFF followed by \uDC00..\uDFFF)
                        if (code >= 0xD800 && code <= 0xDBFF && pos + 6 <= s.size() &&
                            s[pos] == '\\' && s[pos + 1] == 'u') {
                            size_t savedPos = pos;
                            pos += 2;
                            unsigned low = 0;
                            if (parseHex4(low) && low >= 0xDC00 && low <= 0xDFFF) {
                                code = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                            } else {
                                pos = savedPos;
                            }
                        }
                        if (code < 0x80) {
                            out.push_back(static_cast<char>(code));
                        } else if (code < 0x800) {
                            out.push_back(static_cast<char>(0xC0 | (code >> 6)));
                            out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                        } else if (code < 0x10000) {
                            out.push_back(static_cast<char>(0xE0 | (code >> 12)));
                            out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                        } else {
                            out.push_back(static_cast<char>(0xF0 | (code >> 18)));
                            out.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                        }
                        break;
                    }
                    default:
                        return false;
                    }
                } else {
                    out.push_back(c);
                }
            }
            return false;
        }

        bool ParseNumber(Json& out) {
            size_t start = pos;
            if (s[pos] == '-') ++pos;
            bool isFloat = false;
            if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) return false;
            while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) ++pos;
            if (pos < s.size() && s[pos] == '.') {
                isFloat = true;
                ++pos;
                if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) return false;
                while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) ++pos;
            }
            if (pos < s.size() && (s[pos] == 'e' || s[pos] == 'E')) {
                isFloat = true;
                ++pos;
                if (pos < s.size() && (s[pos] == '+' || s[pos] == '-')) ++pos;
                if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) return false;
                while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) ++pos;
            }
            std::string numStr = s.substr(start, pos - start);
            if (isFloat) {
                out = Json(std::strtod(numStr.c_str(), nullptr));
            } else {
                out = Json(static_cast<int64_t>(std::strtoll(numStr.c_str(), nullptr, 10)));
            }
            return true;
        }

        bool ParseArray(Json& out) {
            ++pos; // '['
            Array arr;
            SkipWs();
            if (pos < s.size() && s[pos] == ']') {
                ++pos;
                out = Json(std::move(arr));
                return true;
            }
            while (true) {
                Json elem;
                if (!ParseValue(elem)) return false;
                arr.push_back(std::move(elem));
                SkipWs();
                if (pos >= s.size()) return false;
                if (s[pos] == ']') {
                    ++pos;
                    out = Json(std::move(arr));
                    return true;
                }
                if (s[pos] != ',') return false;
                ++pos;
            }
        }

        bool ParseObject(Json& out) {
            ++pos; // '{'
            Object obj;
            SkipWs();
            if (pos < s.size() && s[pos] == '}') {
                ++pos;
                out = Json(std::move(obj));
                return true;
            }
            while (true) {
                SkipWs();
                std::string key;
                if (!ParseString(key)) return false;
                SkipWs();
                if (pos >= s.size() || s[pos] != ':') return false;
                ++pos;
                Json val;
                if (!ParseValue(val)) return false;
                obj[std::move(key)] = std::move(val);
                SkipWs();
                if (pos >= s.size()) return false;
                if (s[pos] == '}') {
                    ++pos;
                    out = Json(std::move(obj));
                    return true;
                }
                if (s[pos] != ',') return false;
                ++pos;
            }
        }
    };

    std::variant<std::monostate, bool, int64_t, double, std::string, Array, Object> m_val;
};

} // namespace wdbg
