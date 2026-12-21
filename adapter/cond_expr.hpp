#pragma once

// Breakpoint condition / hit-condition / logpoint evaluation. OS-free and DIA-free (unit-tested in isolation).
//
// Conditions are C-like expressions over literals and debuggee names:
//   literals   42  0x1F  0b101  017  10u  5ull  1.5  'A'  true  false  nullptr
//   names      i  this->m_count  rec.vertexCount  pso->rtvFormats[0]  FAKE_TOPO_TRI  Ns::kMax  FAKE_MAGIC
//   unary      !  -  +  ~
//   binary     * / %  + -  << >>  < <= > >=  == !=  &  ^  |  &&  ||   (C precedence, && || short-circuit)
//   grouping   ( )
// Names (with their member/index chain) are resolved through a callback, so this header never sees DIA.
// Not supported (reported as a parse error): function calls, casts, assignment, ?:, string comparison.

#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace wdbg::cond {

// A scalar C value. Integers are kept as 64-bit patterns normalised to `size` bytes (4 or 8 after promotion).
struct Value {
    enum class Kind : uint8_t { Int, Float };
    Kind kind = Kind::Int;
    bool isSigned = true;
    uint8_t size = 4;
    uint64_t bits = 0;
    double f = 0.0;

    static Value Int(int64_t v, uint8_t size = 4) {
        Value r;
        r.isSigned = true;
        r.size = size;
        r.bits = static_cast<uint64_t>(v);
        return r.Normalized();
    }
    static Value UInt(uint64_t v, uint8_t size = 4) {
        Value r;
        r.isSigned = false;
        r.size = size;
        r.bits = v;
        return r.Normalized();
    }
    static Value Float(double v) {
        Value r;
        r.kind = Kind::Float;
        r.size = 8;
        r.f = v;
        return r;
    }
    static Value Bool(bool b) { return Int(b ? 1 : 0, 4); }

    bool IsFloat() const { return kind == Kind::Float; }
    int64_t AsI64() const { return static_cast<int64_t>(bits); }
    double AsDouble() const {
        if (IsFloat()) return f;
        return isSigned ? static_cast<double>(AsI64()) : static_cast<double>(bits);
    }
    bool Truthy() const { return IsFloat() ? (f != 0.0) : (bits != 0); }

    // Integral promotion: anything narrower than int becomes a (signed) int.
    Value Promoted() const {
        if (IsFloat()) return *this;
        if (size < 4) {
            Value r = *this;
            r.size = 4;
            r.isSigned = true;
            return r.Normalized();
        }
        return *this;
    }

    // Keep `bits` as the sign-/zero-extension of the low `size` bytes.
    Value Normalized() const {
        if (IsFloat() || size >= 8) return *this;
        Value r = *this;
        const unsigned nbits = size * 8u;
        const uint64_t mask = (1ULL << nbits) - 1ULL;
        uint64_t v = bits & mask;
        if (isSigned && (v & (1ULL << (nbits - 1)))) v |= ~mask;
        r.bits = v;
        return r;
    }

    std::string ToString() const {
        if (IsFloat()) {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%.12g", f);
            return buf;
        }
        return isSigned ? std::to_string(AsI64()) : std::to_string(bits);
    }
};

// Resolves a name path such as `this->m_x.y[2]` to a scalar. Returns false and fills `err` if it can't.
using ResolveFn = std::function<bool(const std::string& path, Value& out, std::string& err)>;

namespace detail {

enum class Tok : uint8_t { End, Num, Name, Op, LParen, RParen };

struct Token {
    Tok kind = Tok::End;
    std::string text;  // Name: the whole path; Op: the operator
    Value num;         // Num
    size_t pos = 0;
};

inline bool IsIdStart(char c) { return std::isalpha(static_cast<unsigned char>(c)) || c == '_'; }
inline bool IsId(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; }

class Lexer {
public:
    explicit Lexer(std::string_view s) : m_s(s) {}

    bool Run(std::vector<Token>& out, std::string& err) {
        while (true) {
            SkipWs();
            Token t;
            t.pos = m_i;
            if (m_i >= m_s.size()) {
                t.kind = Tok::End;
                out.push_back(t);
                return true;
            }
            const char c = m_s[m_i];
            if (std::isdigit(static_cast<unsigned char>(c)) ||
                (c == '.' && m_i + 1 < m_s.size() && std::isdigit(static_cast<unsigned char>(m_s[m_i + 1])))) {
                if (!Number(t, err)) return false;
            } else if (c == '\'') {
                if (!CharLit(t, err)) return false;
            } else if (IsIdStart(c)) {
                if (!NamePath(t, err)) return false;
            } else if (c == '(') {
                t.kind = Tok::LParen;
                ++m_i;
            } else if (c == ')') {
                t.kind = Tok::RParen;
                ++m_i;
            } else {
                static const char* kOps[] = {"<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "*", "/", "%", "+",
                                             "-",  "<",  ">",  "&",  "^",  "|",  "!",  "~"};
                bool matched = false;
                for (const char* op : kOps) {
                    std::string_view o(op);
                    if (m_s.substr(m_i, o.size()) == o) {
                        t.kind = Tok::Op;
                        t.text = std::string(o);
                        m_i += o.size();
                        matched = true;
                        break;
                    }
                }
                if (!matched) {
                    if (c == '=') {
                        err = "assignment is not supported in a condition (use ==)";
                    } else if (c == '"') {
                        err = "string literals are not supported in a condition";
                    } else if (c == '?') {
                        err = "?: is not supported in a condition";
                    } else {
                        err = std::string("unexpected character '") + c + "'";
                    }
                    return false;
                }
            }
            out.push_back(std::move(t));
        }
    }

private:
    void SkipWs() {
        while (m_i < m_s.size() && std::isspace(static_cast<unsigned char>(m_s[m_i]))) ++m_i;
    }

    bool Number(Token& t, std::string& err) {
        const size_t start = m_i;
        // Float literal?
        size_t j = m_i;
        bool hexOrBin = (j + 1 < m_s.size() && m_s[j] == '0' &&
                         (m_s[j + 1] == 'x' || m_s[j + 1] == 'X' || m_s[j + 1] == 'b' || m_s[j + 1] == 'B'));
        if (!hexOrBin) {
            while (j < m_s.size() && (std::isdigit(static_cast<unsigned char>(m_s[j])) || m_s[j] == '\'')) ++j;
            if (j < m_s.size() && (m_s[j] == '.' || m_s[j] == 'e' || m_s[j] == 'E')) {
                std::string lit;
                for (size_t k = start; k < m_s.size(); ++k) {
                    char c = m_s[k];
                    if (std::isdigit(static_cast<unsigned char>(c)) || c == '.' ||
                        ((c == 'e' || c == 'E')) ||
                        ((c == '+' || c == '-') && k > start && (m_s[k - 1] == 'e' || m_s[k - 1] == 'E'))) {
                        lit.push_back(c);
                        continue;
                    }
                    break;
                }
                m_i = start + lit.size();
                if (m_i < m_s.size() && (m_s[m_i] == 'f' || m_s[m_i] == 'F' || m_s[m_i] == 'l' || m_s[m_i] == 'L')) {
                    ++m_i;
                }
                char* end = nullptr;
                double d = std::strtod(lit.c_str(), &end);
                if (!end || *end != '\0') {
                    err = "bad floating-point literal '" + lit + "'";
                    return false;
                }
                t.kind = Tok::Num;
                t.num = Value::Float(d);
                return true;
            }
        }
        unsigned base = 10;
        if (hexOrBin) {
            base = (m_s[m_i + 1] == 'x' || m_s[m_i + 1] == 'X') ? 16 : 2;
            m_i += 2;
        } else if (m_s[m_i] == '0' && m_i + 1 < m_s.size() && std::isdigit(static_cast<unsigned char>(m_s[m_i + 1]))) {
            base = 8;
            ++m_i;
        }
        uint64_t v = 0;
        size_t digits = 0;
        bool overflow = false;
        while (m_i < m_s.size()) {
            char c = m_s[m_i];
            if (c == '\'') {
                ++m_i;
                continue;
            }
            unsigned d = 0;
            if (c >= '0' && c <= '9') d = static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') d = static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') d = static_cast<unsigned>(c - 'A' + 10);
            else break;
            if (d >= base) break;
            if (v > (UINT64_MAX - d) / base) overflow = true;
            v = v * base + d;
            ++digits;
            ++m_i;
        }
        if (digits == 0 && base != 8) {
            err = "bad integer literal";
            return false;
        }
        if (overflow) {
            err = "integer literal is too large";
            return false;
        }
        bool u = false;
        int l = 0;
        while (m_i < m_s.size()) {
            char c = static_cast<char>(std::tolower(static_cast<unsigned char>(m_s[m_i])));
            if (c == 'u') {
                u = true;
                ++m_i;
            } else if (c == 'l') {
                ++l;
                ++m_i;
            } else if (c == 'i' && m_s.substr(m_i + 1, 2) == "64") {
                l = 2;
                m_i += 3;
            } else {
                break;
            }
        }
        if (m_i < m_s.size() && IsId(m_s[m_i])) {
            err = "bad integer literal '" + std::string(m_s.substr(start, m_i - start + 1)) + "'";
            return false;
        }
        // C++ literal typing (int, unsigned for non-decimal, long long, unsigned long long). `long` is 32-bit.
        const bool decimal = (base == 10);
        t.kind = Tok::Num;
        if (!u && l < 2 && v <= 0x7FFFFFFFull) t.num = Value::Int(static_cast<int64_t>(v), 4);
        else if ((u || !decimal) && l < 2 && v <= 0xFFFFFFFFull) t.num = Value::UInt(v, 4);
        else if (!u && v <= 0x7FFFFFFFFFFFFFFFull) t.num = Value::Int(static_cast<int64_t>(v), 8);
        else t.num = Value::UInt(v, 8);
        return true;
    }

    bool CharLit(Token& t, std::string& err) {
        ++m_i;  // opening '
        if (m_i >= m_s.size()) {
            err = "unterminated character literal";
            return false;
        }
        int c = static_cast<unsigned char>(m_s[m_i++]);
        if (c == '\\') {
            if (m_i >= m_s.size()) {
                err = "unterminated character literal";
                return false;
            }
            char e = m_s[m_i++];
            switch (e) {
            case 'n': c = '\n'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            case '0': c = 0; break;
            case '\\': c = '\\'; break;
            case '\'': c = '\''; break;
            case '"': c = '"'; break;
            default:
                err = std::string("unsupported escape '\\") + e + "'";
                return false;
            }
        }
        if (m_i >= m_s.size() || m_s[m_i] != '\'') {
            err = "unterminated character literal";
            return false;
        }
        ++m_i;
        t.kind = Tok::Num;
        t.num = Value::Int(static_cast<signed char>(c), 4);
        return true;
    }

    // identifier ( '::' identifier )* ( '.' ident | '->' ident | '[' balanced ']' )*
    bool NamePath(Token& t, std::string& err) {
        std::string path;
        auto ident = [&]() {
            size_t s = m_i;
            while (m_i < m_s.size() && IsId(m_s[m_i])) ++m_i;
            path.append(m_s.substr(s, m_i - s));
        };
        ident();
        while (m_s.substr(m_i, 2) == "::" && m_i + 2 < m_s.size() && IsIdStart(m_s[m_i + 2])) {
            path += "::";
            m_i += 2;
            ident();
        }
        while (true) {
            size_t save = m_i;
            SkipWs();
            if (m_i < m_s.size() && m_s[m_i] == '.' ) {
                ++m_i;
                SkipWs();
                if (m_i >= m_s.size() || !IsIdStart(m_s[m_i])) {
                    err = "expected a member name after '.'";
                    return false;
                }
                path += '.';
                ident();
            } else if (m_s.substr(m_i, 2) == "->") {
                m_i += 2;
                SkipWs();
                if (m_i >= m_s.size() || !IsIdStart(m_s[m_i])) {
                    err = "expected a member name after '->'";
                    return false;
                }
                path += "->";
                ident();
            } else if (m_i < m_s.size() && m_s[m_i] == '[') {
                int depth = 0;
                size_t s = m_i;
                for (; m_i < m_s.size(); ++m_i) {
                    if (m_s[m_i] == '[') ++depth;
                    else if (m_s[m_i] == ']' && --depth == 0) break;
                }
                if (m_i >= m_s.size()) {
                    err = "missing ']'";
                    return false;
                }
                ++m_i;
                for (char c : m_s.substr(s, m_i - s)) {
                    if (!std::isspace(static_cast<unsigned char>(c))) path.push_back(c);
                }
            } else {
                m_i = save;
                break;
            }
        }
        SkipWs();
        if (m_i < m_s.size() && m_s[m_i] == '(') {
            err = "function calls are not supported in a condition ('" + path + "(...)')";
            return false;
        }
        t.kind = Tok::Name;
        t.text = std::move(path);
        return true;
    }

    std::string_view m_s;
    size_t m_i = 0;
};

struct Node {
    enum class Kind : uint8_t { Num, Name, Unary, Binary };
    Kind kind = Kind::Num;
    std::string op;    // Unary/Binary operator, or Name path
    Value num;
    std::unique_ptr<Node> a, b;
};

inline int BinaryPrec(const std::string& op) {
    if (op == "||") return 1;
    if (op == "&&") return 2;
    if (op == "|") return 3;
    if (op == "^") return 4;
    if (op == "&") return 5;
    if (op == "==" || op == "!=") return 6;
    if (op == "<" || op == "<=" || op == ">" || op == ">=") return 7;
    if (op == "<<" || op == ">>") return 8;
    if (op == "+" || op == "-") return 9;
    if (op == "*" || op == "/" || op == "%") return 10;
    return 0;
}

class Parser {
public:
    explicit Parser(std::vector<Token> toks) : m_t(std::move(toks)) {}

    std::unique_ptr<Node> Parse(std::string& err) {
        auto n = Expr(1, err);
        if (!n) return nullptr;
        if (Peek().kind != Tok::End) {
            err = "unexpected '" + Describe(Peek()) + "'";
            return nullptr;
        }
        return n;
    }

private:
    const Token& Peek() const { return m_t[m_i]; }
    static std::string Describe(const Token& t) {
        switch (t.kind) {
        case Tok::End: return "end of expression";
        case Tok::Num: return t.num.ToString();
        case Tok::Name: return t.text;
        case Tok::Op: return t.text;
        case Tok::LParen: return "(";
        case Tok::RParen: return ")";
        }
        return "?";
    }

    std::unique_ptr<Node> Primary(std::string& err) {
        const Token& t = Peek();
        if (t.kind == Tok::Num) {
            auto n = std::make_unique<Node>();
            n->kind = Node::Kind::Num;
            n->num = t.num;
            ++m_i;
            return n;
        }
        if (t.kind == Tok::Name) {
            auto n = std::make_unique<Node>();
            if (t.text == "true" || t.text == "false") {
                n->kind = Node::Kind::Num;
                n->num = Value::Bool(t.text == "true");
            } else if (t.text == "nullptr" || t.text == "NULL") {
                n->kind = Node::Kind::Num;
                n->num = Value::UInt(0, 8);
            } else {
                n->kind = Node::Kind::Name;
                n->op = t.text;
            }
            ++m_i;
            return n;
        }
        if (t.kind == Tok::LParen) {
            ++m_i;
            auto n = Expr(1, err);
            if (!n) return nullptr;
            if (Peek().kind != Tok::RParen) {
                err = "missing ')'";
                return nullptr;
            }
            ++m_i;
            return n;
        }
        // Unary `*` / `&` on a name (`*p == 3`, `**pp`, `&x == p`, `*p->m_next`): fold into the name path, so the
        // resolver (SymbolManager::EvaluateExpression, which understands leading `*`/`&`) does the dereference.
        if (t.kind == Tok::Op && (t.text == "*" || t.text == "&")) {
            std::string op = t.text;
            ++m_i;
            auto operand = Primary(err);
            if (!operand) return nullptr;
            if (operand->kind != Node::Kind::Name) {
                err = "unary '" + op + "' applies only to a name (e.g. *p, &x)";
                return nullptr;
            }
            operand->op = op + operand->op;
            return operand;
        }
        if (t.kind == Tok::Op && (t.text == "!" || t.text == "-" || t.text == "+" || t.text == "~")) {
            std::string op = t.text;
            ++m_i;
            auto operand = Primary(err);
            if (!operand) return nullptr;
            auto n = std::make_unique<Node>();
            n->kind = Node::Kind::Unary;
            n->op = op;
            n->a = std::move(operand);
            return n;
        }
        err = (t.kind == Tok::End) ? "incomplete expression" : ("unexpected '" + Describe(t) + "'");
        return nullptr;
    }

    // Precedence climbing; all binary operators are left-associative.
    std::unique_ptr<Node> Expr(int minPrec, std::string& err) {
        auto lhs = Primary(err);
        if (!lhs) return nullptr;
        while (true) {
            const Token& t = Peek();
            if (t.kind != Tok::Op) break;
            int prec = BinaryPrec(t.text);
            if (prec == 0 || prec < minPrec) break;
            std::string op = t.text;
            ++m_i;
            auto rhs = Expr(prec + 1, err);
            if (!rhs) return nullptr;
            auto n = std::make_unique<Node>();
            n->kind = Node::Kind::Binary;
            n->op = op;
            n->a = std::move(lhs);
            n->b = std::move(rhs);
            lhs = std::move(n);
        }
        return lhs;
    }

    std::vector<Token> m_t;
    size_t m_i = 0;
};

// Usual arithmetic conversions on two promoted operands.
inline void Common(Value& x, Value& y) {
    x = x.Promoted();
    y = y.Promoted();
    if (x.IsFloat() || y.IsFloat()) {
        x = Value::Float(x.AsDouble());
        y = Value::Float(y.AsDouble());
        return;
    }
    const uint8_t size = x.size > y.size ? x.size : y.size;
    bool isSigned;
    if (x.isSigned == y.isSigned) {
        isSigned = x.isSigned;
    } else {
        const Value& u = x.isSigned ? y : x;
        const Value& s = x.isSigned ? x : y;
        isSigned = !(u.size >= s.size);
    }
    x.size = y.size = size;
    x.isSigned = y.isSigned = isSigned;
    x = x.Normalized();
    y = y.Normalized();
}

inline bool Eval(const Node& n, const ResolveFn& resolve, Value& out, std::string& err) {
    switch (n.kind) {
    case Node::Kind::Num:
        out = n.num;
        return true;
    case Node::Kind::Name:
        if (!resolve) {
            err = "cannot resolve '" + n.op + "'";
            return false;
        }
        return resolve(n.op, out, err);
    case Node::Kind::Unary: {
        Value v;
        if (!Eval(*n.a, resolve, v, err)) return false;
        v = v.Promoted();
        if (n.op == "!") {
            out = Value::Bool(!v.Truthy());
        } else if (n.op == "+") {
            out = v;
        } else if (n.op == "-") {
            if (v.IsFloat()) out = Value::Float(-v.f);
            else {
                out = v;
                out.bits = 0 - v.bits;
                out = out.Normalized();
            }
        } else {  // ~
            if (v.IsFloat()) {
                err = "'~' needs an integer operand";
                return false;
            }
            out = v;
            out.bits = ~v.bits;
            out = out.Normalized();
        }
        return true;
    }
    case Node::Kind::Binary: {
        Value x;
        if (!Eval(*n.a, resolve, x, err)) return false;
        if (n.op == "&&" || n.op == "||") {
            const bool lt = x.Truthy();
            if (n.op == "&&" && !lt) {
                out = Value::Bool(false);
                return true;
            }
            if (n.op == "||" && lt) {
                out = Value::Bool(true);
                return true;
            }
            Value y;
            if (!Eval(*n.b, resolve, y, err)) return false;
            out = Value::Bool(y.Truthy());
            return true;
        }
        Value y;
        if (!Eval(*n.b, resolve, y, err)) return false;

        if (n.op == "<<" || n.op == ">>") {
            x = x.Promoted();
            y = y.Promoted();
            if (x.IsFloat() || y.IsFloat()) {
                err = "'" + n.op + "' needs integer operands";
                return false;
            }
            const uint64_t sh = y.bits & 63u;
            out = x;
            if (n.op == "<<") out.bits = x.bits << sh;
            else out.bits = x.isSigned ? static_cast<uint64_t>(x.AsI64() >> sh) : (x.bits >> sh);
            out = out.Normalized();
            return true;
        }

        Common(x, y);
        const std::string& op = n.op;
        if (x.IsFloat()) {
            const double a = x.f, b = y.f;
            if (op == "+") out = Value::Float(a + b);
            else if (op == "-") out = Value::Float(a - b);
            else if (op == "*") out = Value::Float(a * b);
            else if (op == "/") out = Value::Float(a / b);
            else if (op == "<") out = Value::Bool(a < b);
            else if (op == "<=") out = Value::Bool(a <= b);
            else if (op == ">") out = Value::Bool(a > b);
            else if (op == ">=") out = Value::Bool(a >= b);
            else if (op == "==") out = Value::Bool(a == b);
            else if (op == "!=") out = Value::Bool(a != b);
            else {
                err = "'" + op + "' needs integer operands";
                return false;
            }
            return true;
        }
        const bool sg = x.isSigned;
        const int64_t sa = x.AsI64(), sb = y.AsI64();
        const uint64_t ua = x.bits, ub = y.bits;
        Value r = x;
        if (op == "+") r.bits = ua + ub;
        else if (op == "-") r.bits = ua - ub;
        else if (op == "*") r.bits = ua * ub;
        else if (op == "/" || op == "%") {
            if (ub == 0) {
                err = "division by zero";
                return false;
            }
            if (sg) {
                if (sb == -1) r.bits = (op == "/") ? (0 - ua) : 0;  // avoid INT64_MIN / -1 trap
                else r.bits = static_cast<uint64_t>(op == "/" ? sa / sb : sa % sb);
            } else {
                r.bits = (op == "/") ? ua / ub : ua % ub;
            }
        } else if (op == "&") r.bits = ua & ub;
        else if (op == "|") r.bits = ua | ub;
        else if (op == "^") r.bits = ua ^ ub;
        else if (op == "<") { out = Value::Bool(sg ? sa < sb : ua < ub); return true; }
        else if (op == "<=") { out = Value::Bool(sg ? sa <= sb : ua <= ub); return true; }
        else if (op == ">") { out = Value::Bool(sg ? sa > sb : ua > ub); return true; }
        else if (op == ">=") { out = Value::Bool(sg ? sa >= sb : ua >= ub); return true; }
        else if (op == "==") { out = Value::Bool(ua == ub); return true; }
        else if (op == "!=") { out = Value::Bool(ua != ub); return true; }
        else {
            err = "unsupported operator '" + op + "'";
            return false;
        }
        out = r.Normalized();
        return true;
    }
    }
    err = "internal error";
    return false;
}

} // namespace detail

// A parsed condition. Parse once at setBreakpoints time, evaluate on every hit.
class Expression {
public:
    bool Parse(std::string_view text, std::string& err) {
        m_root.reset();
        std::vector<detail::Token> toks;
        detail::Lexer lx(text);
        if (!lx.Run(toks, err)) return false;
        detail::Parser p(std::move(toks));
        m_root = p.Parse(err);
        return m_root != nullptr;
    }
    bool Valid() const { return m_root != nullptr; }
    bool Evaluate(const ResolveFn& resolve, Value& out, std::string& err) const {
        if (!m_root) {
            err = "no expression";
            return false;
        }
        return detail::Eval(*m_root, resolve, out, err);
    }

private:
    std::shared_ptr<detail::Node> m_root;
};

inline bool EvaluateText(std::string_view text, const ResolveFn& resolve, Value& out, std::string& err) {
    Expression e;
    if (!e.Parse(text, err)) return false;
    return e.Evaluate(resolve, out, err);
}

// DAP hitCondition as sent by VS ("Hit count" dropdown): "N" or "==N" (equal), ">=N" (at least), "%N"
// (multiple of). Also accepted: "=N", ">N", "<N", "<=N".
struct HitCondition {
    enum class Op : uint8_t { None, Eq, Ge, Gt, Lt, Le, Mod };
    Op op = Op::None;
    uint64_t n = 0;

    bool Parse(std::string_view s, std::string& err) {
        auto trim = [](std::string_view v) {
            while (!v.empty() && std::isspace(static_cast<unsigned char>(v.front()))) v.remove_prefix(1);
            while (!v.empty() && std::isspace(static_cast<unsigned char>(v.back()))) v.remove_suffix(1);
            return v;
        };
        s = trim(s);
        op = Op::None;
        if (s.empty()) return true;
        Op o = Op::Eq;
        if (s.substr(0, 2) == "==") { o = Op::Eq; s.remove_prefix(2); }
        else if (s.substr(0, 2) == ">=") { o = Op::Ge; s.remove_prefix(2); }
        else if (s.substr(0, 2) == "<=") { o = Op::Le; s.remove_prefix(2); }
        else if (s.substr(0, 1) == "=") { o = Op::Eq; s.remove_prefix(1); }
        else if (s.substr(0, 1) == ">") { o = Op::Gt; s.remove_prefix(1); }
        else if (s.substr(0, 1) == "<") { o = Op::Lt; s.remove_prefix(1); }
        else if (s.substr(0, 1) == "%") { o = Op::Mod; s.remove_prefix(1); }
        s = trim(s);
        if (s.empty()) {
            err = "hit count needs a number";
            return false;
        }
        uint64_t v = 0;
        for (char c : s) {
            if (!std::isdigit(static_cast<unsigned char>(c))) {
                err = "hit count must be a positive integer";
                return false;
            }
            v = v * 10 + static_cast<uint64_t>(c - '0');
        }
        if (o == Op::Mod && v == 0) {
            err = "hit count multiple must be non-zero";
            return false;
        }
        op = o;
        n = v;
        return true;
    }

    // `hits` is the 1-based hit number including the current one.
    bool ShouldStop(uint64_t hits) const {
        switch (op) {
        case Op::None: return true;
        case Op::Eq: return hits == n;
        case Op::Ge: return hits >= n;
        case Op::Gt: return hits > n;
        case Op::Lt: return hits < n;
        case Op::Le: return hits <= n;
        case Op::Mod: return n != 0 && hits % n == 0;
        }
        return true;
    }
};

// Logpoint message: "{expr}" segments are evaluated, "{{" / "}}" are literal braces.
struct LogSegment {
    bool isExpr = false;
    std::string text;
};

inline std::vector<LogSegment> ParseLogMessage(std::string_view msg) {
    std::vector<LogSegment> out;
    std::string lit;
    for (size_t i = 0; i < msg.size(); ++i) {
        char c = msg[i];
        if (c == '{' && i + 1 < msg.size() && msg[i + 1] == '{') {
            lit.push_back('{');
            ++i;
        } else if (c == '}' && i + 1 < msg.size() && msg[i + 1] == '}') {
            lit.push_back('}');
            ++i;
        } else if (c == '{') {
            size_t close = msg.find('}', i + 1);
            if (close == std::string_view::npos) {
                lit.append(msg.substr(i));
                break;
            }
            if (!lit.empty()) {
                out.push_back({false, lit});
                lit.clear();
            }
            out.push_back({true, std::string(msg.substr(i + 1, close - i - 1))});
            i = close;
        } else {
            lit.push_back(c);
        }
    }
    if (!lit.empty()) out.push_back({false, lit});
    return out;
}

} // namespace wdbg::cond
