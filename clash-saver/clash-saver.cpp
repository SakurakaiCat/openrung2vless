// clash-saver: double-click helper that drops a fresh clash.yaml on the desktop.
//
// The node list is fetched live from the OpenRung broker over the same
// signed relay-directory protocol the openrung client speaks:
//   GET {front}/api/v1/relays?limit=N
//   X-OpenRung-Relays-Signature: ed25519;<key_id>;<base64 signature over body>
// The response is verified against the pinned production Ed25519 keys, the
// channel/limit/not_after envelope is checked, and only then are the relay
// descriptors rendered into a Clash.Meta (mihomo) YAML config. Nothing about
// the nodes is compiled in.
//
// TLS note: WinHTTP always sends SNI. The Go client dials the CloudFront and
// Azure fronts without SNI for censorship resistance and uses ECH on the
// Cloudflare front opportunistically (plain TLS being its supported
// fallback); this helper relies on the plain-TLS behavior of all three
// fronts. Relay-list authenticity is unaffected: the Ed25519 signature over
// the exact body bytes is what gates acceptance.
//
// Build (MinGW-w64, from a Unix shell):
//   x86_64-w64-mingw32-g++ -std=c++17 -O2 -s -mwindows -municode \
//       -static -static-libgcc -static-libstdc++ \
//       -o clash-saver.exe clash-saver.cpp \
//       ed25519/fe.c ed25519/ge.c ed25519/sc.c ed25519/sha512.c \
//       ed25519/verify.c \
//       -lole32 -lshell32 -luuid -lwinhttp -lcrypt32
//
// Self-test build (console; runs the offline test suite, "live" also does a
// real broker fetch and prints the generated YAML to stdout):
//   x86_64-w64-mingw32-g++ -std=c++17 -O2 -DCLASH_SAVER_TEST -mconsole \
//       -o clash-saver-test.exe clash-saver.cpp \
//       ed25519/fe.c ed25519/ge.c ed25519/sc.c ed25519/sha512.c \
//       ed25519/verify.c \
//       -lole32 -lshell32 -luuid -lwinhttp -lcrypt32

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>
#include <shlobj.h>
#include <winhttp.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <map>
#include <string>
#include <vector>

extern "C" {
#include "ed25519/ed25519.h"
}

namespace {

// ---------------------------------------------------------------------------
// Broker constants (mirror github.com/openrung/openrung/brokerapi v0.6.0)
// ---------------------------------------------------------------------------

const char *kBrokerFronts[] = {
    "https://broker.openrung.org",
    "https://d2r7mdpyevvs1m.cloudfront.net",
    "https://cdn-edge-cxdnhsg2aadmaubj.z02.azurefd.net",
};
const int kBrokerFrontCount = 3;

const wchar_t kSignatureHeaderW[] = L"X-OpenRung-Relays-Signature";
const char kAppVersion[] = "clash-saver";
const int kRelayLimit = 10;
const int kMaxBodyBytes = 4 << 20;
const int kNotAfterSkewSeconds = 5 * 60;
const int kRelayListTimeoutMs = 15 * 1000;

const char kChannelAPI[] = "api";
const char kProtocolVLESSRealityVision[] = "vless-reality-vision";
const char kVlessFingerprint[] = "chrome";
const char kClashGroupName[] = "PROXY";
const char kClashDirect[] = "DIRECT";

// Ed25519 public keys pinned in brokerapi/signing.go (active, then standby).
const char *kPinnedKeyHex[] = {
    "176c03cbc70833285abcea75f2a0e137bd687629142408c22806a86308bd4974",
    "5b2698cfa7a796c671a30aabd5475d55095b91464221f051837eb8fe01f36ea2",
};
const int kPinnedKeyCount = 2;

// ISO 3166-1 alpha-2 codes this network deploys in -> Chinese display names
// (mirror naming.go); unknown codes fall back to the broker's Country field.
const struct { const char *code; const char *name; } kCountryNames[] = {
    {"US", "\u7f8e\u56fd"}, {"JP", "\u65e5\u672c"}, {"SG", "\u65b0\u52a0\u5761"},
    {"KR", "\u97e9\u56fd"}, {"DE", "\u5fb7\u56fd"}, {"FR", "\u6cd5\u56fd"},
    {"GB", "\u82f1\u56fd"},
};

std::string LastWinError(const char *what) {
    char buf[256];
    DWORD err = GetLastError();
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, err, 0, buf, sizeof(buf), nullptr);
    for (char *p = buf; *p; ++p) { if (*p == '\r' || *p == '\n') { *p = ' '; } }
    char out[512];
    snprintf(out, sizeof(out), "%s failed (%lu): %s", what,
             static_cast<unsigned long>(err), buf);
    return std::string(out);
}

// ---------------------------------------------------------------------------
// UTF conversion helpers
// ---------------------------------------------------------------------------

std::wstring Utf8ToWide(const std::string &text) {
    if (text.empty()) return std::wstring();
    int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), (int)text.size(),
                                   nullptr, 0);
    std::wstring wide(size, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), (int)text.size(), &wide[0],
                        size);
    return wide;
}

std::string WideToUtf8(const std::wstring &wide) {
    if (wide.empty()) return std::string();
    int size = WideCharToMultiByte(CP_UTF8, 0, wide.data(), (int)wide.size(),
                                   nullptr, 0, nullptr, nullptr);
    std::string text(size, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), (int)wide.size(), &text[0],
                        size, nullptr, nullptr);
    return text;
}

// ---------------------------------------------------------------------------
// Base64 / hex / time helpers
// ---------------------------------------------------------------------------

bool Base64Decode(const std::string &input, std::vector<uint8_t> *out) {
    if (input.empty()) return false;
    DWORD size = 0;
    if (!CryptStringToBinaryA(input.c_str(), (DWORD)input.size(),
                              CRYPT_STRING_BASE64, nullptr, &size, nullptr,
                              nullptr) || size == 0) {
        return false;
    }
    out->resize(size);
    if (!CryptStringToBinaryA(input.c_str(), (DWORD)input.size(),
                              CRYPT_STRING_BASE64, out->data(), &size, nullptr,
                              nullptr)) {
        return false;
    }
    out->resize(size);
    return true;
}

int HexValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool HexDecode(const std::string &input, std::vector<uint8_t> *out) {
    if (input.size() % 2 != 0) return false;
    out->clear();
    out->reserve(input.size() / 2);
    for (size_t i = 0; i < input.size(); i += 2) {
        int hi = HexValue(input[i]), lo = HexValue(input[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out->push_back((uint8_t)((hi << 4) | lo));
    }
    return true;
}

// Days from 1970-01-01 for a y/m/d date (Howard Hinnant's civil algorithm).
int64_t DaysFromCivil(int64_t y, unsigned m, unsigned d) {
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

// Parses "2026-07-10T00:30:00Z" / "...+08:00" / "...-05:30" (fractional
// seconds tolerated) into a Unix epoch second. Returns INT64_MIN on error.
int64_t ParseRfc3339(const std::string &text) {
    int y = 0, mo = 0, d = 0, h = 0, mi = 0;
    double sec = 0;
    char sep = 0, sign = 0;
    int oh = 0, om = 0;
    int matched = sscanf(text.c_str(), "%4d-%2d-%2d%c%2d:%2d:%lf%c%2d:%2d",
                         &y, &mo, &d, &sep, &h, &mi, &sec, &sign, &oh, &om);
    if (matched != 8 && matched != 10) return INT64_MIN;
    if (sep != 'T' && sep != 't' && sep != ' ') return INT64_MIN;
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 ||
        sec < 0.0 || sec >= 61.0) {
        return INT64_MIN;
    }
    int64_t epoch = DaysFromCivil(y, (unsigned)mo, (unsigned)d) * 86400 +
                    h * 3600 + mi * 60 + (int64_t)sec;
    if (matched == 10 && (sign == '+' || sign == '-')) {
        int offset = oh * 3600 + om * 60;
        epoch -= sign == '+' ? offset : -offset;
    }
    return epoch;
}

int64_t NowUnix() { return (int64_t)time(nullptr); }

// ---------------------------------------------------------------------------
// Minimal JSON DOM parser (UTF-8 in, strict escapes, surrogate pairs)
// ---------------------------------------------------------------------------

struct JsonValue;

using JsonObject = std::vector<std::pair<std::string, JsonValue>>;
using JsonArray = std::vector<JsonValue>;

struct JsonValue {
    enum Type { kNull, kBool, kNumber, kString, kArray, kObject } type = kNull;
    bool boolean = false;
    double number = 0.0;
    std::string text;
    JsonArray array;
    JsonObject object;

    // Returns the member with this key, or nullptr. JSON null does not count:
    // like Go's pointer unmarshalling, an explicit null is indistinguishable
    // from an absent key for required-field checks.
    const JsonValue *Find(const char *key) const {
        if (type != kObject) return nullptr;
        for (const auto &kv : object) {
            if (kv.first == key && kv.second.type != kNull) return &kv.second;
        }
        return nullptr;
    }
};

class JsonParser {
public:
    explicit JsonParser(const char *begin, const char *end)
        : cur_(begin), end_(end) {}

    bool Parse(JsonValue *out) {
        SkipSpace();
        if (!ParseValue(out)) return false;
        SkipSpace();
        return cur_ == end_;
    }

private:
    const char *cur_;
    const char *end_;

    void SkipSpace() {
        while (cur_ < end_ && (*cur_ == ' ' || *cur_ == '\t' ||
                               *cur_ == '\n' || *cur_ == '\r')) {
            ++cur_;
        }
    }

    bool ParseValue(JsonValue *out) {
        if (cur_ >= end_) return false;
        switch (*cur_) {
            case '{': return ParseObject(out);
            case '[': return ParseArray(out);
            case '"':
                out->type = JsonValue::kString;
                return ParseString(&out->text);
            case 't': return ParseLiteral("true", true, out);
            case 'f': return ParseLiteral("false", false, out);
            case 'n':
                if (cur_ + 4 <= end_ && memcmp(cur_, "null", 4) == 0) {
                    cur_ += 4;
                    out->type = JsonValue::kNull;
                    return true;
                }
                return false;
            default:  return ParseNumber(out);
        }
    }

    bool ParseLiteral(const char *literal, bool value, JsonValue *out) {
        size_t len = strlen(literal);
        if (cur_ + len > end_ || memcmp(cur_, literal, len) != 0) return false;
        cur_ += len;
        out->type = JsonValue::kBool;
        out->boolean = value;
        return true;
    }

    bool ParseNumber(JsonValue *out) {
        char *stop = nullptr;
        double value = strtod(cur_, &stop);
        if (stop == cur_ || stop > end_) return false;
        cur_ = stop;
        out->type = JsonValue::kNumber;
        out->number = value;
        return true;
    }

    bool ParseHex4(unsigned *value) {
        if (cur_ + 4 > end_) return false;
        unsigned result = 0;
        for (int i = 0; i < 4; ++i) {
            int digit = HexValue(cur_[i]);
            if (digit < 0) return false;
            result = (result << 4) | (unsigned)digit;
        }
        cur_ += 4;
        *value = result;
        return true;
    }

    static void AppendUtf8(std::string *out, unsigned cp) {
        if (cp < 0x80) {
            out->push_back((char)cp);
        } else if (cp < 0x800) {
            out->push_back((char)(0xC0 | (cp >> 6)));
            out->push_back((char)(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out->push_back((char)(0xE0 | (cp >> 12)));
            out->push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            out->push_back((char)(0x80 | (cp & 0x3F)));
        } else {
            out->push_back((char)(0xF0 | (cp >> 18)));
            out->push_back((char)(0x80 | ((cp >> 12) & 0x3F)));
            out->push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            out->push_back((char)(0x80 | (cp & 0x3F)));
        }
    }

    bool ParseString(std::string *out) {
        out->clear();
        ++cur_; // opening quote
        while (cur_ < end_) {
            unsigned char c = (unsigned char)*cur_;
            if (c == '"') { ++cur_; return true; }
            if (c == '\\') {
                ++cur_;
                if (cur_ >= end_) return false;
                char esc = *cur_++;
                switch (esc) {
                    case '"': out->push_back('"'); break;
                    case '\\': out->push_back('\\'); break;
                    case '/': out->push_back('/'); break;
                    case 'b': out->push_back('\b'); break;
                    case 'f': out->push_back('\f'); break;
                    case 'n': out->push_back('\n'); break;
                    case 'r': out->push_back('\r'); break;
                    case 't': out->push_back('\t'); break;
                    case 'u': {
                        unsigned cp = 0;
                        if (!ParseHex4(&cp)) return false;
                        if (cp >= 0xD800 && cp <= 0xDBFF && end_ - cur_ >= 6 &&
                            cur_[0] == '\\' && cur_[1] == 'u') {
                            const char *save = cur_;
                            cur_ += 2;
                            unsigned low = 0;
                            if (!ParseHex4(&low) || low < 0xDC00 ||
                                low > 0xDFFF) {
                                cur_ = save;
                                return false;
                            }
                            cp = 0x10000 + ((cp - 0xD800) << 10) +
                                 (low - 0xDC00);
                        }
                        AppendUtf8(out, cp);
                        break;
                    }
                    default: return false;
                }
                continue;
            }
            if (c < 0x20) return false; // raw control characters are invalid
            out->push_back((char)c);
            ++cur_;
        }
        return false;
    }

    bool ParseArray(JsonValue *out) {
        out->type = JsonValue::kArray;
        ++cur_;
        SkipSpace();
        if (cur_ < end_ && *cur_ == ']') { ++cur_; return true; }
        while (true) {
            SkipSpace();
            out->array.emplace_back();
            if (!ParseValue(&out->array.back())) return false;
            SkipSpace();
            if (cur_ >= end_) return false;
            if (*cur_ == ',') { ++cur_; continue; }
            if (*cur_ == ']') { ++cur_; return true; }
            return false;
        }
    }

    bool ParseObject(JsonValue *out) {
        out->type = JsonValue::kObject;
        ++cur_;
        SkipSpace();
        if (cur_ < end_ && *cur_ == '}') { ++cur_; return true; }
        while (true) {
            SkipSpace();
            if (cur_ >= end_ || *cur_ != '"') return false;
            std::string key;
            if (!ParseString(&key)) return false;
            SkipSpace();
            if (cur_ >= end_ || *cur_ != ':') return false;
            ++cur_;
            SkipSpace();
            out->object.emplace_back(std::move(key), JsonValue());
            if (!ParseValue(&out->object.back().second)) return false;
            SkipSpace();
            if (cur_ >= end_) return false;
            if (*cur_ == ',') { ++cur_; continue; }
            if (*cur_ == '}') { ++cur_; return true; }
            return false;
        }
    }
};

// ---------------------------------------------------------------------------
// Relay model + the pieces of brokerapi's verification that gate acceptance
// ---------------------------------------------------------------------------

struct Relay {
    std::string id;
    std::string label;
    std::string public_host;
    int public_port = 0;
    std::string country;
    std::string country_code;
    std::string protocol;
    std::string client_id;
    std::string reality_public_key;
    std::string short_id;
    std::string server_name;
    std::string flow;
    std::string expires_at;
};

const char *StringField(const JsonValue &relay, const char *key) {
    const JsonValue *value = relay.Find(key);
    return value && value->type == JsonValue::kString ? value->text.c_str()
                                                      : "";
}

int IntField(const JsonValue &relay, const char *key) {
    const JsonValue *value = relay.Find(key);
    return value && value->type == JsonValue::kNumber ? (int)value->number : 0;
}

// Required-client-field check from brokerapi's validateRelayListWire: every
// listed key must be present and non-null on each descriptor.
const char *kRequiredRelayFields[] = {
    "id", "public_host", "public_port", "protocol", "client_id",
    "reality_public_key", "short_id", "server_name", "flow", "exit_mode",
    "max_sessions", "max_mbps", "volunteer_version", "registered_at",
    "last_heartbeat_at", "expires_at",
};

bool ParseRelay(const JsonValue &value, Relay *out) {
    if (value.type != JsonValue::kObject) return false;
    for (const char *key : kRequiredRelayFields) {
        if (!value.Find(key)) return false;
    }
    out->id = StringField(value, "id");
    out->label = StringField(value, "label");
    out->public_host = StringField(value, "public_host");
    out->public_port = IntField(value, "public_port");
    out->country = StringField(value, "country");
    out->protocol = StringField(value, "protocol");
    out->client_id = StringField(value, "client_id");
    out->reality_public_key = StringField(value, "reality_public_key");
    out->short_id = StringField(value, "short_id");
    out->server_name = StringField(value, "server_name");
    out->flow = StringField(value, "flow");
    out->expires_at = StringField(value, "expires_at");
    const JsonValue *code = value.Find("country_code");
    if (code && code->type == JsonValue::kString) out->country_code = code->text;
    return true;
}

// verifyRelayList's cryptographic + envelope gate, minus the loopback
// development exception (a double-click helper has no dev broker). The
// header key_id is advisory only, so every supplied key is tried.
std::string VerifyRelayListWithKeys(
    const std::vector<std::vector<uint8_t>> &keys,
    const std::string &signatureHeader, const std::string &body, int64_t now,
    std::vector<Relay> *relays) {
    // 1. Signature header: "ed25519;<key_id>;<standard-base64 signature>".
    size_t first = signatureHeader.find(';');
    size_t second =
        first == std::string::npos ? std::string::npos
                                   : signatureHeader.find(';', first + 1);
    if (first == std::string::npos || second == std::string::npos ||
        signatureHeader.find(';', second + 1) != std::string::npos) {
        return "malformed signature header: want 3 ';'-separated fields";
    }
    if (signatureHeader.compare(0, first, "ed25519") != 0) {
        return "unsupported signature algorithm " +
               signatureHeader.substr(0, first) + " (want ed25519)";
    }
    std::vector<uint8_t> signature;
    if (!Base64Decode(signatureHeader.substr(second + 1), &signature) ||
        signature.size() != 64) {
        return "signature is not 64 bytes of standard base64";
    }

    // 2. Verify over the exact response bytes under a supplied key.
    bool verified = false;
    for (const std::vector<uint8_t> &key : keys) {
        if (key.size() != 32) {
            return "pinned relay signing key is not 32 bytes";
        }
        verified = ed25519_verify(signature.data(),
                                  (const unsigned char *)body.data(),
                                  body.size(), key.data()) == 1;
        if (verified) break;
    }
    if (!verified) {
        return "signature does not verify under any pinned key";
    }

    // 3. Envelope checks over the signed bytes.
    JsonValue root;
    JsonParser parser(body.data(), body.data() + body.size());
    if (!parser.Parse(&root) || root.type != JsonValue::kObject) {
        return "signed body is not valid JSON";
    }
    const JsonValue *channel = root.Find("channel");
    if (!channel || channel->type != JsonValue::kString ||
        channel->text != kChannelAPI) {
        return "signed body channel is not \"api\"";
    }
    const JsonValue *limit = root.Find("limit");
    if (!limit || limit->type != JsonValue::kNumber ||
        (int)limit->number != kRelayLimit) {
        return "signed body echoes a different relay limit";
    }
    const JsonValue *notAfter = root.Find("not_after");
    if (!notAfter || notAfter->type != JsonValue::kString) {
        return "signed body carries no not_after freshness bound";
    }
    int64_t notAfterEpoch = ParseRfc3339(notAfter->text);
    if (notAfterEpoch == INT64_MIN) {
        return "not_after is not RFC 3339";
    }
    if (notAfterEpoch < now - kNotAfterSkewSeconds) {
        return "relay list expired: not_after " + notAfter->text +
               " is past even with the 5m clock-skew allowance";
    }

    // 4. Wire schema: count/server_time/relays present, then parse relays.
    if (!root.Find("count") || !root.Find("server_time") ||
        !root.Find("relays") || root.Find("relays")->type != JsonValue::kArray) {
        return "relay list requires count, server_time, and relays";
    }
    for (const JsonValue &value : root.Find("relays")->array) {
        Relay relay;
        if (!ParseRelay(value, &relay)) {
            return "relay descriptor is missing a required client field";
        }
        relays->push_back(relay);
    }
    return "";
}

// Production entry point: verify under the pinned brokerapi signing keys.
std::string VerifyRelayList(const std::string &signatureHeader,
                            const std::string &body, int64_t now,
                            std::vector<Relay> *relays) {
    std::vector<std::vector<uint8_t>> keys;
    keys.reserve(kPinnedKeyCount);
    for (int i = 0; i < kPinnedKeyCount; ++i) {
        std::vector<uint8_t> key;
        if (!HexDecode(kPinnedKeyHex[i], &key)) {
            return "pinned relay signing key is not valid hex";
        }
        keys.push_back(std::move(key));
    }
    return VerifyRelayListWithKeys(keys, signatureHeader, body, now, relays);
}

// ---------------------------------------------------------------------------
// Relay filtering (main.go validateRelay) and Clash.Meta YAML rendering
// ---------------------------------------------------------------------------

// validateRelay: everything a VLESS+Reality endpoint needs.
std::string ValidateRelay(const Relay &relay, int64_t now) {
    if (relay.protocol != kProtocolVLESSRealityVision) {
        return "relay " + relay.id + " protocol " + relay.protocol + " is not " +
               kProtocolVLESSRealityVision;
    }
    if (relay.flow.empty()) return "relay " + relay.id + " has no flow";
    int64_t expires = ParseRfc3339(relay.expires_at);
    if (expires != INT64_MIN && now != 0 && expires < now) {
        return "relay " + relay.id + " expired at " + relay.expires_at;
    }
    if (relay.public_host.empty() || relay.public_port <= 0) {
        return "relay " + relay.id + " has no public endpoint";
    }
    if (relay.client_id.empty() || relay.reality_public_key.empty() ||
        relay.short_id.empty() || relay.server_name.empty()) {
        return "relay " + relay.id + " is missing VLESS Reality identity fields";
    }
    return "";
}

std::string CountryName(const std::string &code) {
    for (const auto &entry : kCountryNames) {
        if (code == entry.code) return entry.name;
    }
    return "";
}

// flagEmoji: each ASCII letter maps to a regional indicator (U+1F1E6..).
std::string FlagEmoji(const std::string &code) {
    if (code.size() != 2) return "";
    unsigned cp[2];
    for (int i = 0; i < 2; ++i) {
        char c = code[i];
        if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
        if (c < 'A' || c > 'Z') return "";
        cp[i] = 0x1F1E6 + (unsigned)(c - 'A');
    }
    std::string out;
    for (int i = 0; i < 2; ++i) {
        out.push_back((char)(0xF0 | (cp[i] >> 18)));
        out.push_back((char)(0x80 | ((cp[i] >> 12) & 0x3F)));
        out.push_back((char)(0x80 | ((cp[i] >> 6) & 0x3F)));
        out.push_back((char)(0x80 | (cp[i] & 0x3F)));
    }
    return out;
}

// nodeName: "(flag) (country/region name)", degrading to Country, then Label,
// then ID (mirror naming.go).
std::string NodeName(const Relay &relay) {
    std::string code = relay.country_code;
    for (char &c : code) {
        if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
    }
    while (!code.empty() && (code.front() == ' ' || code.back() == ' ')) {
        code.erase(code.front() == ' ' ? code.begin() : code.end() - 1);
    }
    std::string flag = FlagEmoji(code);

    std::string name = CountryName(code);
    if (name.empty()) name = relay.country;
    if (name.empty() && !flag.empty()) name = code;
    if (!name.empty()) return flag.empty() ? name : flag + " " + name;
    if (!relay.label.empty()) return relay.label;
    return relay.id;
}

// uniqueNodeNames: relays sharing a base name get " 01"/" 02" suffixes.
std::vector<std::string> UniqueNodeNames(const std::vector<Relay> &relays) {
    std::vector<std::string> bases;
    std::map<std::string, int> counts;
    for (const Relay &relay : relays) {
        std::string base = NodeName(relay);
        bases.push_back(base);
        ++counts[base];
    }
    std::map<std::string, int> seen;
    std::vector<std::string> names;
    for (const std::string &base : bases) {
        if (counts[base] > 1) {
            char suffix[8];
            snprintf(suffix, sizeof(suffix), " %02d", ++seen[base]);
            names.push_back(base + suffix);
        } else {
            names.push_back(base);
        }
    }
    return names;
}

bool IsPlainYamlSafe(const std::string &text) {
    if (text.empty()) return false;
    const char *special = ":#{}[],&*?|-'\"%@`";
    if (strchr(special, text[0]) != nullptr) return false;
    if (text.back() == ' ') return false;
    for (unsigned char c : text) {
        if (c < 0x20 || c == ':' || c == '#' || c == '"' || c == '\\' ||
            c == '\'' || c == '{' || c == '}' || c == '[' || c == ']' ||
            c == ',' || c == '|' || c == '>' || c == '@' || c == '`') {
            return false;
        }
    }
    return true;
}

std::string YamlScalar(const std::string &text) {
    if (IsPlainYamlSafe(text)) return text;
    std::string quoted = "\"";
    for (char c : text) {
        if (c == '"' || c == '\\') quoted.push_back('\\');
        quoted.push_back(c);
    }
    quoted.push_back('"');
    return quoted;
}

std::string TrimBrackets(const std::string &host) {
    std::string out = host;
    while (!out.empty() && (out.front() == '[' || out.back() == ']')) {
        out.erase(out.front() == '[' ? out.begin() : out.end() - 1);
    }
    return out;
}

// BuildClashConfig: one vless proxy per verified relay plus a select group
// over all of them (mirror clash.go).
std::string BuildClashConfig(const std::vector<Relay> &relays) {
    std::vector<std::string> names = UniqueNodeNames(relays);
    std::string doc =
        "mixed-port: 7890\n"
        "allow-lan: false\n"
        "mode: rule\n"
        "log-level: info\n"
        "proxies:\n";
    for (size_t i = 0; i < relays.size(); ++i) {
        const Relay &relay = relays[i];
        doc += "  - name: " + YamlScalar(names[i]) + "\n";
        doc += "    type: vless\n";
        doc += "    server: " + TrimBrackets(relay.public_host) + "\n";
        doc += "    port: " + std::to_string(relay.public_port) + "\n";
        doc += "    uuid: " + YamlScalar(relay.client_id) + "\n";
        doc += "    network: tcp\n";
        doc += "    tls: true\n";
        doc += "    udp: true\n";
        doc += "    flow: " + YamlScalar(relay.flow) + "\n";
        doc += "    servername: " + YamlScalar(relay.server_name) + "\n";
        doc += "    client-fingerprint: " + YamlScalar(kVlessFingerprint) + "\n";
        doc += "    reality-opts:\n";
        doc += "      public-key: " + YamlScalar(relay.reality_public_key) + "\n";
        doc += "      short-id: " + YamlScalar(relay.short_id) + "\n";
    }
    doc += "proxy-groups:\n";
    doc += "  - name: " + YamlScalar(kClashGroupName) + "\n";
    doc += "    type: select\n";
    doc += "    proxies:\n";
    for (const std::string &name : names) {
        doc += "      - " + YamlScalar(name) + "\n";
    }
    doc += "      - " + YamlScalar(kClashDirect) + "\n";
    return doc;
}

std::vector<Relay> VerifiedRelays(const std::vector<Relay> &relays,
                                  int64_t now, std::string *log) {
    std::vector<Relay> kept;
    for (const Relay &relay : relays) {
        std::string problem = ValidateRelay(relay, now);
        if (problem.empty()) {
            kept.push_back(relay);
        } else if (log) {
            *log += "skip " + problem + "\n";
        }
    }
    return kept;
}

// ---------------------------------------------------------------------------
// Live fetch: WinHTTP GET /api/v1/relays?limit=N against the front list
// ---------------------------------------------------------------------------

struct FetchOutcome {
    std::vector<Relay> relays;
    std::string brokerUrl;
    std::string error;
    std::string log;
};

std::string HttpGetRelays(const char *front, std::string *signature,
                          std::string *body, std::string *retryAfter) {
    std::wstring url = Utf8ToWide(front);
    URL_COMPONENTS parts = {};
    parts.dwStructSize = sizeof(parts);
    // Non-zero lengths make WinHttpCrackUrl return pointers into `url`
    // instead of allocating copies.
    parts.dwSchemeLength = 1;
    parts.dwHostNameLength = 1;
    parts.dwUrlPathLength = 1;
    parts.dwExtraInfoLength = 1;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &parts)) {
        return "WinHttpCrackUrl failed for " + std::string(front);
    }
    std::wstring host(parts.lpszHostName, parts.dwHostNameLength);

    HINTERNET session = WinHttpOpen(L"clash-saver/1.0",
                                    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                    WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return LastWinError("WinHttpOpen");
    WinHttpSetTimeouts(session, kRelayListTimeoutMs, kRelayListTimeoutMs,
                       kRelayListTimeoutMs, kRelayListTimeoutMs);
    HINTERNET connect = WinHttpConnect(session, host.c_str(),
                                       INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!connect) {
        std::string error = LastWinError("WinHttpConnect");
        WinHttpCloseHandle(session);
        return error;
    }
    std::wstring requestPath =
        std::wstring(parts.lpszUrlPath, parts.dwUrlPathLength) +
        std::wstring(parts.lpszExtraInfo, parts.dwExtraInfoLength);
    while (!requestPath.empty() && requestPath.back() == L'/') {
        requestPath.pop_back();
    }
    requestPath += L"/api/v1/relays?limit=" + Utf8ToWide(std::to_string(kRelayLimit));

    HINTERNET request = WinHttpOpenRequest(
        connect, L"GET", requestPath.c_str(), nullptr, WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!request) {
        std::string error = LastWinError("WinHttpOpenRequest");
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return error;
    }
    // Mirror refuseRedirect: never follow, so a front cannot bounce the
    // request somewhere the signature check was not meant to run.
    DWORD disableRedirects = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE,
                     &disableRedirects, sizeof(disableRedirects));
    WinHttpAddRequestHeaders(
        request,
        L"Accept: application/json\r\n"
        L"Cache-Control: no-cache, no-store\r\n"
        L"Pragma: no-cache\r\n"
        L"X-OpenRung-App-Version: clash-saver\r\n",
        (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);

    std::string error;
    if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(request, nullptr)) {
        error = LastWinError("WinHttpSendRequest/ReceiveResponse");
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return error;
    }

    DWORD statusSize = sizeof(DWORD);
    DWORD statusCode = 0;
    WinHttpQueryHeaders(request,
                        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &statusCode,
                        &statusSize, WINHTTP_NO_HEADER_INDEX);

    auto queryHeader = [&](const wchar_t *name) -> std::string {
        wchar_t buffer[4096];
        DWORD size = sizeof(buffer);
        if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, name, buffer,
                                 &size, WINHTTP_NO_HEADER_INDEX)) {
            return "";
        }
        return WideToUtf8(std::wstring(buffer, size / sizeof(wchar_t)));
    };
    *signature = queryHeader(kSignatureHeaderW);
    *retryAfter = queryHeader(L"Retry-After");

    if (statusCode < 200 || statusCode >= 300) {
        char prefix[64];
        snprintf(prefix, sizeof(prefix), "HTTP %lu from ",
                 static_cast<unsigned long>(statusCode));
        error = std::string(prefix) + front;
        if (statusCode == 429 && !retryAfter->empty()) {
            error += " (rate limited; Retry-After " + *retryAfter + ")";
        }
    } else {
        for (DWORD available = 0;
             body->size() <= (size_t)kMaxBodyBytes &&
             WinHttpQueryDataAvailable(request, &available) && available > 0;) {
            size_t before = body->size();
            body->resize(before + available);
            DWORD read = 0;
            if (!WinHttpReadData(request, body->data() + before, available,
                                 &read)) {
                error = LastWinError("WinHttpReadData");
                break;
            }
            body->resize(before + read);
            if (read == 0) break;
        }
        if (error.empty() && body->size() > (size_t)kMaxBodyBytes) {
            error = "relay list exceeds 4 MiB";
        }
    }

    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return error;
}

FetchOutcome FetchVerifiedRelays() {
    FetchOutcome outcome;
    for (int i = 0; i < kBrokerFrontCount; ++i) {
        const char *front = kBrokerFronts[i];
        std::string signature, body, retryAfter;
        std::string error = HttpGetRelays(front, &signature, &body, &retryAfter);
        if (!error.empty()) {
            outcome.log += "front " + std::string(front) + ": " + error + "\n";
            continue;
        }
        std::vector<Relay> relays;
        error = VerifyRelayList(signature, body, NowUnix(), &relays);
        if (!error.empty()) {
            outcome.log += "front " + std::string(front) + ": " + error + "\n";
            continue;
        }
        outcome.brokerUrl = front;
        outcome.relays = std::move(relays);
        return outcome;
    }
    if (outcome.error.empty()) {
        outcome.error = "no broker front returned a verified relay list";
    }
    return outcome;
}

// ---------------------------------------------------------------------------
// Desktop delivery
// ---------------------------------------------------------------------------

std::wstring DesktopPath() {
    PWSTR raw = nullptr;
    // FOLDERID_Desktop follows Explorer, so a OneDrive-redirected desktop wins.
    HRESULT hr = SHGetKnownFolderPath(FOLDERID_Desktop, 0, nullptr, &raw);
    std::wstring path;
    if (SUCCEEDED(hr) && raw != nullptr) {
        path.assign(raw);
        CoTaskMemFree(raw);
    }
    return path;
}

bool WriteFileBytes(const std::wstring &path, const char *data, size_t size) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(file, data, (DWORD)size, &written, nullptr);
    CloseHandle(file);
    return ok && written == size;
}

int RunGui() {
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) {
        MessageBoxW(nullptr, L"COM 初始化失败。", L"clash-saver", MB_ICONERROR);
        return 1;
    }

    std::string error;
    std::vector<Relay> relays;
    {
        FetchOutcome outcome = FetchVerifiedRelays();
        error = outcome.error;
        if (error.empty()) {
            relays = VerifiedRelays(outcome.relays, NowUnix(), nullptr);
            if (relays.empty()) {
                error = "broker returned no extractable VLESS relays";
            }
        }
    }
    if (error.empty()) {
        std::string yaml = BuildClashConfig(relays);
        std::wstring desktop = DesktopPath();
        if (desktop.empty()) {
            error = "无法定位桌面目录。";
        } else {
            std::wstring target = desktop + L"\\clash.yaml";
            // A config already on the desktop belongs to the user: replacing
            // it needs an explicit yes, not a silent overwrite.
            if ((GetFileAttributesW(target.c_str()) & FILE_ATTRIBUTE_DIRECTORY)
                    == 0 &&
                MessageBoxW(nullptr,
                            (L"桌面已存在 " + target.substr(target.find_last_of(
                                                   L'\\') + 1) +
                             L"，是否替换？")
                                .c_str(),
                            L"clash-saver",
                            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) {
                MessageBoxW(nullptr, L"已取消，现有文件未修改。", L"clash-saver",
                            MB_ICONINFORMATION);
                CoUninitialize();
                return 0;
            }
            if (WriteFileBytes(target, yaml.data(), yaml.size())) {
                MessageBoxW(nullptr,
                            (L"已保存新的配置文件到桌面：\n" + target).c_str(),
                            L"clash-saver", MB_ICONINFORMATION);
                CoUninitialize();
                return 0;
            }
            error = "写入失败：\n" + WideToUtf8(target);
        }
    }
    MessageBoxW(nullptr, Utf8ToWide("获取或写入配置失败：\n" + error).c_str(),
                L"clash-saver", MB_ICONERROR);
    CoUninitialize();
    return 1;
}

} // namespace

#ifdef CLASH_SAVER_TEST
#include "clash-saver-test.inc"
#else
int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR, int) { return RunGui(); }
#endif

