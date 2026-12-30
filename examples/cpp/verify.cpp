// 卡密通（keyt.cn）C++ 验证示例
// ---------------------------------------------------------------------------
// 依赖：libcurl（HTTPS 请求）+ OpenSSL（RSA-SHA256 验签，libcrypto）
//
// 编译：
//   Linux:
//     g++ -std=c++17 -O2 examples/cpp/verify.cpp -lcurl -lssl -lcrypto -o verify
//   Windows（vcpkg 装 curl 与 openssl）：
//     cl /std:c++17 /EHsc examples\cpp\verify.cpp ^
//        /I vcpkg_installed\x64-windows\include ^
//        vcpkg_installed\x64-windows\lib\libcurl.lib ^
//        vcpkg_installed\x64-windows\lib\libssl.lib ^
//        vcpkg_installed\x64-windows\lib\libcrypto.lib ^
//        ws2_32.lib crypt32.lib iphlpapi.lib
//
// 说明：网络验证必须联网；客户端只保存卡密，不缓存验证结果。
// ---------------------------------------------------------------------------

#ifdef _WIN32
#  include <winsock2.h>
#  include <windows.h>
#  include <iphlpapi.h>
#  pragma comment(lib, "iphlpapi.lib")
#  pragma comment(lib, "ws2_32.lib")
#else
#  include <dirent.h>
#  include <sys/stat.h>
#endif

#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

// ---------------------------------------------------------------- 配置（改成你自己的）

static const std::string USER_ID  = "your_account_id";
static const std::string APP_NAME = "your_app_name";
static const std::string CARD     = "TEST-CARD-0001";
static const std::string API_BASE = "https://www.keyt.cn/kami";
static const long        TIMEOUT  = 8;     // 秒
static const long        WINDOW   = 600;   // 时间窗 ±600 秒

// 平台 RSA 公钥（PEM，公开信息，可随客户端分发）
static const char* PUBLIC_KEY_PEM =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmZUXcoCraZ8aSVHf644J\n"
    "hpE/qoO92L7jtk/2Hr+bVziGVEIgqtknYeDyWqziX7+OpXKaZ8Oi22UkE7vutRzB\n"
    "7eG9P/cCEcuSbjv7kdV1gXYBc8AWBcvMwW1VWQfUcRAZ39WHOsxQ1sINFYtHoSmk\n"
    "2rp8A/1kmjaBCNrmGQfY1I2qqJ+2Z3FtFKsK85lHt59p2dlbWpjPkcxGy1zUSdJ1\n"
    "asdrWL9kkevdvazMJMMflpvZfUFt4VPS+R4wxGePcX+7rY/41rESkK3iqeJOkN9a\n"
    "b/zQzbcFFu0aqCw49u+Qj5MVd0odl12Bry9B57msbE2wQx6HvQMd5Z47EbQBqTFM\n"
    "TwIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

// ---------------------------------------------------------------- 机器码

// 12 位大写十六进制 + MAC 后缀，例如 A1B2C3D4E5F6MAC。
// 漏掉 MAC 后缀是 device_mismatch 最常见的原因。
static std::string machineCode() {
#ifdef _WIN32
    ULONG size = 0;
    if (GetAdaptersInfo(nullptr, &size) != ERROR_BUFFER_OVERFLOW || size == 0) {
        throw std::runtime_error("无法获取网卡物理地址");
    }
    std::vector<unsigned char> buf(size);
    PIP_ADAPTER_INFO info = reinterpret_cast<PIP_ADAPTER_INFO>(buf.data());
    if (GetAdaptersInfo(info, &size) != NO_ERROR) {
        throw std::runtime_error("无法获取网卡物理地址");
    }
    for (PIP_ADAPTER_INFO p = info; p; p = p->Next) {
        if (p->AddressLength != 6) continue;
        // 跳过全 0 MAC
        bool allZero = true;
        for (int i = 0; i < 6; ++i) if (p->Address[i] != 0) { allZero = false; break; }
        if (allZero) continue;
        char out[16];
        for (int i = 0; i < 6; ++i) std::snprintf(out + i * 2, 3, "%02X", p->Address[i]);
        return std::string(out, 12) + "MAC";
    }
    throw std::runtime_error("无法获取网卡物理地址");
#else
    DIR* dir = opendir("/sys/class/net");
    if (!dir) throw std::runtime_error("无法获取网卡物理地址");
    std::string result;
    std::vector<std::string> names;
    while (dirent* ent = readdir(dir)) {
        std::string name = ent->d_name;
        if (name == "." || name == ".." || name == "lo") continue;
        names.push_back(name);
    }
    closedir(dir);
    std::sort(names.begin(), names.end());
    for (const auto& name : names) {
        std::ifstream f("/sys/class/net/" + name + "/address");
        std::string mac;
        if (!std::getline(f, mac)) continue;
        std::string hex;
        for (char c : mac) {
            if (std::isxdigit(static_cast<unsigned char>(c))) hex.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
        }
        if (hex.size() != 12 || hex == "000000000000") continue;
        result = hex + "MAC";
        break;
    }
    if (result.empty()) throw std::runtime_error("无法获取网卡物理地址");
    return result;
#endif
}

// ---------------------------------------------------------------- 工具

static std::string urlEncode(const std::string& s) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') out.push_back(static_cast<char>(c));
        else { out.push_back('%'); out.push_back(hex[c >> 4]); out.push_back(hex[c & 15]); }
    }
    return out;
}

static std::string randomNonce() {
    unsigned char buf[16];
    if (RAND_bytes(buf, sizeof(buf)) != 1) throw std::runtime_error("随机数生成失败");
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(32);
    for (unsigned char c : buf) { out.push_back(hex[c >> 4]); out.push_back(hex[c & 15]); }
    return out;
}

static std::string base64Decode(const std::string& in) {
    static const int T[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63, 52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14, 15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40, 41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
    };
    std::string out;
    int val = 0, bits = -8;
    for (unsigned char c : in) {
        if (c == '=') break;
        if (T[c] < 0) continue;  // 忽略换行/空白
        val = (val << 6) + T[c];
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<char>((val >> bits) & 0xFF));
            bits -= 8;
        }
    }
    return out;
}

static std::vector<std::string> splitPipe(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == '|') { out.push_back(cur); cur.clear(); }
        else cur.push_back(c);
    }
    out.push_back(cur);
    return out;
}

static bool hasNonce(const std::string& data, const std::string& nonce) {
    const std::string want = "n=" + nonce;
    for (const auto& seg : splitPipe(data)) if (seg == want) return true;
    return false;
}

// ---------------------------------------------------------------- HTTP

static size_t curlWrite(char* ptr, size_t size, size_t nmemb, void* userdata) {
    static_cast<std::string*>(userdata)->append(ptr, size * nmemb);
    return size * nmemb;
}

static std::string httpGet(const std::string& url) {
    CURL* curl = curl_easy_init();
    if (!curl) throw std::runtime_error("curl 初始化失败");
    std::string body;
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "X-Kami-SigVer: 2");  // 少了它响应不带 rsa 段
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, TIMEOUT);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curlWrite);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);

    CURLcode rc = curl_easy_perform(curl);
    long httpCode = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &httpCode);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (rc != CURLE_OK) throw std::runtime_error(std::string("网络连接失败：") + curl_easy_strerror(rc));
    if (httpCode != 200) throw std::runtime_error("HTTP " + std::to_string(httpCode));
    return body;
}

// ---------------------------------------------------------------- 请求构造

struct BuiltRequest {
    std::string url;
    std::string nonce;
};

static BuiltRequest buildUrl(const std::string& card, const std::string& mac,
                             bool wantCore = false, const std::string& lang = "cpp") {
    std::time_t now = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &now);
#else
    localtime_r(&now, &tm);
#endif
    char t14[32];
    std::strftime(t14, sizeof(t14), "%Y%m%d%H%M%S", &tm);

    std::string nonce = randomNonce();
    std::ostringstream qs;
    qs << "card=" << urlEncode(card)
       << "&mac=" << urlEncode(mac)
       << "&app=" << urlEncode(APP_NAME)
       << "&heart=1"
       << "&t=" << t14
       << "&_t=" << static_cast<long long>(now)
       << "&_n=" << nonce;
    if (wantCore) qs << "&_core=1&_lang=" << urlEncode(lang);
    return {API_BASE + "/" + USER_ID + "/check.php?" + qs.str(), nonce};
}

// ---------------------------------------------------------------- 解析与验签

struct Parsed {
    std::string data;
    std::string ts;
    std::string rsaB64;
};

static Parsed parseResponse(const std::string& raw) {
    // 响应：<data>|<ts>|sign=<md5>|alg=RS256|rsa=<base64>
    // data 本身可能含竖线（ok|valid|30|43200|n=xxx、error|card_not_found|n=xxx），
    // 所以先按 "|sign=" 切掉尾部，再从左侧最后一个 "|" 拆出 ts，前面全部是 data。
    size_t begin = raw.find_first_not_of(" \t\r\n");
    size_t end = raw.find_last_not_of(" \t\r\n");
    if (begin == std::string::npos) throw std::runtime_error("响应为空");
    std::string body = raw.substr(begin, end - begin + 1);

    size_t signIdx = body.find("|sign=");
    if (signIdx == std::string::npos) throw std::runtime_error("响应缺少 sign 段");
    std::string head = body.substr(0, signIdx);
    size_t sep = head.rfind('|');
    if (sep == std::string::npos) throw std::runtime_error("响应缺少时间戳段");

    Parsed p;
    p.data = head.substr(0, sep);
    p.ts = head.substr(sep + 1);
    if (p.ts.empty() || !std::all_of(p.ts.begin(), p.ts.end(), [](unsigned char c) { return std::isdigit(c); })) {
        throw std::runtime_error("响应时间戳非法");
    }

    size_t rsaPos = body.find("|rsa=", signIdx);
    if (rsaPos == std::string::npos) throw std::runtime_error("响应缺少 rsa 签名段（检查 X-Kami-SigVer 请求头）");
    p.rsaB64 = body.substr(rsaPos + 5);
    size_t nextPipe = p.rsaB64.find('|');
    if (nextPipe != std::string::npos) p.rsaB64.resize(nextPipe);
    if (p.rsaB64.empty()) throw std::runtime_error("响应缺少 rsa 签名段（检查 X-Kami-SigVer 请求头）");
    return p;
}

static void verifySignature(const std::string& card, const Parsed& p) {
    // 签名原文固定五段，只用值，顺序不可换
    std::string raw = USER_ID + "|" + APP_NAME + "|" + card + "|" + p.data + "|" + p.ts;
    std::string sig = base64Decode(p.rsaB64);
    if (sig.size() != 256) {
        throw std::runtime_error("签名长度 " + std::to_string(sig.size()) + " 字节，RSA-2048 应为 256");
    }

    BIO* bio = BIO_new_mem_buf(PUBLIC_KEY_PEM, -1);
    if (!bio) throw std::runtime_error("公钥加载失败");
    EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) throw std::runtime_error("公钥解析失败（PEM 是否完整？）");

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX* pctx = nullptr;
    bool ok = false;
    if (ctx && EVP_DigestVerifyInit(ctx, &pctx, EVP_sha256(), nullptr, pkey) == 1) {
        // PKCS#1 v1.5（不是 PSS）；EVP_DigestVerifyInit 默认即 v1.5，这里显式指定
        if (pctx) EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING);
        if (EVP_DigestVerifyUpdate(ctx, raw.data(), raw.size()) == 1 &&
            EVP_DigestVerifyFinal(ctx, reinterpret_cast<const unsigned char*>(sig.data()), sig.size()) == 1) {
            ok = true;
        }
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    if (!ok) throw std::runtime_error("RSA 验签失败：连接可能被篡改，或公钥/应用名不匹配");
}

static long checkWindow(const std::string& ts) {
    long long serverTs = std::stoll(ts);
    long long drift = std::llabs(static_cast<long long>(std::time(nullptr)) - serverTs);
    if (drift > WINDOW) throw std::runtime_error("时间偏差过大（" + std::to_string(drift) + " 秒），请校准系统时间");
    return static_cast<long>(drift);
}

// ---------------------------------------------------------------- 错误码

static std::string errorText(const std::string& code, const std::string& mac) {
    static const std::map<std::string, std::pair<std::string, std::string>> kMap = {
        {"empty_card",           {"请输入卡密", "input"}},
        {"invalid_card",         {"卡密格式不正确，请检查后重新输入", "input"}},
        {"card_not_found",       {"卡密不存在，请核对后重试", "input"}},
        {"expired",              {"卡密已到期，续费后可继续使用", "renew"}},
        {"too_frequent",         {"操作太频繁，请稍后再试", "cooldown"}},
        {"device_mismatch",      {"这台设备未授权，请联系客服解绑", "support"}},
        {"online_limit_reached", {"已在其他设备登录，请先退出或联系客服", "support"}},
        {"banned",               {"该卡密已被停用，请联系客服", "support"}},
        {"trial_used",           {"本机已使用过试用，购买后即可继续使用", "renew"}},
        {"system_locked",        {"服务暂时不可用，请稍后重试", "retry"}},
        {"missing_params",       {"请求参数不完整，请检查账号、应用名、机器码与卡密", "support"}},
        {"app_not_found",        {"应用不存在，请核对账号标识与应用名", "support"}},
        {"unbind_disabled",      {"该卡密未开启自助解绑，请联系管理员在后台开启", "support"}},
        {"not_bound",            {"当前卡密没有绑定设备，无需解绑，请直接验证", "input"}},
        {"not_activated",        {"卡密尚未激活，请先验证/激活后再解绑", "input"}},
        {"config_error",         {"应用配置缺失，请联系管理员", "support"}},
    };
    auto it = kMap.find(code);
    if (it == kMap.end()) {
        // 服务端直接返回的中文提示（如每日次数上限/剩余时长不足）原样展示
        for (unsigned char ch : code) {
            if (ch >= 0x80) return code;
        }
        return "未知错误（" + code + "），机器码：" + mac;
    }
    std::string text = it->second.first;
    if (it->second.second == "support") text += "\n机器码：" + mac;
    return text;
}

// ---------------------------------------------------------------- 主流程

static bool verify(const std::string& card) {
    std::string mac;
    try {
        mac = machineCode();
    } catch (const std::exception& e) {
        std::cout << "无法识别这台设备：" << e.what() << "\n";
        return false;
    }

    std::string body;
    BuiltRequest req;
    try {
        req = buildUrl(card, mac);
        body = httpGet(req.url);
    } catch (const std::exception& e) {
        std::cout << "网络连接失败：" << e.what() << "，请检查网络后重试\n";
        return false;
    }

    Parsed p;
    try {
        p = parseResponse(body);
        verifySignature(card, p);   // 先验签，再解析业务态
        checkWindow(p.ts);
    } catch (const std::exception& e) {
        std::cout << "响应校验失败：" << e.what() << "\n";
        return false;
    }

    // 防重放第二层：响应 data 里必须回带本次请求的 _n
    if (!hasNonce(p.data, req.nonce)) {
        std::cout << "响应与本次请求不匹配（疑似重放），请重试\n";
        return false;
    }

    auto parts = splitPipe(p.data);
    if (parts[0] == "ok") {
        std::string kind = parts.size() > 1 ? parts[1] : "";
        if (kind == "valid" && parts.size() >= 4) {
            std::cout << "授权成功：剩余 " << parts[2] << " 天 " << parts[3] << " 分钟\n";
        } else if (kind == "activate" && parts.size() >= 4) {
            std::cout << "激活成功：共 " << parts[2] << " 天，剩余 " << parts[3] << " 分钟\n";
        } else if (kind == "permanent") {
            std::cout << "授权成功：终身卡\n";
        } else {
            std::cout << "授权成功\n";
        }
        return true;
    }

    if (parts[0] == "error") {
        std::string code = parts.size() > 1 ? parts[1] : "unknown";
        std::cout << errorText(code, mac) << "\n";
        return false;
    }

    std::cout << "未知响应：" << p.data.substr(0, 80) << "\n";
    return false;
}

// ---------------------------------------------------------------- 自助解绑

static BuiltRequest buildUnbindUrl(const std::string& card, const std::string& mac) {
    std::time_t now = std::time(nullptr);
    std::string nonce = randomNonce();
    std::ostringstream qs;
    qs << "act=self_unbind"
       << "&card=" << urlEncode(card)
       << "&mac=" << urlEncode(mac)
       << "&app=" << urlEncode(APP_NAME)
       << "&_t=" << static_cast<long long>(now)
       << "&_n=" << nonce;
    return {API_BASE + "/" + USER_ID + "/check.php?" + qs.str(), nonce};
}

static bool selfUnbind(const std::string& card) {
    std::string mac;
    try {
        mac = machineCode();
    } catch (const std::exception& e) {
        std::cout << "解绑失败：无法识别这台设备：" << e.what() << "\n";
        return false;
    }

    std::string body;
    BuiltRequest req;
    try {
        req = buildUnbindUrl(card, mac);
        body = httpGet(req.url);
    } catch (const std::exception& e) {
        std::cout << "解绑失败：网络连接失败：" << e.what() << "，请稍后重试\n";
        return false;
    }

    Parsed p;
    try {
        p = parseResponse(body);
        verifySignature(card, p);   // 先验签
        checkWindow(p.ts);
    } catch (const std::exception& e) {
        std::cout << "解绑失败：响应校验失败：" << e.what() << "\n";
        return false;
    }

    if (!hasNonce(p.data, req.nonce)) {
        std::cout << "解绑失败：响应与本次请求不匹配（疑似重放），请重试\n";
        return false;
    }

    auto parts = splitPipe(p.data);
    if (!parts.empty() && parts[0] == "ok") {
        std::string msg = parts.size() > 1 && !parts[1].empty() ? parts[1] : "解绑成功";
        std::cout << "解绑成功：" << msg << "\n";
        return true;
    }
    if (!parts.empty() && parts[0] == "error") {
        std::string code = parts.size() > 1 ? parts[1] : "unknown";
        std::cout << "解绑失败：" << errorText(code, mac) << "\n";
        return false;
    }
    std::cout << "解绑失败：未知响应：" << p.data.substr(0, 80) << "\n";
    return false;
}

int main(int argc, char** argv) {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    bool unbind = (argc > 1 && std::string(argv[1]) == "--unbind");
    bool ok = unbind ? selfUnbind(CARD) : verify(CARD);
    curl_global_cleanup();
    return ok ? 0 : 1;
}
