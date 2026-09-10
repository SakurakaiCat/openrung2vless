// clash-saver: double-click helper that drops a fresh clash.yaml on the desktop.
//
// Build (MinGW-w64, from a Unix shell):
//   x86_64-w64-mingw32-g++ -std=c++17 -O2 -s -mwindows \
//       -o clash-saver.exe clash-saver.cpp -lole32 -lshell32

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shlobj.h>

#include <string>

namespace {

// Rendered Clash.Meta (mihomo) config; refreshed with each build.
const char kClashYAML[] = R"clashyaml(mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
proxies:
  - name: "🇰🇷 韩国 01"
    type: vless
    server: 3.38.78.137
    port: 443
    uuid: 4c425175-1d76-430e-992f-7b66534f1df5
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: www.cloudflare.com
    client-fingerprint: chrome
    reality-opts:
      public-key: 76Jjb1nASXIrV8TeJPv4htxybFEQryWjBbMDYpTcyBQ
      short-id: c2665c213e33e7ff
  - name: "🇯🇵 日本 01"
    type: vless
    server: 52.69.27.164
    port: 443
    uuid: 95befa3a-0d64-4bb5-97ef-95c8dc092a39
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: www.cloudflare.com
    client-fingerprint: chrome
    reality-opts:
      public-key: nSzaYNENafFfOSYRNFjujtdbBAMCJ__qGTlsZH_tOAs
      short-id: 64cf6f458bc6efa7
  - name: "🇮🇳 India"
    type: vless
    server: 172.232.118.174
    port: 443
    uuid: a78f818d-a81a-478b-8d9d-2240424f1071
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: www.cloudflare.com
    client-fingerprint: chrome
    reality-opts:
      public-key: l0TU3ZZfpjse2yLir81_sdD_4sYrY73oYng_A0vyKS0
      short-id: 70a0bddf9199d74f
  - name: "🇯🇵 日本 02"
    type: vless
    server: 54.64.176.180
    port: 443
    uuid: aaee261c-4b8e-4589-a6fd-ff5db7a221da
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: www.cloudflare.com
    client-fingerprint: chrome
    reality-opts:
      public-key: -qO9qrz6ceyzrZBKtp-sY4qIuLcvd-hW-0xq7b9VtUk
      short-id: 6c345aa4c43087cb
  - name: "🇰🇷 韩国 02"
    type: vless
    server: 43.203.12.212
    port: 443
    uuid: 8c553f06-7676-4813-9fa5-fcb56f2fd6b1
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: www.cloudflare.com
    client-fingerprint: chrome
    reality-opts:
      public-key: -RHSZ3Pwhrafro2QLM_Yx8a6tvCbjgR-59ivww7S93Q
      short-id: 4e4206bb71908f6b
  - name: "🇯🇵 日本 03"
    type: vless
    server: 35.79.28.54
    port: 443
    uuid: 7e2b9eb4-668d-4614-af02-54e460db7676
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: www.cloudflare.com
    client-fingerprint: chrome
    reality-opts:
      public-key: bZ6uM6I_UWdxhnYagwWqvTWldGOFqakgKsY-DqeoZA8
      short-id: ef07347b37b9509f
  - name: "🇯🇵 日本 04"
    type: vless
    server: 54.64.138.128
    port: 443
    uuid: c9656035-e0f7-4cd5-aac1-6dffdfb9c981
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: www.cloudflare.com
    client-fingerprint: chrome
    reality-opts:
      public-key: z0IlBBrPw7bt1U-L7r-swCXwVGWNwtPR29rWfjGjuQk
      short-id: 1678674ec4e03e89
  - name: "🇰🇷 韩国 03"
    type: vless
    server: 43.200.66.92
    port: 443
    uuid: 27fc76ad-904a-414b-a1d4-1633bb24c793
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: www.cloudflare.com
    client-fingerprint: chrome
    reality-opts:
      public-key: FSCl9D0Dr59YchkO-gAlFPw4gRWcByqtJTxgCoyv2z0
      short-id: 55c1195e213b7bd7
  - name: "🇩🇪 德国 01"
    type: vless
    server: 49.13.92.156
    port: 443
    uuid: c686af39-cfe4-4c67-bc99-536a505af27e
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: www.cloudflare.com
    client-fingerprint: chrome
    reality-opts:
      public-key: QfQwHAZyrDBB7m_NWWSbzblY83R_F8SaqnVA3nTHERQ
      short-id: 683e7a619f453455
  - name: "🇩🇪 德国 02"
    type: vless
    server: 167.233.246.24
    port: 443
    uuid: 6174003f-cf7e-422f-aa35-662e29debb6a
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: www.cloudflare.com
    client-fingerprint: chrome
    reality-opts:
      public-key: Ev15XWL-wmNE0yTTtYf_bG_G_YN1x2nYaV42JGtQogU
      short-id: eb4304893f55fa82
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - "🇰🇷 韩国 01"
      - "🇯🇵 日本 01"
      - "🇮🇳 India"
      - "🇯🇵 日本 02"
      - "🇰🇷 韩国 02"
      - "🇯🇵 日本 03"
      - "🇯🇵 日本 04"
      - "🇰🇷 韩国 03"
      - "🇩🇪 德国 01"
      - "🇩🇪 德国 02"
      - DIRECT
)clashyaml";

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
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    BOOL ok = WriteFile(file, data, static_cast<DWORD>(size), &written, nullptr);
    CloseHandle(file);
    return ok && written == size;
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR, int) {
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) {
        MessageBoxW(nullptr, L"COM 初始化失败。", L"clash-saver", MB_ICONERROR);
        return 1;
    }

    std::wstring desktop = DesktopPath();
    if (desktop.empty()) {
        MessageBoxW(nullptr, L"无法定位桌面目录。", L"clash-saver", MB_ICONERROR);
        CoUninitialize();
        return 1;
    }

    std::wstring target = desktop + L"\\clash.yaml";
    if (!WriteFileBytes(target, kClashYAML, sizeof(kClashYAML) - 1)) {
        MessageBoxW(nullptr, (L"写入失败：\n" + target).c_str(),
                    L"clash-saver", MB_ICONERROR);
        CoUninitialize();
        return 1;
    }

    MessageBoxW(nullptr, (L"已保存新的配置文件到桌面：\n" + target).c_str(),
                L"clash-saver", MB_ICONINFORMATION);
    CoUninitialize();
    return 0;
}
