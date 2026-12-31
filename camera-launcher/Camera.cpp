#include <windows.h>
#include <winrt/base.h>
#include <winrt/Windows.ApplicationModel.Activation.h>
#include <winrt/Windows.ApplicationModel.Core.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.UI.Core.h>
#include <winrt/Windows.UI.Popups.h>
#include <cstdio>

extern "C" __declspec(dllimport) HRESULT WINAPI Shell_LaunchSessionByUri(const wchar_t* uri);

using namespace winrt;
using namespace Windows::ApplicationModel::Core;
using namespace Windows::UI::Core;

struct Camera : implements<Camera, IFrameworkViewSource, IFrameworkView> {
    IFrameworkView CreateView() { return *this; }
    void Initialize(CoreApplicationView const& view) {
        view.Activated([](auto&&, auto&&) {
            CoreWindow::GetForCurrentThread().Activate();
            auto folder = Windows::Storage::ApplicationData::Current().LocalFolder().Path();
            auto file = std::wstring(folder) + L"\\launch.log";
            HANDLE log = CreateFile2(file.c_str(), GENERIC_WRITE, FILE_SHARE_READ, CREATE_ALWAYS, nullptr);
            HRESULT result = Shell_LaunchSessionByUri(L"app://5B04B775-356B-4AA0-AAF8-6491FFEA5631/Default");
            wchar_t status[64];
            swprintf_s(status, L"Camera Mi 4: 0x%08X", (unsigned)result);
            if (log != INVALID_HANDLE_VALUE) {
                DWORD written;
                WriteFile(log, status, DWORD(wcslen(status)*sizeof(wchar_t)), &written, nullptr);
                CloseHandle(log);
            }
            if (FAILED(result)) {
                Windows::UI::Popups::MessageDialog(status).ShowAsync();
            } else {
                CoreApplication::Exit();
            }
        });
    }
    void SetWindow(CoreWindow const&) {}
    void Load(hstring const&) {}
    void Run() {
        CoreWindow::GetForCurrentThread().Dispatcher().ProcessEvents(CoreProcessEventsOption::ProcessUntilQuit);
    }
    void Uninitialize() {}
};

int __stdcall wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    init_apartment(apartment_type::multi_threaded);
    CoreApplication::Run(make<Camera>());
    return 0;
}
