#include <windows.h>
#include <string_view>
#include <fstream>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Networking.Vpn.h>

int __stdcall wWinMain(HINSTANCE, HINSTANCE, PWSTR arguments, int) {
    try {
        winrt::init_apartment();
        auto path = winrt::Windows::Storage::ApplicationData::Current().LocalFolder().Path() + L"\\control.log";
        std::ofstream log(path.c_str(), std::ios::app);
        log << "arguments=" << winrt::to_string(arguments) << std::endl;
        auto folder = winrt::Windows::Storage::ApplicationData::Current().LocalFolder();
        auto requestFile = folder.GetFileAsync(L"control-request.json").get();
        auto request = winrt::Windows::Data::Json::JsonObject::Parse(winrt::Windows::Storage::FileIO::ReadTextAsync(requestFile).get());
        auto disconnect = request.GetNamedString(L"action") == L"Disconnect";
        auto result = winrt::Windows::Networking::Vpn::VpnManagementErrorStatus::Other;
        winrt::Windows::Networking::Vpn::VpnManagementAgent agent;
        for (auto const& profile : agent.GetProfilesAsync().get()) {
            if (profile.ProfileName() == L"Cage VPN Dev") {
                result = disconnect ? agent.DisconnectProfileAsync(profile).get() : agent.ConnectProfileAsync(profile).get();
                break;
            }
        }
        log << "action=" << (disconnect ? "Disconnect" : "Connect") << " status=" << static_cast<int>(result) << std::endl;
        auto resultFile = folder.CreateFileAsync(L"control-result.json", winrt::Windows::Storage::CreationCollisionOption::ReplaceExisting).get();
        request.SetNamedValue(L"status", winrt::Windows::Data::Json::JsonValue::CreateNumberValue(static_cast<int>(result)));
        winrt::Windows::Storage::FileIO::WriteTextAsync(resultFile, request.Stringify()).get();
        return static_cast<int>(result);
    } catch (...) { return 1; }
    return 1;
}
