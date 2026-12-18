#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <roapi.h>
#include <winstring.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.ApplicationModel.Background.h>
#include <winrt/Windows.ApplicationModel.Core.h>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Networking.h>
#include <winrt/Windows.Networking.Sockets.h>
#include <winrt/Windows.Networking.Vpn.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Storage.Streams.h>
#include <cstdio>
#include <cmath>
#include <cstring>
#include <mutex>
#include <atomic>
#include <memory>
#include <thread>
#include <vector>
#include "PacketFFI.h"

using namespace winrt;
using namespace winrt::Windows::Foundation;
using namespace winrt::Windows::ApplicationModel::Background;
using namespace winrt::Windows::Networking;
using namespace winrt::Windows::Networking::Sockets;
using namespace winrt::Windows::Networking::Vpn;
using namespace winrt::Windows::Storage;
using namespace winrt::Windows::Data::Json;

static void Log(std::string const& message) noexcept {
    static std::mutex mutex;
    static std::wstring path;
    std::lock_guard lock(mutex);
    try {
        if (path.empty()) path = (ApplicationData::Current().LocalFolder().Path() + L"\\vpn.log").c_str();
        FILE* file = nullptr;
        _wfopen_s(&file, path.c_str(), L"ab");
        if (file) { fprintf(file, "%llu %s\n", GetTickCount64(), message.c_str()); fclose(file); }
    } catch (...) {}
}

// Exclusion routes are bound to the transport interface and must not use the loopback adapter.
// The destination remains a local address, so response IP packets stay within the same host.
static HostName TransportAddress(uint32_t interfaceIndex) {
    ULONG size = 16 * 1024;
    std::vector<uint8_t> buffer(size);
    auto adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    auto result = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
        nullptr, adapters, &size);
    if (result == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(size);
        adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        result = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr, adapters, &size);
    }
    if (result != NO_ERROR) throw hresult_error(HRESULT_FROM_WIN32(result));
    for (auto adapter = adapters; adapter; adapter = adapter->Next) {
        if (adapter->IfIndex != interfaceIndex || adapter->OperStatus != IfOperStatusUp || adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        for (auto address = adapter->FirstUnicastAddress; address; address = address->Next) {
            if (address->DadState != IpDadStatePreferred || address->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto ipv4 = reinterpret_cast<sockaddr_in*>(address->Address.lpSockaddr);
            wchar_t text[INET_ADDRSTRLEN]{};
            if (InetNtopW(AF_INET, &ipv4->sin_addr, text, INET_ADDRSTRLEN)) return HostName(text);
        }
    }
    throw hresult_invalid_argument(L"Physical egress interface has no usable IPv4 address");
}

struct OutputState {
    std::mutex mutex;
    agile_ref<winrt::Windows::Storage::Streams::IOutputStream> stream;
    std::atomic_bool active{false};
    std::atomic_uint64_t packets{0};
};

static int32_t Output(void* context, uint8_t const* data, size_t size) noexcept {
    auto& state = *static_cast<OutputState*>(context);
    // Rust runtime threads have no WinRT apartment; pair each initialization with uninitialization.
    auto initialized = RoInitialize(RO_INIT_MULTITHREADED);
    if (FAILED(initialized)) return 0;
    struct Apartment { ~Apartment() { RoUninitialize(); } } apartment;
    try {
        if (!state.active.load()) return 1;
        std::lock_guard lock(state.mutex);
        if (!state.active.load()) return 1;
        if (size > 1500) throw hresult_invalid_argument();
        // Deliver only to the local transport within the same AppContainer; Channel is handled by Decapsulate.
        winrt::Windows::Storage::Streams::DataWriter writer(state.stream.get());
        writer.WriteBytes(array_view<uint8_t const>(data, data + size));
        writer.StoreAsync().get();
        writer.DetachStream();
        ++state.packets;
        return 1;
    } catch (std::exception const& e) { Log(std::string("OUTPUT failed: ") + e.what()); }
    catch (...) { Log("OUTPUT failed"); }
    return 0;
}

struct Plugin : implements<Plugin, IVpnPlugIn> {
    // Serialize input and handle handoff; OS callbacks must not wait on Rust threads that may call VPN Channel.
    std::mutex lifecycle;
    std::shared_ptr<OutputState> output;
    void* core = nullptr;
    DatagramSocket transport{nullptr};
    DatagramSocket feeder{nullptr};
    uint64_t incoming = 0, dropped = 0, bypassInput = 0;
    struct Network { std::vector<uint8_t> bytes; uint8_t prefix; };
    std::vector<Network> excludedNetworks;

    ~Plugin() { Stop(); }
    void Stop() noexcept {
        std::lock_guard lock(lifecycle);
        StopLocked();
    }
    void StopLocked() noexcept {
        auto retired = std::move(output);
        auto handle = core;
        core = nullptr;
        if (retired) retired->active.store(false);
        auto retiredFeeder = std::move(feeder);
        feeder = nullptr;
        auto retiredTransport = std::move(transport);
        transport = nullptr;
        if (handle) {
            // Packet reinjection may still wait inside Windows for the current event to finish, so let the OS callback return first.
            // This thread retains the context until stop returns; the next session uses a fresh context.
            try {
                std::thread([handle, retired, retiredTransport, retiredFeeder] {
                    auto initialized = RoInitialize(RO_INIT_MULTITHREADED);
                    packet_stop(handle);
                    Log("CORE stopped");
                    if (SUCCEEDED(initialized)) RoUninitialize();
                }).detach();
            } catch (...) {
                // Cannot wait synchronously in an OS callback; terminate the host if thread creation fails so the OS reclaims the session.
                Log("CORE cleanup thread failed");
                TerminateProcess(GetCurrentProcess(), ERROR_NOT_ENOUGH_MEMORY);
            }
        }
    }

    void Connect(VpnChannel const& channel) {
        std::lock_guard lock(lifecycle);
        try {
            StopLocked();
            incoming = dropped = bypassInput = 0;
            excludedNetworks.clear();
            auto file = ApplicationData::Current().LocalFolder().GetFileAsync(L"settings.json").get();
            auto settings = JsonObject::Parse(FileIO::ReadTextAsync(file).get());
            auto index = settings.GetNamedNumber(L"interfaceIndex");
            if (index < 1 || index > UINT32_MAX || std::floor(index) != index) throw hresult_invalid_argument();
            auto config = to_string(settings.GetNamedObject(L"proxyConfig").Stringify());
            auto requested = to_string(settings.GetNamedArray(L"routes").Stringify());
            std::unique_ptr<char, decltype(&free_string)> planJson(
                packet_routes_json(reinterpret_cast<uint8_t const*>(config.data()), config.size(),
                    reinterpret_cast<uint8_t const*>(requested.data()), requested.size()), free_string);
            if (!planJson) throw hresult_invalid_argument(L"Invalid configuration or capture routes");
            auto plan = JsonObject::Parse(to_hstring(planJson.get()));
            auto routes = single_threaded_vector<VpnRoute>();
            auto routes6 = single_threaded_vector<VpnRoute>();
            auto exclusions = single_threaded_vector<VpnRoute>();
            auto exclusions6 = single_threaded_vector<VpnRoute>();
            for (auto const& key : {L"inclusions", L"exclusions"}) {
                bool excluded = std::wstring_view(key) == L"exclusions";
                for (auto const& value : plan.GetNamedArray(key)) {
                    auto route = value.GetObject();
                    auto prefix = route.GetNamedNumber(L"prefix");
                    auto address = HostName(route.GetNamedString(L"address"));
                    bool v6 = address.Type() == HostNameType::Ipv6;
                    if ((!v6 && address.Type() != HostNameType::Ipv4) || prefix < 0 || prefix > (v6 ? 128 : 32) || std::floor(prefix) != prefix) throw hresult_invalid_argument();
                    auto target = excluded ? (v6 ? exclusions6 : exclusions) : (v6 ? routes6 : routes);
                    target.Append(VpnRoute(address, static_cast<uint8_t>(prefix)));
                    if (excluded) {
                        Network network{{}, static_cast<uint8_t>(prefix)};
                        for (auto const& byte : route.GetNamedArray(L"bytes")) network.bytes.push_back(static_cast<uint8_t>(byte.GetNumber()));
                        if (network.bytes.size() != (v6 ? 16u : 4u)) throw hresult_invalid_argument();
                        excludedNetworks.push_back(std::move(network));
                    }
                }
            }
            Log("ROUTES " + to_string(plan.Stringify()));
            // Windows treats an empty inclusion list as default capture, so it cannot represent full bypass.
            if (routes.Size() == 0) {
                Log("BYPASS all; VPN not started");
                channel.TerminateConnection(L"All capture routes are bypassed; VPN is not needed");
                return;
            }
            output = std::make_shared<OutputState>();
            uint8_t error[2048]{};
            auto localTransport = TransportAddress(static_cast<uint32_t>(index));
            auto managementDirectory = to_string(ApplicationData::Current().LocalFolder().Path() + L"\\cage-runtimes");
            core = packet_start_registered(reinterpret_cast<uint8_t const*>(config.data()), config.size(),
                static_cast<uint32_t>(index), reinterpret_cast<uint8_t const*>(managementDirectory.data()), managementDirectory.size(),
                output.get(), Output, error, sizeof(error));
            if (!core) { Log(std::string("CORE failed: ") + reinterpret_cast<char*>(error)); throw hresult_error(E_FAIL); }
            feeder = DatagramSocket();
            feeder.BindEndpointAsync(localTransport, L"0").get();
            transport = DatagramSocket();
            channel.AssociateTransport(transport, nullptr);
            transport.ConnectAsync(localTransport, feeder.Information().LocalPort()).get();
            auto stream = feeder.GetOutputStreamAsync(localTransport, transport.Information().LocalPort()).get();
            output->stream = make_agile(stream);
            VpnRouteAssignment assignment;
            assignment.Ipv4InclusionRoutes(routes);
            assignment.Ipv4ExclusionRoutes(exclusions);
            assignment.Ipv6InclusionRoutes(routes6);
            assignment.Ipv6ExclusionRoutes(exclusions6);
            auto address = HostName(settings.GetNamedString(L"address", L"10.254.254.2"));
            auto address6 = HostName(settings.GetNamedString(L"address6", L"fdfe:dcba:9876::2"));
            if (address.Type() != HostNameType::Ipv4 || address6.Type() != HostNameType::Ipv6) throw hresult_invalid_argument();
            // Keep dual-stack addresses across reconnects on the same channel; actual capture scope is determined solely by inclusion and exclusion routes.
            auto ips = single_threaded_vector<HostName>({address});
            auto ips6 = single_threaded_vector<HostName>({address6});
            output->active.store(true);
            channel.StartWithMainTransport(ips.GetView(), ips6.GetView(), nullptr, assignment, nullptr, 1500, 1512, false, transport);
            Log("CONNECTED interface=" + std::to_string(static_cast<uint32_t>(index)));
        } catch (hresult_error const& e) {
            Log("CONNECT failed: " + to_string(e.message()));
            StopLocked();
            try { channel.Stop(); } catch (...) {}
            channel.TerminateConnection(L"Failed to start proxy; see runtime logs for details");
        } catch (std::exception const& e) {
            Log(std::string("CONNECT failed: ") + e.what());
            StopLocked();
            try { channel.Stop(); } catch (...) {}
            channel.TerminateConnection(L"Failed to start proxy; see runtime logs for details");
        }
    }

    void Disconnect(VpnChannel const& channel) {
        Log("DISCONNECT begin");
        { std::lock_guard lock(lifecycle);
            auto count = output ? output->packets.load() : 0;
            StopLocked();
            Log("DISCONNECTED input=" + std::to_string(incoming) + " output=" + std::to_string(count) + " dropped=" + std::to_string(dropped) + " bypassInput=" + std::to_string(bypassInput));
        }
        channel.Stop();
    }
    void Encapsulate(VpnChannel const& channel, VpnPacketBufferList const& packets, VpnPacketBufferList const&) {
        bool failed = false;
        { std::lock_guard lock(lifecycle);
            auto count = packets.Size();
            for (uint32_t index = 0; index < count; ++index) {
                auto packet = packets.RemoveAtBegin();
                // Rust has copied the data; keep the original buffer in the input list for framework reclamation.
                packets.Append(packet);
                auto buffer = packet.Buffer();
                if (!core) continue;
                auto data = buffer.data();
                auto size = buffer.Length();
                auto version = size ? data[0] >> 4 : 0;
                auto width = version == 4 && size >= 20 ? 4u : version == 6 && size >= 40 ? 16u : 0u;
                if (width) {
                    auto destination = data + (width == 4 ? 16 : 24);
                    for (auto const& network : excludedNetworks) {
                        if (network.bytes.size() != width) continue;
                        auto whole = network.prefix / 8;
                        auto bits = network.prefix % 8;
                        if (memcmp(destination, network.bytes.data(), whole) == 0 &&
                            (!bits || ((destination[whole] ^ network.bytes[whole]) & (0xff << (8 - bits))) == 0)) {
                            ++bypassInput;
                            break;
                        }
                    }
                }
                auto result = packet_input(core, buffer.data(), buffer.Length());
                if (result == 1) ++incoming;
                else if (result == 0) ++dropped;
                else failed = true;
            }
        }
        if (failed) { Log("INPUT failed"); channel.TerminateConnection(L"Proxy session terminated"); }
    }
    void Decapsulate(VpnChannel const& channel, VpnPacketBuffer const& incomingPacket, VpnPacketBufferList const& received, VpnPacketBufferList const&) {
        auto bytes = incomingPacket.Buffer();
        auto size = bytes.Length();
        if (size < 20 || size > 1500) return;
        auto version = bytes.data()[0] >> 4;
        if (version != 4 && version != 6) return;
        if (version == 6 && size < 40) return;
        auto packet = channel.GetVpnReceivePacketBuffer();
        auto buffer = packet.Buffer();
        if (size > buffer.Capacity()) throw hresult_invalid_argument();
        memcpy(buffer.data(), bytes.data(), size);
        buffer.Length(size);
        received.Append(packet);
    }
    void GetKeepAlivePayload(VpnChannel const& channel, VpnPacketBuffer& packet) {
        Log("KEEPALIVE");
        channel.RequestVpnPacketBuffer(VpnDataPathType::Send, packet);
        packet.Buffer().Length(1);
        packet.Buffer().data()[0] = 0;
    }
};

struct Task : implements<Task, IBackgroundTask> {
    void Run(IBackgroundTaskInstance const& instance) {
        auto deferral = instance.GetDeferral();
        instance.Canceled([](auto const&, BackgroundTaskCancellationReason reason) {
            Log("TASK canceled reason=" + std::to_string(static_cast<int>(reason)));
        });
        try {
#ifdef CAGE_VPN_HOST
            Log("TASK factory=host");
#else
            Log("TASK factory=dll");
#endif
            static IVpnPlugIn plugin = make<Plugin>();
                VpnChannel::ProcessEventAsync(plugin, instance.TriggerDetails());
        } catch (hresult_error const& e) { Log("TASK failed: " + to_string(e.message())); }
        deferral.Complete();
    }
};
struct Factory : implements<Factory, winrt::Windows::Foundation::IActivationFactory> {
    IInspectable ActivateInstance() { return make<Task>(); }
};
struct Activation : implements<Activation, IGetActivationFactory> {
    IInspectable GetActivationFactory(hstring const& name) {
        if (name == L"CageVpn.Task") return make<Factory>();
        throw hresult_class_not_available();
    }
};
#ifdef CAGE_VPN_HOST
int __stdcall wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    try {
        init_apartment(apartment_type::multi_threaded);
        Log("HOST started");
        winrt::Windows::ApplicationModel::Core::CoreApplication::RunWithActivationFactories(make<Activation>());
        return 0;
    } catch (hresult_error const& e) { Log("HOST failed: " + to_string(e.message())); return 1; }
}
#else
extern "C" HRESULT __stdcall DllGetActivationFactory(HSTRING name, void** factory) noexcept {
    try {
        *factory = nullptr;
        if (std::wstring_view(WindowsGetStringRawBuffer(name, nullptr)) != L"CageVpn.Task") return CLASS_E_CLASSNOTAVAILABLE;
        *factory = detach_abi(make<Factory>());
        return S_OK;
    } catch (...) { return to_hresult(); }
}
extern "C" HRESULT __stdcall DllCanUnloadNow() { return S_FALSE; }
#endif
