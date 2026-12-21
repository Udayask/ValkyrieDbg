#include "fake_d3d12.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>
#include <windows.h>

namespace {

// Classic Win32 SetThreadName exception (0x406D1388) that games frequently throw
// to verify our debugger ignores benign first-chance exceptions outside target DLLs.
#pragma pack(push, 8)
struct ThreadNameInfo {
    DWORD dwType;
    LPCSTR szName;
    DWORD dwThreadID;
    DWORD dwFlags;
};
#pragma pack(pop)

void TriggerBenignThreadNameException(const char* name) {
    ThreadNameInfo info{};
    info.dwType = 0x1000;
    info.szName = name;
    info.dwThreadID = static_cast<DWORD>(-1);
    info.dwFlags = 0;

    __try {
        RaiseException(0x406D1388, 0, sizeof(info) / sizeof(ULONG_PTR),
                       reinterpret_cast<ULONG_PTR*>(&info));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void WorkerRecordLoop(IFakeD3D12Device* device, uint32_t workerId, int loops, bool infinite) {
    std::string listName = "WorkerCmdList_" + std::to_string(workerId);
    TriggerBenignThreadNameException(listName.c_str());

    IFakeD3D12GraphicsCommandList* cmdList = device->CreateCommandList(1u << workerId, listName.c_str());

    FakePipelineStateDesc pso{};
    pso.debugName = (workerId == 0) ? "MainOpaquePSO" : "ShadowPassPSO";
    pso.numRenderTargets = 2;
    pso.rtvFormats[0] = FakeFormat::R8G8B8A8_UNORM;
    pso.rtvFormats[1] = FakeFormat::R32G32B32A32_FLOAT;
    pso.defaultViewport = {0.0f, 0.0f, 1920.0f, 1080.0f, 0.0f, 1.0f};
    pso.sampleCount = 4;
    pso.depthEnable = true;

    cmdList->SetPipelineState(&pso);

    for (int i = 0; infinite || i < loops; ++i) {
        cmdList->DrawInstanced(36 + workerId * 6, 2 + (i % 4), i * 3, workerId);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }

    std::printf("[host] worker %u finished (%llu draws)\n",
                workerId, static_cast<unsigned long long>(cmdList->GetDrawCount()));
    cmdList->Release();
}

} // namespace

int main(int argc, char** argv) {
    int loops = 4;
    bool infinite = false;
    bool triggerCrash = false;
    bool triggerHang = false;
    bool reloadDll = false;
    uint32_t edgeMode = 0;
    int workerCount = 2;
    bool runOptDll = false;
    bool loadNoExpDll = false;
    bool condLoop = false;
    std::string profScenario;
    uint32_t profDurationMs = 1000;
    int waitMs = 0;
    std::string echoArg;
    std::string pidFile;  // optional: write our Win32 PID here (used when stdout is unreachable, e.g. Winlator)

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--infinite") == 0) {
            infinite = true;
        } else if (std::strcmp(argv[i], "--crash") == 0) {
            triggerCrash = true;
        } else if (std::strcmp(argv[i], "--hang") == 0) {
            triggerHang = true;
        } else if (std::strcmp(argv[i], "--reload-dll") == 0) {
            reloadDll = true;
        } else if (std::strcmp(argv[i], "--opt") == 0) {
            runOptDll = true;
        } else if (std::strcmp(argv[i], "--noexp") == 0) {
            loadNoExpDll = true;
        } else if (std::strcmp(argv[i], "--cond-loop") == 0) {
            condLoop = true;
        } else if (std::strcmp(argv[i], "--prof") == 0 && i + 1 < argc) {
            profScenario = argv[++i];
        } else if (std::strcmp(argv[i], "--prof-ms") == 0 && i + 1 < argc) {
            profDurationMs = static_cast<uint32_t>(std::atoi(argv[++i]));
        } else if (std::strcmp(argv[i], "--wait-ms") == 0 && i + 1 < argc) {
            waitMs = std::atoi(argv[++i]);
        } else if (std::strcmp(argv[i], "--pid-file") == 0 && i + 1 < argc) {
            pidFile = argv[++i];
        } else if (std::strcmp(argv[i], "--echo-arg") == 0 && i + 1 < argc) {
            echoArg = argv[++i];
        } else if (std::strcmp(argv[i], "--edge") == 0 && i + 1 < argc) {
            edgeMode = static_cast<uint32_t>(std::atoi(argv[++i]));
        } else if (std::strcmp(argv[i], "--loops") == 0 && i + 1 < argc) {
            loops = std::atoi(argv[++i]);
        } else if (std::strcmp(argv[i], "--workers") == 0 && i + 1 < argc) {
            workerCount = std::atoi(argv[++i]);
        }
    }

    if (!echoArg.empty()) {
        std::string msg = "[host] echoArg=" + echoArg + "\n";
        OutputDebugStringA(msg.c_str()); // HOST_ECHO_ARG_BP
    }
    if (waitMs > 0) {
        Sleep(static_cast<DWORD>(waitMs));
    }
    if (loadNoExpDll) {
        HMODULE noExp = LoadLibraryA("fake_noexp.dll");
        if (noExp) FreeLibrary(noExp);
    }
    if (runOptDll) {
        HMODULE optDll = LoadLibraryA("fake_d3d12_opt.dll");
        if (!optDll) return 20;
        using PfnOptRun = uint64_t(__cdecl*)(uint32_t);
        auto fn = reinterpret_cast<PfnOptRun>(GetProcAddress(optDll, "FakeD3D12OptRun"));
        if (!fn) return 21;
        uint64_t optRes = fn(7u);
        std::printf("[host] opt result=%llu\n", static_cast<unsigned long long>(optRes));
        FreeLibrary(optDll);
        return 0;
    }

    std::printf("[host] starting (pid=%lu, loops=%d, workers=%d)\n",
                static_cast<unsigned long>(GetCurrentProcessId()), loops, workerCount);
    std::fflush(stdout);
    if (!pidFile.empty()) {
        if (FILE* pf = std::fopen(pidFile.c_str(), "w")) {
            std::fprintf(pf, "%lu\n", static_cast<unsigned long>(GetCurrentProcessId()));
            std::fclose(pf);
        }
    }

    TriggerBenignThreadNameException("MainRenderThread");

    // Dynamically load fake_d3d12.dll (simulating games loading d3d12.dll via LoadLibrary)
    HMODULE dll = LoadLibraryA("fake_d3d12.dll");
    if (!dll) {
        std::fprintf(stderr, "[host] failed to LoadLibraryA(fake_d3d12.dll), err=%lu\n",
                     static_cast<unsigned long>(GetLastError()));
        return 1;
    }

    if (condLoop) {
        // Conditional-breakpoint / data-tip fixture: FakeCondLoop iterates i = 0..19 (cases 183-186).
        using PfnCondLoop = uint32_t(__cdecl*)(int);
        auto fn = reinterpret_cast<PfnCondLoop>(GetProcAddress(dll, "FakeCondLoop"));
        if (!fn) return 22;
        uint32_t res = fn(20);
        std::printf("[host] cond-loop result=%u\n", res);
        std::fflush(stdout);
        FreeLibrary(dll);
        return 0;
    }

    if (!profScenario.empty()) {
        // ValkyrieProf benchmark workloads (HANDOFF §8.6): hot, mem, thunk, wait.
        if (profScenario == "thunk") {
            using PfnThunkLeaf = uint64_t(__cdecl*)(uint64_t);
            auto leaf = reinterpret_cast<PfnThunkLeaf>(GetProcAddress(dll, "FakeD3D12ProfThunkLeaf"));
            if (!leaf) return 23;
            volatile uint64_t acc = 0;
            uint64_t calls = 0;
            const ULONGLONG deadline = GetTickCount64() + (profDurationMs ? profDurationMs : 1000u);
            while (GetTickCount64() < deadline) {
                for (int k = 0; k < 4096; ++k) {
                    acc = leaf(acc + static_cast<uint64_t>(k));
                }
                calls += 4096;
            }
            std::printf("[prof] scenario=thunk expected=ec_thunks_nonzero calls=%llu acc=%llu\n",
                        static_cast<unsigned long long>(calls), static_cast<unsigned long long>(acc));
            std::fflush(stdout);
        } else {
            using PfnProfRun = uint64_t(__cdecl*)(const char*, uint32_t);
            auto run = reinterpret_cast<PfnProfRun>(GetProcAddress(dll, "FakeD3D12ProfRun"));
            if (!run) return 24;
            run(profScenario.c_str(), profDurationMs);
        }
        FreeLibrary(dll);
        return 0;
    }

    auto createDevice = reinterpret_cast<PFN_FakeD3D12CreateDevice>(
        GetProcAddress(dll, "FakeD3D12CreateDevice"));
    if (!createDevice) {
        std::fprintf(stderr, "[host] GetProcAddress(FakeD3D12CreateDevice) failed\n");
        return 2;
    }

    IFakeD3D12Device* device = nullptr;
    int hr = createDevice(0, &device);
    if (hr != 0 || !device) {
        std::fprintf(stderr, "[host] FakeD3D12CreateDevice failed: %d\n", hr);
        return 3;
    }

    FakeResourceDesc texDesc{};
    texDesc.width = 1920;
    texDesc.height = 1080;
    texDesc.depthOrArraySize = 1;
    texDesc.mipLevels = 1;
    texDesc.format = FakeFormat::R8G8B8A8_UNORM;
    texDesc.flags = 0x3;
    uint64_t resHandle = device->CreateCommittedResource(&texDesc);
    std::printf("[host] created committed resource handle=%llu\n",
                static_cast<unsigned long long>(resHandle));

    if (triggerCrash) {
        std::printf("[host] triggering intentional Access Violation inside fake_d3d12.dll...\n");
        std::fflush(stdout);
        device->SimulateNullDescriptorCrash(5);
    }

    if (triggerHang) {
        std::printf("[host] entering infinite GPU fence wait inside fake_d3d12.dll...\n");
        std::fflush(stdout);
        device->SimulateFenceWaitHang(999);
    }

    if (edgeMode != 0) {
        uint32_t edgeOut = device->RunTypeAndFlowEdgeCases(edgeMode);
        std::printf("[host] edge mode %u result=%u\n", edgeMode, edgeOut);
        device->Release();
        FreeLibrary(dll);
        return 0;
    }

    if (reloadDll) {
        // Test FreeLibrary + reload LoadLibrary cycle!
        device->Release();
        FreeLibrary(dll);
        dll = LoadLibraryA("fake_d3d12.dll");
        if (!dll) return 10;
        createDevice = reinterpret_cast<PFN_FakeD3D12CreateDevice>(GetProcAddress(dll, "FakeD3D12CreateDevice"));
        if (!createDevice || createDevice(1, &device) != 0 || !device) return 11;
    }

    std::vector<std::thread> workers;
    workers.reserve(workerCount);
    for (int w = 0; w < workerCount; ++w) {
        workers.emplace_back(WorkerRecordLoop, device, static_cast<uint32_t>(w), loops, infinite);
    }
    for (auto& t : workers) {
        t.join();
    }

    device->Release();
    FreeLibrary(dll);
    std::printf("[host] clean exit\n");
    return 0;
}
