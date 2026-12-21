#include "fake_d3d12.hpp"

#include <algorithm>
#include <atomic>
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

// ValkyrieProf Phase 0, spikes 4 + 5 (HANDOFF §8.7, `--prof probe`). Workers name themselves (Wine forwards
// thread names to /proc/<pid>/task/<tid>/comm, so adb sees which Linux tid each one is) and dump their own TEB,
// to find the TEB offset that holds the Linux tid. FakeD3D12ProbeSample then samples them at 1 kHz.
__declspec(noinline) void ProbeSpinX64(volatile LONG* stop, volatile uint64_t* sink) {
    uint64_t acc = 0x9E3779B97F4A7C15ULL;
    while (!*stop) {
        for (int i = 0; i < 4096; ++i) {
            acc = (acc ^ (acc >> 7)) * 0xff51afd7ed558ccdULL; // PROBE_SPIN_LINE
        }
        *sink = acc;
    }
}

void ProbeNameThread(const char* name) {
    using PfnSetDesc = HRESULT(WINAPI*)(HANDLE, PCWSTR);
    auto setDesc = reinterpret_cast<PfnSetDesc>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetThreadDescription"));
    wchar_t wname[64] = {};
    MultiByteToWideChar(CP_UTF8, 0, name, -1, wname, 64);
    if (setDesc) setDesc(GetCurrentThread(), wname);
    TriggerBenignThreadNameException(name);
}

struct ProbeSelf {
    std::string label;
    DWORD tid = 0;
    uint64_t teb = 0, stackBase = 0, stackLimit = 0;
    std::vector<uint8_t> tebBytes;
};

void ProbeRecordSelf(const char* label, ProbeSelf& out) {
    const auto* teb = reinterpret_cast<const uint8_t*>(NtCurrentTeb());
    const auto* tib = reinterpret_cast<const NT_TIB*>(teb);
    out.label = label;
    out.tid = GetCurrentThreadId();
    out.teb = reinterpret_cast<uint64_t>(teb);
    out.stackBase = reinterpret_cast<uint64_t>(tib->StackBase);
    out.stackLimit = reinterpret_cast<uint64_t>(tib->StackLimit);
    MEMORY_BASIC_INFORMATION mbi{};
    size_t n = 0x1000;
    if (VirtualQuery(teb, &mbi, sizeof(mbi))) {
        const size_t avail = static_cast<size_t>(static_cast<const uint8_t*>(mbi.BaseAddress) + mbi.RegionSize - teb);
        n = (std::min)(avail, static_cast<size_t>(0x3000));
    }
    out.tebBytes.assign(teb, teb + n);
}

// The [begin, end) RVA of `fn`'s .pdata entry in this image (follows a /INCREMENTAL jmp thunk).
bool ProbePdataRange(const void* fn, uint32_t& begin, uint32_t& end) {
    const auto* base = reinterpret_cast<const uint8_t*>(GetModuleHandleW(nullptr));
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    const auto* rf = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(base + dir.VirtualAddress);
    const size_t n = dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
    const auto* p = static_cast<const uint8_t*>(fn);
    uint32_t rva = static_cast<uint32_t>(p - base);
    if (p[0] == 0xE9) rva += 5 + *reinterpret_cast<const int32_t*>(p + 1);
    for (size_t i = 0; i < n; ++i) {
        if (rf[i].BeginAddress <= rva && rva < rf[i].EndAddress) {
            begin = rf[i].BeginAddress;
            end = rf[i].EndAddress;
            return true;
        }
    }
    return false;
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
    uint32_t profPid = 0;      // --prof probe-remote: the process to sample
    std::string profOut = "."; // --prof probe*: folder for probe_teb_<pid>.txt / probe_sample_<pid>.txt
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
        } else if (std::strcmp(argv[i], "--prof-pid") == 0 && i + 1 < argc) {
            profPid = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
        } else if (std::strcmp(argv[i], "--prof-out") == 0 && i + 1 < argc) {
            profOut = argv[++i];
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

    if (profScenario == "probe" || profScenario == "probe-remote") {
        using PfnProbe = int(__cdecl*)(uint32_t, const uint32_t*, uint32_t, uint32_t, uint32_t, const char*);
        auto probe = reinterpret_cast<PfnProbe>(GetProcAddress(dll, "FakeD3D12ProbeSample"));
        using PfnProfRun = uint64_t(__cdecl*)(const char*, uint32_t);
        auto run = reinterpret_cast<PfnProfRun>(GetProcAddress(dll, "FakeD3D12ProfRun"));
        if (!probe || !run) return 25;
        const std::string me = std::to_string(GetCurrentProcessId());
        const std::string samplePath = profOut + "\\probe_sample_" + me + ".txt";
        const uint32_t dur = profDurationMs ? profDurationMs : 10000u;
        if (profScenario == "probe-remote") {
            const int rc = probe(profPid, nullptr, 0, dur, 1000, samplePath.c_str());
            FreeLibrary(dll);
            return rc;
        }

        volatile LONG stop = 0;
        volatile uint64_t sink = 0;
        HANDLE stopEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        ProbeSelf selves[4];
        std::atomic<int> ready{0};
        ProbeRecordSelf("main", selves[0]);
        std::thread tSpin([&] {
            ProbeNameThread("probe_x64spin");
            ProbeRecordSelf("x64spin", selves[1]);
            ++ready;
            ProbeSpinX64(&stop, &sink);
        });
        std::thread tHot([&] {
            ProbeNameThread("probe_dllhot");
            ProbeRecordSelf("dllhot", selves[2]);
            ++ready;
            while (!stop) sink = sink + run("hot", 200);
        });
        std::thread tWait([&] {
            ProbeNameThread("probe_wait");
            ProbeRecordSelf("wait", selves[3]);
            ++ready;
            WaitForSingleObject(stopEv, INFINITE);
        });
        while (ready.load() < 3) Sleep(5);

        const std::string tebPath = profOut + "\\probe_teb_" + me + ".txt";
        if (FILE* f = std::fopen(tebPath.c_str(), "w")) {
            uint32_t b = 0, e = 0;
            const bool havePdata = ProbePdataRange(reinterpret_cast<const void*>(&ProbeSpinX64), b, e);
            std::fprintf(f, "probe_teb pid=%s exe_base=0x%llx dll_base=0x%llx spin_rva=[0x%x,0x%x) pdata=%d\n",
                         me.c_str(), static_cast<unsigned long long>(reinterpret_cast<uint64_t>(GetModuleHandleW(nullptr))),
                         static_cast<unsigned long long>(reinterpret_cast<uint64_t>(dll)), b, e, havePdata ? 1 : 0);
            for (const auto& ps : selves) {
                std::fprintf(f, "thread label=%s tid=%lu teb=0x%llx stack_base=0x%llx stack_limit=0x%llx teb_bytes=%zu\n",
                             ps.label.c_str(), static_cast<unsigned long>(ps.tid),
                             static_cast<unsigned long long>(ps.teb), static_cast<unsigned long long>(ps.stackBase),
                             static_cast<unsigned long long>(ps.stackLimit), ps.tebBytes.size());
                for (size_t off = 0; off < ps.tebBytes.size(); off += 32) {
                    std::fprintf(f, "teb %s %04zx ", ps.label.c_str(), off);
                    for (size_t k = off; k < off + 32 && k < ps.tebBytes.size(); ++k) std::fprintf(f, "%02x", ps.tebBytes[k]);
                    std::fprintf(f, "\n");
                }
            }
            std::fclose(f);
        }

        const uint32_t tids[3] = {selves[1].tid, selves[2].tid, selves[3].tid};
        const int rc = probe(0, tids, 3, dur, 1000, samplePath.c_str());
        stop = 1;
        SetEvent(stopEv);
        tSpin.join();
        tHot.join();
        tWait.join();
        CloseHandle(stopEv);
        FreeLibrary(dll);
        return rc;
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
