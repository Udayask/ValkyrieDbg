#include "fake_d3d12.hpp"
#include "fake_dxgi.hpp"
#include "shared_inline.hpp"

#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <intrin.h>
#include <limits>
#include <malloc.h>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <map>

extern "C" uint32_t D3D12SharedUtilCompute(uint32_t x);

uint32_t g_exportedGlobalDraws = 4242u;
static uint32_t s_fileStaticMagic = 0x51A71C01u;

namespace {

struct BitfieldHeader {
    uint32_t width : 14;
    uint32_t format : 6;
    int32_t signedBias : 5;
    uint32_t flags : 7;
};

struct EmptyStruct {};

struct WithStaticConst {
    static constexpr uint32_t kMagic = 777u;
    const uint32_t cval;
    volatile uint32_t vval;
};

struct BaseAlpha {
    uint32_t alphaId = 0xAA01u;
    uint32_t alphaTag = 11u;
};

struct BaseBeta {
    uint64_t betaAddr = 0xBB020000ULL;
    uint32_t betaFlags = 22u;
};

struct DerivedMulti : public BaseAlpha, public BaseBeta {
    uint32_t derivedValue = 333u;

    __declspec(noinline) uint32_t InspectViaThis(uint32_t bonus) {
        uint32_t sum = alphaId + betaFlags + derivedValue + bonus; // EDGE_MULTI_INHERIT_METHOD_BP
        return sum;
    }
};

__declspec(noinline) int __cdecl CompareDescriptorIds(const void* a, const void* b) {
    uint32_t va = *static_cast<const uint32_t*>(a);
    uint32_t vb = *static_cast<const uint32_t*>(b);
    uint32_t diff = (va > vb) ? 1u : ((va < vb) ? 2u : 0u); // EDGE_QSORT_CALLBACK_BP
    (void)diff;
    return (va < vb) ? -1 : ((va > vb) ? 1 : 0);
}

__declspec(noinline) uint32_t AvxAlignedAllocaFunc(uint32_t seed) {
    alignas(32) uint32_t alignedVec[8] = {seed, seed + 1, seed + 2, seed + 3, 4, 5, 6, 7};
    size_t dynBytes = 64u + (seed & 0x3Fu);
    uint8_t* dynBuf = static_cast<uint8_t*>(_alloca(dynBytes));
    dynBuf[0] = static_cast<uint8_t>(seed & 0xFFu);
    dynBuf[dynBytes - 1] = 0x5Au;
    uint32_t total = alignedVec[0] + alignedVec[3] + dynBuf[0] + dynBuf[dynBytes - 1]; // EDGE_AVX_ALLOCA_BP
    return total;
}

__declspec(noinline) uint32_t NonVolLevel3(uint32_t v) {
    uint32_t r = v * 3u + 9u; // EDGE_NONVOL_LEAF_BP
    return r;
}

__declspec(noinline) uint32_t NonVolLevel2(uint32_t v) {
    uint32_t keep2 = v + 200u;
    uint32_t sub = NonVolLevel3(keep2);
    return keep2 + sub;
}

__declspec(noinline) uint32_t NonVolLevel1(uint32_t v) {
    uint32_t keep1 = v + 100u;
    uint32_t sub = NonVolLevel2(keep1);
    return keep1 + sub;
}

__declspec(noinline) uint32_t InfiniteStackOverflow(uint32_t n) {
    volatile uint8_t pad[4096];
    pad[0] = static_cast<uint8_t>(n);
    pad[4095] = static_cast<uint8_t>(n + 1);
    return pad[0] + InfiniteStackOverflow(n + 1);
}

__declspec(noinline) uint32_t CalleeWithInnerBpAndOptionalCrash(uint32_t x, bool crashNow) {
    uint32_t step1 = x + 10u; // EDGE_CALLEE_INNER_BP
    if (crashNow) {
        volatile uint32_t* bad = reinterpret_cast<volatile uint32_t*>(0x40ull);
        *bad = step1; // EDGE_CALLEE_CRASH_BP
    }
    return step1 * 2u;
}

__declspec(noinline) uint32_t ReturnExitTestCallee(uint32_t x) {
    uint64_t ticks = GetTickCount64(); // EDGE_OS_CALL_F11_BP
    uint32_t out = x + static_cast<uint32_t>(ticks & 0xFFu);
    return out; // EDGE_FUNC_RETURN_BP
}

static uint32_t g_globalDeviceCount = 0;

struct DrawRecord {
    uint32_t vertexCount;
    uint32_t instanceCount;
    uint32_t firstVertex;
    uint32_t pipelineHash;
};

uint32_t ComputePipelineHash(const FakePipelineStateDesc& desc) {
    uint32_t hash = 2166136261u;
    hash = (hash ^ desc.numRenderTargets) * 16777619u;
    hash = (hash ^ desc.sampleCount) * 16777619u;
    for (uint32_t i = 0; i < desc.numRenderTargets && i < 4; ++i) {
        hash = (hash ^ static_cast<uint32_t>(desc.rtvFormats[i])) * 16777619u;
    }
    return hash;
}

__declspec(noinline) uint32_t LeafAdd(uint32_t a, uint32_t b) {
    return a + b;
}

__declspec(noinline) uint32_t HelperA(uint32_t x) {
    return x * 10 + 1;
}

__declspec(noinline) uint32_t HelperB(uint32_t x) {
    return x * 20 + 2;
}

__declspec(noinline) uint32_t RecursiveDescriptorWalk(uint32_t depth, uint32_t acc) {
    uint32_t localTag = depth * 100 + acc;
    if (depth <= 1) {
        return localTag + LeafAdd(depth, 7);
    }
    uint32_t childResult = RecursiveDescriptorWalk(depth - 1, acc + depth);
    return childResult + localTag;
}

__declspec(noinline) uint32_t LargeStackFrameFunc(uint32_t seed) {
    // > 8 KB stack buffer forces MSVC __chkstk + UWOP_ALLOC_LARGE + frame pointer unwind!
    uint8_t bigScratch[8192];
    bigScratch[0] = static_cast<uint8_t>(seed & 0xFF);
    bigScratch[4095] = static_cast<uint8_t>((seed + 1) & 0xFF);
    bigScratch[8191] = static_cast<uint8_t>((seed + 2) & 0xFF);
    uint32_t sum = bigScratch[0] + bigScratch[4095] + bigScratch[8191];
    return sum + LeafAdd(seed, 5);
}

__declspec(noinline) uint32_t Level4Func(uint32_t v) {
    uint32_t l4 = v + 40;
    return l4;
}

__declspec(noinline) uint32_t Level3Func(uint32_t v) {
    uint32_t l3 = Level4Func(v + 30);
    return l3 + 3;
}

__declspec(noinline) uint32_t Level2Func(uint32_t v) {
    uint32_t l2 = Level3Func(v + 20);
    return l2 + 2;
}

__declspec(noinline) uint32_t Level1Func(uint32_t v) {
    uint32_t l1 = Level2Func(v + 10);
    return l1 + 1;
}

struct BaseGpuObject {
    uint32_t baseMagic = 0xB007CAFEu;
    uint32_t baseGeneration = 7;
};

struct DerivedPipelineObject : public BaseGpuObject {
    uint32_t derivedSlot = 42;
    FakeClearValue clearVal{};
};

class FakeCommandListImpl final : public IFakeD3D12GraphicsCommandList {
public:
    FakeCommandListImpl(uint32_t nodeMask, const char* name)
        : m_refCount(1)
        , m_nodeMask(nodeMask)
        , m_name(name ? name : "UnnamedCmdList")
        , m_activePso{}
        , m_activeHash(0)
        , m_totalVertices(0) {}

    uint32_t AddRef() override {
        return ++m_refCount;
    }

    uint32_t Release() override {
        uint32_t r = --m_refCount;
        if (r == 0) {
            delete this;
        }
        return r;
    }

    void SetPipelineState(const FakePipelineStateDesc* desc) override {
        if (!desc) {
            return;
        }
        m_activePso = *desc;
        m_activeHash = ComputePipelineHash(m_activePso);
    }

    void DrawInstanced(uint32_t vertexCountPerInstance,
                       uint32_t instanceCount,
                       uint32_t startVertexLocation,
                       uint32_t startInstanceLocation) override {
        uint32_t totalInstances = instanceCount + startInstanceLocation;
        DrawRecord rec{};
        rec.vertexCount = vertexCountPerInstance;
        rec.instanceCount = instanceCount;
        rec.firstVertex = startVertexLocation;
        rec.pipelineHash = m_activeHash;

        ValidateAndAppendDraw(rec, totalInstances);
    }

    uint64_t GetDrawCount() const override {
        return m_draws.size();
    }

private:
    void ValidateAndAppendDraw(const DrawRecord& rec, uint32_t totalInstances) {
        uint64_t vertsThisDraw = static_cast<uint64_t>(rec.vertexCount) * rec.instanceCount;
        m_totalVertices += vertsThisDraw;
        m_draws.push_back(rec);
        if (totalInstances > 0 && m_draws.size() > 64) {
            m_draws.erase(m_draws.begin());
        }
    }

    std::atomic<uint32_t> m_refCount;
    uint32_t m_nodeMask;
    std::string m_name;
    FakePipelineStateDesc m_activePso;
    uint32_t m_activeHash;
    uint64_t m_totalVertices;
    std::vector<DrawRecord> m_draws;
};

class FakeDeviceImpl final : public IFakeD3D12Device {
public:
    explicit FakeDeviceImpl(uint32_t adapterIndex)
        : m_refCount(1)
        , m_adapterIndex(adapterIndex)
        , m_nextResourceId(1000) {
        ++g_globalDeviceCount;
    }

    uint32_t AddRef() override {
        return ++m_refCount;
    }

    uint32_t Release() override {
        uint32_t r = --m_refCount;
        if (r == 0) {
            delete this;
        }
        return r;
    }

    IFakeD3D12GraphicsCommandList* CreateCommandList(uint32_t nodeMask, const char* name) override {
        return new FakeCommandListImpl(nodeMask, name);
    }

    uint64_t CreateCommittedResource(const FakeResourceDesc* desc) override {
        if (!desc) {
            return 0;
        }
        uint64_t byteSize = desc->width * desc->height * 4;
        uint64_t handle = m_nextResourceId.fetch_add(1);
        m_totalAllocatedBytes.fetch_add(byteSize);
        return handle;
    }

    void SimulateNullDescriptorCrash(uint32_t slotIndex) override {
        volatile uint64_t* badDescriptorTable = reinterpret_cast<volatile uint64_t*>(static_cast<uintptr_t>(slotIndex) * 8);
        *badDescriptorTable = 0xDEADBEEFull; // Intentional Access Violation (write to 0x28 when slotIndex=5)
    }

    void SimulateFenceWaitHang(uint64_t expectedFenceValue) override {
        volatile uint64_t currentFenceValue = 0;
        uint64_t spinIterations = 0;
        while (currentFenceValue < expectedFenceValue) {
            ++spinIterations;
            if ((spinIterations & 0xFFFFFu) == 0) {
                currentFenceValue = currentFenceValue; // Stuck waiting on GPU fence that never signals
            }
        }
    }

    uint32_t RunTypeAndFlowEdgeCases(uint32_t mode) override {
        // Mode 1: Rich C++ types, pointers, refs, unions, inheritance, inner scopes, globals
        if (mode == 1) {
            int8_t neg8 = -42;
            int16_t neg16 = -1234;
            int32_t neg32 = -987654;
            int64_t neg64 = -1234567890123LL;
            uint8_t max8 = 255;
            uint16_t max16 = 65535;
            uint64_t bigU64 = 0xCAFEBABE12345678ULL;
            float piF = -3.14159f;
            double eD = 2.718281828459;
            char chA = 'A';
            char chNull = '\0';
            FakeFormat badEnum = static_cast<FakeFormat>(9999);

            const FakePipelineStateDesc* nullPso = nullptr;
            const char* nullStr = nullptr;
            std::string longString(240, 'Z');
            const char* longCStr = longString.c_str();

            int32_t targetInt = 777;
            int32_t* pInt = &targetInt;
            int32_t** ppInt = &pInt;

            FakeViewport vp{10.0f, 20.0f, 1280.0f, 720.0f, 0.0f, 1.0f};
            FakeViewport& vpRef = vp;

            DerivedPipelineObject derived{};
            derived.clearVal.format = FakeFormat::D32_FLOAT;
            derived.clearVal.value.depthStencil.depth = 0.75f;
            derived.clearVal.value.depthStencil.stencil = 128;

            FakeRootSignatureDesc rootSig{};
            rootSig.numParameters = 2;
            rootSig.params[0] = {1, {3, 16}};
            rootSig.params[1] = {2, {7, 32}};

            uint32_t acc = static_cast<uint32_t>(neg8 + neg16 + neg32 + max8 + max16) +
                           static_cast<uint32_t>(neg64 & 0xFF) + static_cast<uint32_t>(bigU64 & 0xFF) +
                           static_cast<uint32_t>(piF) + static_cast<uint32_t>(eD) + chA + chNull +
                           static_cast<uint32_t>(badEnum) + (nullPso ? 1u : 0u) + (nullStr ? 1u : 0u) +
                           static_cast<uint32_t>(longCStr[0]) + **ppInt + static_cast<uint32_t>(vpRef.height) +
                           derived.derivedSlot + rootSig.params[1].range.baseShaderRegister + g_globalDeviceCount;

            if (acc != 0) {
                int32_t innerScopedVar = 54321;
                acc += static_cast<uint32_t>(innerScopedVar); // EDGE_TYPES_INNER_BP
            }
            return acc; // EDGE_TYPES_OUTER_BP
        }

        // Mode 2: Recursion + large stack frame + deep chain + multi-call line + loop + function ptr
        if (mode == 2) {
            uint32_t recOut = RecursiveDescriptorWalk(5, 0); // EDGE_RECURSION_CALL_BP
            uint32_t bigOut = LargeStackFrameFunc(11);       // EDGE_LARGE_STACK_CALL_BP
            uint32_t multiOut = HelperA(2) + HelperB(3);     // EDGE_MULTICALL_LINE_BP
            uint32_t chainOut = Level1Func(1);               // EDGE_DEEP_CHAIN_CALL_BP

            using PfnHelper = uint32_t(*)(uint32_t);
            PfnHelper fnPtr = &HelperA;
            uint32_t indirectOut = fnPtr(4);                 // EDGE_FN_PTR_CALL_BP

            uint32_t loopSum = 0;
            for (uint32_t i = 0; i < 3; ++i) {
                loopSum += i * 5;                            // EDGE_LOOP_BODY_BP
            }
            return recOut + bigOut + multiOut + chainOut + indirectOut + loopSum;
        }

        // Mode 3: OutputDebugStringA & W + caught C++ try/catch
        if (mode == 3) {
            OutputDebugStringA("ValkyrieDbg_ANSI_Output_123\n");
            OutputDebugStringW(L"ValkyrieDbg_WIDE_Output_456\n");
            uint32_t caught = 0;
            try {                                            // EDGE_TRY_CATCH_BP
                throw std::runtime_error("benign_d3d12_internal_error");
            } catch (const std::exception&) {
                caught = 42;
            }
            return caught;                                   // EDGE_AFTER_CATCH_BP
        }

        // Mode 4: Read Access Violation (reading from 0x10)
        if (mode == 4) {
            volatile uint64_t* badReadPtr = reinterpret_cast<volatile uint64_t*>(0x10ull);
            return static_cast<uint32_t>(*badReadPtr);       // EDGE_READ_AV_BP
        }

        // Mode 5: Integer Divide-by-Zero (0xC0000094)
        if (mode == 5) {
            volatile int32_t numerator = 100;
            volatile int32_t denominator = 0;
            return static_cast<uint32_t>(numerator / denominator); // EDGE_DIV_ZERO_BP
        }

        // Mode 6: Explicit __debugbreak() + continue past it
        if (mode == 6) {
            uint32_t beforeBreak = 111;
            __debugbreak();                                  // EDGE_DEBUGBREAK_BP
            uint32_t afterBreak = beforeBreak + 222;
            return afterBreak;                               // EDGE_AFTER_DEBUGBREAK_BP
        }

        // Mode 7: Large cross-page struct read (> 4 KB)
        if (mode == 7) {
            struct CrossPageBlob {
                uint32_t headMagic;
                uint8_t padding[4100];
                uint32_t tailMagic;
            };
            CrossPageBlob blob{};
            blob.headMagic = 0x11223344u;
            blob.tailMagic = 0x55667788u;
            return blob.headMagic ^ blob.tailMagic;          // EDGE_CROSS_PAGE_BP
        }

        // Mode 8: Advanced C++ types (bitfields, wchar_t*, typedef, shadowed vars, globals, ptr[i], multi-inheritance, NaN/Inf, >64 array)
        if (mode == 8) {
            BitfieldHeader hdr{};
            hdr.width = 4096;
            hdr.format = 28;
            hdr.signedBias = -5;
            hdr.flags = 99;

            const wchar_t* wideName = L"D3D12_SwapChain_BackBuffer_0";
            const wchar_t* nullWide = nullptr;
            std::wstring longWideStr(160, L'W');
            const wchar_t* longWide = longWideStr.c_str();

            using PixelFormatAlias = FakeFormat;
            typedef FakeViewport ViewportAlias;
            typedef uint32_t UintAlias;
            typedef FakeViewport* ViewportPtrAlias;

            PixelFormatAlias fmtAlias = FakeFormat::R32G32B32A32_FLOAT;
            ViewportAlias vpAlias{1.0f, 2.0f, 800.0f, 600.0f, 0.0f, 1.0f};
            UintAlias uAlias = 778899u;
            ViewportPtrAlias vpPtrAlias = &vpAlias;

            DrawRecord recArr[3] = {{10, 1, 0, 0}, {20, 2, 1, 1}, {36, 4, 2, 2}};
            DrawRecord* pRecords = recArr;
            int32_t intArr[4] = {101, 202, 303, 404};
            int32_t* pInts = intArr;

            EmptyStruct emptyObj{};
            WithStaticConst scObj{123u, 456u};
            uint32_t bigArr[100]{};
            bigArr[0] = 11u;
            bigArr[63] = 64u;
            bigArr[99] = 999u;

            bool flagTrue = true;
            bool flagFalse = false;
            float fNan = std::numeric_limits<float>::quiet_NaN();
            float fPosInf = std::numeric_limits<float>::infinity();
            float fNegInf = -std::numeric_limits<float>::infinity();
            double dNegZero = -0.0;
            uint32_t (*fnPtr)(uint32_t) = &HelperA;

            DerivedMulti multiObj{};
            uint32_t multiRes = multiObj.InspectViaThis(7u);

            int32_t shadowVar = 100;
            uint32_t acc = hdr.width + static_cast<uint32_t>(fmtAlias) + uAlias +
                           static_cast<uint32_t>(vpPtrAlias->width) + pRecords[2].vertexCount +
                           static_cast<uint32_t>(pInts[3]) + scObj.cval + scObj.vval + bigArr[99] +
                           (flagTrue ? 1u : 0u) + (flagFalse ? 2u : 0u) + (std::isnan(fNan) ? 3u : 0u) +
                           (std::isinf(fPosInf) ? 4u : 0u) + (std::isinf(fNegInf) ? 5u : 0u) +
                           (dNegZero == 0.0 ? 6u : 0u) + fnPtr(2) + multiRes +
                           static_cast<uint32_t>(wideName[0]) + (nullWide ? 1u : 0u) +
                           static_cast<uint32_t>(longWide[0]) + sizeof(emptyObj) +
                           g_exportedGlobalDraws + s_fileStaticMagic;
            {
                int32_t shadowVar = 999;
                acc += static_cast<uint32_t>(shadowVar); // EDGE_ADV_SHADOW_INNER_BP
            }
            acc += static_cast<uint32_t>(shadowVar);     // EDGE_ADV_SHADOW_OUTER_BP
            return acc;
        }

        // Mode 9: Multi-DLL (fake_d3d12 -> fake_dxgi) + shared header inline + duplicate filename + FreeLibrary(dxgi)
        if (mode == 9) {
            HMODULE dxgi = LoadLibraryA("fake_dxgi.dll");
            uint32_t dxgiOut = 0;
            if (dxgi) {
                auto pPresent = reinterpret_cast<PFN_FakeDxgiPresent>(GetProcAddress(dxgi, "FakeDxgiPresent"));
                if (pPresent) {
                    dxgiOut = pPresent(7u, 1u); // EDGE_MULTI_DLL_CALL_BP
                }
                FreeLibrary(dxgi);
            }
            uint32_t d3dUtil = D3D12SharedUtilCompute(5u);
            uint32_t hdrTag = wdbg_test::SharedHeaderComputeTag(0xD312u, 3u);
            return dxgiOut + d3dUtil + hdrTag; // EDGE_AFTER_DXGI_UNLOAD_BP
        }

        // Mode 10: AVX alignas(32)+_alloca (UWOP_SET_FPREG), non-vol reg chain, and OS qsort callback unwind
        if (mode == 10) {
            uint32_t avxOut = AvxAlignedAllocaFunc(17u); // EDGE_AVX_CALL_BP
            uint32_t nonVolOut = NonVolLevel1(50u);
            uint32_t arr[4] = {40u, 10u, 30u, 20u};
            std::qsort(arr, 4, sizeof(uint32_t), &CompareDescriptorIds); // EDGE_QSORT_CALL_BP
            return avxOut + nonVolOut + arr[0];
        }

        // Mode 11: Uncaught C++ throw (2nd-chance 0xE06D7363!)
        if (mode == 11) {
            throw std::runtime_error("uncaught_d3d12_fatal_error");
        }

        // Mode 12: Stack Overflow (0xC00000FD)
        if (mode == 12) {
            return InfiniteStackOverflow(1u);
        }

        // Mode 13: Illegal Instruction (0xC000001D / __ud2)
        if (mode == 13) {
            __ud2(); // EDGE_UD2_BP
            return 0;
        }

        // Mode 14: Execute Access Violation (DEP/NX)
        if (mode == 14) {
            void* rwMem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (rwMem) {
                static_cast<uint8_t*>(rwMem)[0] = 0xC3; // ret (but page is NX!)
                auto fn = reinterpret_cast<void (*)()>(rwMem);
                fn(); // EDGE_DEP_NX_BP
            }
            return 0;
        }

        // Mode 15: Deadlock-in-OS-Wait (Sleep inside fake_d3d12.dll for Pause target-thread unwinding!)
        if (mode == 15) {
            uint32_t fenceTag = 0xF3CE15u;
            Sleep(30000); // EDGE_SLEEP_DEADLOCK_BP
            return fenceTag;
        }

        // Mode 16: Rapid 30-thread spawn/exit churn while recording draws
        if (mode == 16) {
            std::atomic<uint32_t> total{0};
            for (int batch = 0; batch < 5; ++batch) {
                std::vector<std::thread> ts;
                for (int k = 0; k < 6; ++k) {
                    ts.emplace_back([&, batch, k] {
                        uint32_t v = HelperA(static_cast<uint32_t>(batch * 6 + k)); // EDGE_CHURN_BP
                        total.fetch_add(v);
                    });
                }
                for (auto& t : ts) t.join();
            }
            return total.load();
        }

        // Mode 17: Guard-page adjacent struct + 16 KB large struct read
        if (mode == 17) {
            uint8_t* region = static_cast<uint8_t*>(VirtualAlloc(nullptr, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
            DWORD oldProt = 0;
            VirtualProtect(region + 4096, 4096, PAGE_NOACCESS, &oldProt);
            struct EdgeGuardStruct {
                uint32_t a;
                uint32_t b;
                uint64_t magic;
            };
            // Placed at the very end of page 0 right before PAGE_NOACCESS page 1!
            EdgeGuardStruct* pGuardAdj = reinterpret_cast<EdgeGuardStruct*>(region + 4096 - sizeof(EdgeGuardStruct));
            pGuardAdj->a = 0x12345678u;
            pGuardAdj->b = 0x9ABCDEF0u;
            pGuardAdj->magic = 0xFEEDFACECAFEBABEULL;

            struct Large16KBlob {
                uint32_t startTag;
                uint8_t filler[16376];
                uint32_t endTag;
            };
            auto largeBuf = std::make_unique<Large16KBlob>();
            largeBuf->startTag = 0xAAAA1111u;
            largeBuf->endTag = 0xBBBB2222u;
            Large16KBlob* pLarge = largeBuf.get();
            uint32_t res = pGuardAdj->a ^ pLarge->startTag ^ pLarge->endTag; // EDGE_GUARD_AND_LARGE_BP
            VirtualFree(region, 0, MEM_RELEASE);
            return res;
        }

        // Mode 18: 3x sequential __debugbreak() in a loop
        if (mode == 18) {
            uint32_t count = 0;
            for (uint32_t i = 0; i < 3; ++i) {
                __debugbreak(); // EDGE_MULTI_DEBUGBREAK_BP
                count += (i + 1u) * 10u;
            }
            return count; // EDGE_AFTER_MULTI_DEBUGBREAK_BP
        }

        // Mode 19: F10 with inner user BP in callee (no crash) + F10 with AV exception inside callee
        if (mode == 19) {
            uint32_t okVal = CalleeWithInnerBpAndOptionalCrash(5u, false); // EDGE_F10_INNER_BP_CALL
            uint32_t afterOk = okVal + 1u;                                  // EDGE_F10_AFTER_INNER_BP
            uint32_t crashVal = CalleeWithInnerBpAndOptionalCrash(9u, true); // EDGE_F10_CRASH_CALL
            return afterOk + crashVal;
        }

        // Mode 20: 55-iteration loop for sustained 50-step F10 + 25-BP soak
        if (mode == 20) {
            uint32_t soakAcc = 0;
            for (uint32_t i = 0; i < 55; ++i) {
                soakAcc += (i + 1u); // EDGE_SOAK_LINE1_BP
                soakAcc ^= 0x1357u;  // EDGE_SOAK_LINE2_BP
            }
            return soakAcc;
        }

        // Mode 21: OutputDebugStringW with UTF-16 surrogate pair + JSON-special characters
        if (mode == 21) {
            OutputDebugStringW(L"Valkyrie_Emoji_\xD83D\xDE80_\"quoted\"_\\slash\n");
            uint32_t done = 21u;
            return done; // EDGE_SURROGATE_DONE_BP
        }

        // Mode 22: F11 on OS call (GetTickCount64) + F10 past function return back to caller
        if (mode == 22) {
            uint32_t r = ReturnExitTestCallee(42u); // EDGE_RETURN_CALLER_BP
            uint32_t after = r + 1u;                // EDGE_RETURN_AFTER_BP
            return after;
        }

        // Mode 23 (B33): single source lines that need far more than 256 x 256 single-steps.
        // F10 over each must land on the following line, not stop partway through.
        if (mode == 23) {
            static uint8_t s_bigBuf[1u << 20];
            __stosb(s_bigBuf, 0x5A, sizeof(s_bigBuf)); // EDGE_REP_STOS_LINE (1M-iteration rep stosb)
            uint32_t acc = 0;                           // EDGE_AFTER_REP_STOS
            for (uint32_t i = 0; i < 7500u; ++i) { acc += i * 3u; } // EDGE_LONG_LOOP_LINE (~70K+ instructions)
            return acc + s_bigBuf[12345]; // EDGE_AFTER_LONG_LOOP
        }

        // Mode 24 (B35): CloseHandle on an invalid handle. Under a debugger NtClose raises 0xC0000008
        // (STATUS_INVALID_HANDLE) first-chance; the debugger must continue it as handled so CloseHandle just
        // fails, as it does undebugged. Result 100 = both closes failed with ERROR_INVALID_HANDLE.
        if (mode == 24) {
            HANDLE bogus = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(0x00BADC0Cu));
            SetLastError(0);
            BOOL closedOk = CloseHandle(bogus); // EDGE_INVALID_CLOSE_LINE
            DWORD err = GetLastError();
            BOOL closedAgain = CloseHandle(bogus);
            uint32_t result = (closedOk ? 1u : 0u) + (closedAgain ? 2u : 0u); // EDGE_AFTER_INVALID_CLOSE
            result += (err == ERROR_INVALID_HANDLE) ? 100u : 0u;
            return result;
        }

        // Mode 25 (§5.2): MSVC STL pretty-printer test (std::string SSO + heap, std::wstring, std::vector, std::atomic)
        if (mode == 25) {
            std::string shortStr = "hello_sso";
            std::string longStr = "valkyrie_heap_allocated_string_over_16_bytes";
            std::wstring wideStr = L"wide_vk_str";
            std::vector<int32_t> intVec = {10, 20, 30, 40};
            std::vector<FakeViewport> vpVec = {
                {0.0f, 0.0f, 1920.0f, 1080.0f, 0.0f, 1.0f},
                {10.0f, 20.0f, 640.0f, 480.0f, 0.0f, 1.0f},
            };
            std::atomic<int32_t> atomInt{777};
            std::atomic<bool> atomFlag{true};
            uint32_t acc = static_cast<uint32_t>(shortStr.size() + longStr.size() + wideStr.size() + intVec.size() +
                                                 vpVec.size()) +
                           static_cast<uint32_t>(atomInt.load()) + (atomFlag.load() ? 1u : 0u); // EDGE_STL_PRETTY_BP
            return acc;
        }

        return 0;
    }

private:
    std::atomic<uint32_t> m_refCount;
    uint32_t m_adapterIndex;
    std::atomic<uint64_t> m_nextResourceId;
    std::atomic<uint64_t> m_totalAllocatedBytes{0};
};

} // namespace

// Data-tip / conditional-breakpoint fixtures (test_host --cond-loop): enumerators, compile-time constants and
// object-like #defines, none of which have an address in the target.
#define FAKE_MAGIC 0xD3D12u
#define FAKE_MAGIC_ALIAS FAKE_MAGIC
enum FakeTopology { FAKE_TOPO_POINT = 1, FAKE_TOPO_TRI = 4 };
enum class FakeMode : uint8_t { Off, On };
static constexpr uint32_t kFakeMaxDraws = 4096;

static volatile uint32_t g_condSink = 0;

static __declspec(noinline) uint32_t FakeCondHelper(int i) {
    uint32_t mixed = static_cast<uint32_t>(i) * 3u + 1u; // COND_HELPER_BP
    g_condSink = g_condSink + mixed;
    return mixed;
}

extern "C" FAKE_D3D12_API uint32_t __cdecl FakeCondLoop(int count) {
    uint32_t acc = 0;
    for (int i = 0; i < count; ++i) {
        FakeTopology topo = (i % 2 == 0) ? FAKE_TOPO_TRI : FAKE_TOPO_POINT;
        FakeMode mode = (i >= 10) ? FakeMode::On : FakeMode::Off;
        int32_t negOne = -1;
        acc += static_cast<uint32_t>(i) + static_cast<uint32_t>(topo) + // COND_LOOP_BP
               static_cast<uint32_t>(mode) + static_cast<uint32_t>(negOne);
        uint32_t h = FakeCondHelper(i); // COND_CALL_LINE
        acc ^= h; // COND_AFTER_CALL
        if (acc == FAKE_MAGIC_ALIAS || acc >= kFakeMaxDraws * 1000u) {
            acc = 0;
        }
    }
    return acc;
}

extern "C" FAKE_D3D12_API int __cdecl FakeD3D12CreateDevice(uint32_t adapterIndex, IFakeD3D12Device** ppDevice) {
    if (!ppDevice) {
        return -1;
    }
    *ppDevice = new FakeDeviceImpl(adapterIndex);
    return 0;
}

// -----------------------------------------------------------------------------
// ValkyrieProf deterministic benchmark workloads (HANDOFF §8.6)
// -----------------------------------------------------------------------------
namespace {

__declspec(noinline) uint64_t ProfHotA(uint32_t iters, uint64_t seed = 0x123456789ABCDEF0ULL) {
    uint64_t acc = seed ^ 0x123456789ABCDEF0ULL;
    for (uint32_t i = 0; i < iters; ++i) {
        acc = (acc * 6364136223846793005ULL + 1442695040888963407ULL) ^ (acc >> 17); // PROF_HOT_A_LINE
    }
    return acc;
}

__declspec(noinline) uint64_t ProfHotB(uint32_t iters, uint64_t seed = 0x0FEDCBA987654321ULL) {
    uint64_t acc = seed ^ 0x0FEDCBA987654321ULL;
    for (uint32_t i = 0; i < iters; ++i) {
        acc = (acc * 2862933555777941757ULL + 3037000493ULL) ^ (acc >> 13); // PROF_HOT_B_LINE
    }
    return acc;
}

__declspec(noinline) uint64_t ProfPtrChase(const std::vector<uint32_t>& nextIdx, uint32_t steps) {
    uint32_t cur = 0;
    uint64_t acc = 0;
    for (uint32_t i = 0; i < steps; ++i) {
        cur = nextIdx[cur]; // PROF_PTR_CHASE_LINE
        acc += cur;
    }
    return acc;
}

__declspec(noinline) uint64_t ProfSeqScan(const std::vector<uint32_t>& arr, uint32_t steps) {
    const uint32_t mask = static_cast<uint32_t>(arr.size() - 1);
    uint64_t acc = 0;
    for (uint32_t i = 0; i < steps; ++i) {
        acc += arr[i & mask]; // PROF_SEQ_SCAN_LINE
    }
    return acc;
}

__declspec(noinline) uint64_t ProfWaiter(uint32_t durationMs) {
    HANDLE ev = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!ev) return 0;
    uint64_t acc = 0;
    const ULONGLONG deadline = GetTickCount64() + durationMs;
    while (GetTickCount64() < deadline) {
        WaitForSingleObject(ev, 45); // ~90% off-CPU wait
        acc += ProfHotB(25000u);     // ~10% brief CPU burst
    }
    CloseHandle(ev);
    return acc;
}

} // namespace

extern "C" FAKE_D3D12_API uint64_t __cdecl FakeD3D12ProfThunkLeaf(uint64_t x) {
    return (x ^ 0x9E3779B97F4A7C15ULL) + 1ULL;
}

extern "C" FAKE_D3D12_API uint64_t __cdecl FakeD3D12ProfRun(const char* scenario, uint32_t durationMs) {
    if (!scenario) return 0;
    const uint32_t dur = durationMs ? durationMs : 1000u;
    const ULONGLONG deadline = GetTickCount64() + dur;
    volatile uint64_t sink = 0;

    if (std::strcmp(scenario, "hot") == 0) {
        uint64_t calls = 0;
        while (GetTickCount64() < deadline) {
            uint64_t s = sink;
            sink = s + ProfHotA(300000u, s) + ProfHotB(100000u, s + 1ULL);
            ++calls;
        }
        std::printf("[prof] scenario=hot expected_ratio=ProfHotA:ProfHotB=3:1 calls=%llu sink=%llu\n",
                    static_cast<unsigned long long>(calls), static_cast<unsigned long long>(sink));
        std::fflush(stdout);
        return sink;
    }

    if (std::strcmp(scenario, "mem") == 0) {
        // 64 MB buffer = 16M uint32_t entries (random Sattolo cycle for pointer chase vs sequential scan)
        constexpr size_t kElems = 1u << 24;
        std::vector<uint32_t> buf(kElems);
        for (size_t i = 0; i < kElems; ++i) buf[i] = static_cast<uint32_t>(i);
        uint64_t rng = 0xDEADBEEFCAFEBABEULL;
        for (size_t i = kElems - 1; i > 0; --i) {
            rng = rng * 6364136223846793005ULL + 1ULL;
            size_t j = static_cast<size_t>((rng >> 16) % i);
            std::swap(buf[i], buf[j]);
        }
        uint64_t rounds = 0;
        while (GetTickCount64() < deadline) {
            sink = sink + ProfPtrChase(buf, 500000u) + ProfSeqScan(buf, 500000u);
            ++rounds;
        }
        std::printf("[prof] scenario=mem expected=ProfPtrChase_MPKI>>ProfSeqScan_MPKI rounds=%llu sink=%llu\n",
                    static_cast<unsigned long long>(rounds), static_cast<unsigned long long>(sink));
        std::fflush(stdout);
        return sink;
    }

    if (std::strcmp(scenario, "wait") == 0) {
        sink = ProfWaiter(dur);
        std::printf("[prof] scenario=wait expected_offcpu_pct>=80 sink=%llu\n",
                    static_cast<unsigned long long>(sink));
        std::fflush(stdout);
        return sink;
    }

    return 0;
}

// -----------------------------------------------------------------------------
// ValkyrieProf Phase 0, spike 5 (HANDOFF §8.7): a timer sampler without a debugger. SuspendThread ->
// GetThreadContext -> ResumeThread per thread at `rateHz`, recording where each RIP lands. Lives in this DLL so
// that it runs as native ARM64EC code with the ARM64EC build (like the ARM64EC agent) and emulated with the x64
// build (like the x64 agent). pid 0 = this process.
// -----------------------------------------------------------------------------
namespace {

struct ProbeModule {
    uint64_t base = 0;
    uint64_t end = 0;
    std::string name;
};

std::vector<ProbeModule> ProbeSnapshotModules(DWORD pid) {
    std::vector<ProbeModule> mods;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return mods;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    for (BOOL ok = Module32FirstW(snap, &me); ok; ok = Module32NextW(snap, &me)) {
        char name[MAX_PATH * 2] = {};
        WideCharToMultiByte(CP_UTF8, 0, me.szModule, -1, name, sizeof(name), nullptr, nullptr);
        const uint64_t b = reinterpret_cast<uint64_t>(me.modBaseAddr);
        mods.push_back(ProbeModule{b, b + me.modBaseSize, name});
    }
    CloseHandle(snap);
    return mods;
}

struct ProbeThreadStats {
    DWORD tid = 0;
    HANDLE h = nullptr;
    uint64_t attempts = 0, suspendFail = 0, ctxFail = 0, resumeFail = 0, ripZero = 0, sameAsPrev = 0;
    uint64_t lastRip = 0;
    std::vector<double> latUs;                       // Suspend .. Resume
    std::map<std::string, uint64_t> byModule;        // module name (or "<outside modules>") -> samples
    std::map<std::pair<std::string, uint64_t>, uint64_t> byRva;  // (module, RVA) -> samples
    bool exited = false;
};

} // namespace

extern "C" FAKE_D3D12_API int __cdecl FakeD3D12ProbeSample(uint32_t pid, const uint32_t* tids, uint32_t tidCount,
                                                          uint32_t durationMs, uint32_t rateHz,
                                                          const char* outPath) {
    const DWORD self = GetCurrentProcessId();
    const DWORD target = pid ? pid : self;
    FILE* out = outPath ? std::fopen(outPath, "w") : nullptr;
    if (!out) return 1;
#if defined(_M_ARM64EC)
    const char* sampler = "arm64ec";
#elif defined(_M_X64)
    const char* sampler = "x64";
#else
    const char* sampler = "other";
#endif
    std::fprintf(out, "probe_sample sampler=%s pid=%lu target=%lu duration_ms=%u rate_hz=%u\n", sampler,
                 static_cast<unsigned long>(self), static_cast<unsigned long>(target), durationMs, rateHz);
    std::fflush(out);

    std::vector<DWORD> want;
    if (tids && tidCount) {
        want.assign(tids, tids + tidCount);
    } else {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            THREADENTRY32 te{};
            te.dwSize = sizeof(te);
            for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te)) {
                if (te.th32OwnerProcessID == target && te.th32ThreadID != GetCurrentThreadId()) {
                    want.push_back(te.th32ThreadID);
                }
            }
            CloseHandle(snap);
        }
    }
    std::vector<ProbeThreadStats> ts;
    for (DWORD tid : want) {
        ProbeThreadStats st{};
        st.tid = tid;
        st.h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
        std::fprintf(out, "thread tid=%lu open=%s err=%lu\n", static_cast<unsigned long>(tid),
                     st.h ? "ok" : "FAILED", st.h ? 0ul : static_cast<unsigned long>(GetLastError()));
        if (st.h) ts.push_back(std::move(st));
    }
    std::fflush(out);
    const std::vector<ProbeModule> mods = ProbeSnapshotModules(target);
    for (const auto& m : mods) {
        std::fprintf(out, "module %s base=0x%llx size=0x%llx\n", m.name.c_str(),
                     static_cast<unsigned long long>(m.base), static_cast<unsigned long long>(m.end - m.base));
    }
    std::fflush(out);
    if (ts.empty()) {
        std::fclose(out);
        return 2;
    }

    LARGE_INTEGER freq{}, now{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    const double ticksPerUs = static_cast<double>(freq.QuadPart) / 1e6;
    const int64_t period = rateHz ? static_cast<int64_t>(freq.QuadPart / rateHz) : freq.QuadPart / 1000;
    const int64_t start = now.QuadPart;
    const int64_t end = start + static_cast<int64_t>(freq.QuadPart) * durationMs / 1000;
    int64_t next = start;
    int64_t lastProgress = start;
    size_t rr = 0;
    uint64_t total = 0;
    double worstUs = 0.0;

    while (true) {
        QueryPerformanceCounter(&now);
        if (now.QuadPart >= end) break;
        if (now.QuadPart < next) {
            // Sleep(1) can take a 15.6 ms timer tick (Windows default), so only sleep for long gaps.
            if (next - now.QuadPart > freq.QuadPart / 500) Sleep(1);
            else SwitchToThread();
            continue;
        }
        next += period;
        if (next < now.QuadPart - period * 10) next = now.QuadPart;  // fell far behind: don't burst

        ProbeThreadStats& st = ts[rr++ % ts.size()];
        if (st.exited) continue;
        DWORD code = 0;
        if (GetExitCodeThread(st.h, &code) && code != STILL_ACTIVE) {
            st.exited = true;
            continue;
        }
        ++st.attempts;
        ++total;
        LARGE_INTEGER t0{}, t1{};
        QueryPerformanceCounter(&t0);
        if (SuspendThread(st.h) == static_cast<DWORD>(-1)) {
            ++st.suspendFail;
            continue;
        }
        alignas(16) CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        const BOOL got = GetThreadContext(st.h, &ctx);
        if (ResumeThread(st.h) == static_cast<DWORD>(-1)) ++st.resumeFail;
        QueryPerformanceCounter(&t1);
        const double us = static_cast<double>(t1.QuadPart - t0.QuadPart) / ticksPerUs;
        st.latUs.push_back(us);
        worstUs = (std::max)(worstUs, us);
        if (!got) {
            ++st.ctxFail;
            continue;
        }
        const uint64_t rip = ctx.Rip;
        if (rip == 0) ++st.ripZero;
        if (rip == st.lastRip) ++st.sameAsPrev;
        st.lastRip = rip;
        std::string modName = "<outside modules>";
        uint64_t rva = rip;
        for (const auto& m : mods) {
            if (rip >= m.base && rip < m.end) {
                modName = m.name;
                rva = rip - m.base;
                break;
            }
        }
        ++st.byModule[modName];
        ++st.byRva[{modName, rva & ~0xFull}];

        if (t1.QuadPart - lastProgress > freq.QuadPart) {  // a heartbeat, so a wedged sampler is visible
            lastProgress = t1.QuadPart;
            std::fprintf(out, "progress t_ms=%.0f samples=%llu worst_us=%.0f\n",
                         static_cast<double>(t1.QuadPart - start) / ticksPerUs / 1000.0,
                         static_cast<unsigned long long>(total), worstUs);
            std::fflush(out);
        }
    }

    QueryPerformanceCounter(&now);
    const double wallMs = static_cast<double>(now.QuadPart - start) / ticksPerUs / 1000.0;
    std::fprintf(out, "summary wall_ms=%.0f samples=%llu achieved_hz=%.0f worst_us=%.0f\n", wallMs,
                 static_cast<unsigned long long>(total), wallMs > 0 ? total * 1000.0 / wallMs : 0.0, worstUs);
    for (auto& st : ts) {
        std::sort(st.latUs.begin(), st.latUs.end());
        auto pct = [&](double q) { return st.latUs.empty() ? 0.0 : st.latUs[static_cast<size_t>(q * (st.latUs.size() - 1))]; };
        std::fprintf(out,
                     "thread tid=%lu attempts=%llu suspend_fail=%llu ctx_fail=%llu resume_fail=%llu rip_zero=%llu "
                     "same_as_prev=%llu exited=%d lat_us_p50=%.1f p95=%.1f p99=%.1f max=%.1f\n",
                     static_cast<unsigned long>(st.tid), static_cast<unsigned long long>(st.attempts),
                     static_cast<unsigned long long>(st.suspendFail), static_cast<unsigned long long>(st.ctxFail),
                     static_cast<unsigned long long>(st.resumeFail), static_cast<unsigned long long>(st.ripZero),
                     static_cast<unsigned long long>(st.sameAsPrev), st.exited ? 1 : 0, pct(0.5), pct(0.95),
                     pct(0.99), st.latUs.empty() ? 0.0 : st.latUs.back());
        for (const auto& [name, n] : st.byModule) {
            std::fprintf(out, "  module %s samples=%llu\n", name.c_str(), static_cast<unsigned long long>(n));
        }
        std::vector<std::pair<uint64_t, std::pair<std::string, uint64_t>>> top;
        for (const auto& [k, n] : st.byRva) top.push_back({n, k});
        std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
        for (size_t i = 0; i < top.size() && i < 6; ++i) {
            std::fprintf(out, "  top %s+0x%llx samples=%llu\n", top[i].second.first.c_str(),
                         static_cast<unsigned long long>(top[i].second.second),
                         static_cast<unsigned long long>(top[i].first));
        }
        CloseHandle(st.h);
    }
    std::fprintf(out, "done\n");
    std::fclose(out);
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID /*lpReserved*/) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
    } else if (ul_reason_for_call == DLL_PROCESS_DETACH) {
        volatile uint32_t detachSeen = 1u; // DLLMAIN_DETACH_BP
        (void)detachSeen;
    }
    return TRUE;
}
