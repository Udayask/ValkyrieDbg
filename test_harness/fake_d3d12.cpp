#include "fake_d3d12.hpp"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>
#include <windows.h>

namespace {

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

        return 0;
    }

private:
    std::atomic<uint32_t> m_refCount;
    uint32_t m_adapterIndex;
    std::atomic<uint64_t> m_nextResourceId;
    std::atomic<uint64_t> m_totalAllocatedBytes{0};
};

} // namespace

extern "C" FAKE_D3D12_API int __cdecl FakeD3D12CreateDevice(uint32_t adapterIndex, IFakeD3D12Device** ppDevice) {
    if (!ppDevice) {
        return -1;
    }
    *ppDevice = new FakeDeviceImpl(adapterIndex);
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID /*lpReserved*/) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
    }
    return TRUE;
}
