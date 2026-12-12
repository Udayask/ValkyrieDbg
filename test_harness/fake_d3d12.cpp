#include "fake_d3d12.hpp"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <windows.h>

namespace {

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
        , m_nextResourceId(1000) {}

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
