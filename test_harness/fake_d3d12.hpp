#pragma once
#include <cstdint>

#ifdef FAKE_D3D12_EXPORTS
#define FAKE_D3D12_API __declspec(dllexport)
#else
#define FAKE_D3D12_API __declspec(dllimport)
#endif

enum class FakeFormat : uint32_t {
    Unknown = 0,
    R8G8B8A8_UNORM = 28,
    R32G32B32A32_FLOAT = 2,
    D32_FLOAT = 40
};

struct FakeViewport {
    float topLeftX;
    float topLeftY;
    float width;
    float height;
    float minDepth;
    float maxDepth;
};

struct FakeResourceDesc {
    uint64_t width;
    uint32_t height;
    uint16_t depthOrArraySize;
    uint16_t mipLevels;
    FakeFormat format;
    uint32_t flags;
};

struct FakePipelineStateDesc {
    const char* debugName;
    uint32_t numRenderTargets;
    FakeFormat rtvFormats[4];
    FakeViewport defaultViewport;
    uint32_t sampleCount;
    bool depthEnable;
};

// Mirrors D3D12_CLEAR_VALUE (union + nested struct)
struct FakeDepthStencilValue {
    float depth;
    uint8_t stencil;
};

union FakeClearValueUnion {
    float color[4];
    FakeDepthStencilValue depthStencil;
};

struct FakeClearValue {
    FakeFormat format;
    FakeClearValueUnion value;
};

// 3-level nested descriptor range (mirrors D3D12_ROOT_SIGNATURE_DESC)
struct FakeDescriptorRange {
    uint32_t baseShaderRegister;
    uint32_t numDescriptors;
};

struct FakeRootParameter {
    uint32_t shaderVisibility;
    FakeDescriptorRange range;
};

struct FakeRootSignatureDesc {
    uint32_t numParameters;
    FakeRootParameter params[2];
};

struct IFakeD3D12GraphicsCommandList {
    virtual ~IFakeD3D12GraphicsCommandList() = default;
    virtual uint32_t AddRef() = 0;
    virtual uint32_t Release() = 0;
    virtual void SetPipelineState(const FakePipelineStateDesc* desc) = 0;
    virtual void DrawInstanced(uint32_t vertexCountPerInstance,
                               uint32_t instanceCount,
                               uint32_t startVertexLocation,
                               uint32_t startInstanceLocation) = 0;
    virtual uint64_t GetDrawCount() const = 0;
};

struct IFakeD3D12Device {
    virtual ~IFakeD3D12Device() = default;
    virtual uint32_t AddRef() = 0;
    virtual uint32_t Release() = 0;
    virtual IFakeD3D12GraphicsCommandList* CreateCommandList(uint32_t nodeMask, const char* name) = 0;
    virtual uint64_t CreateCommittedResource(const FakeResourceDesc* desc) = 0;
    virtual void SimulateNullDescriptorCrash(uint32_t slotIndex) = 0;
    virtual void SimulateFenceWaitHang(uint64_t expectedFenceValue) = 0;
    virtual uint32_t RunTypeAndFlowEdgeCases(uint32_t mode) = 0;
};

extern "C" {
using PFN_FakeD3D12CreateDevice = int(__cdecl*)(uint32_t adapterIndex, IFakeD3D12Device** ppDevice);
FAKE_D3D12_API int __cdecl FakeD3D12CreateDevice(uint32_t adapterIndex, IFakeD3D12Device** ppDevice);
}
