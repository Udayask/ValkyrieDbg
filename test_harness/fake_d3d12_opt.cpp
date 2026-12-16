#include <cmath>
#include <cstdint>
#include <windows.h>

// Compiled with /O2 /Ob2 (RelWithDebInfo-style optimized PE + full PDB)
// Exercises enregistered GPR (RCX/RDX/R8/R9), 8/16-bit (AL/CX), XMM0..XMM3 floats/doubles,
// non-volatile reg saves (RBX/RSI/RDI/R12), FPO unwinding, tail calls, and inlined templates!

static volatile uint64_t g_optSink = 0;

template <typename T>
__forceinline T OptInlineMix(T a, T b) {
    T mixed = static_cast<T>((a * static_cast<T>(3)) + b); // OPT_INLINE_BP
    return mixed;
}

__declspec(noinline) uint64_t OptTailTarget(uint64_t a, uint64_t b) {
    uint64_t out = (a ^ 0x55AAu) + b; // OPT_TAIL_TARGET_BP
    g_optSink = out;
    return out;
}

__declspec(noinline) uint64_t OptTailCaller(uint64_t x, uint64_t y) {
    // Under /O2 MSVC optimizes this into a tail `jmp OptTailTarget`
    return OptTailTarget(x + 1u, y + 2u);
}

__declspec(noinline) double OptComputeFloat(double scale, float bias, uint32_t count, uint8_t flagByte) {
    double acc = scale * static_cast<double>(count) + static_cast<double>(bias); // OPT_XMM_PARAMS_BP
    if (flagByte != 0) {
        acc += 1.5;
    }
    g_optSink = static_cast<uint64_t>(acc);
    return acc;
}

__declspec(noinline) uint64_t OptInnerLeafFrame(uint64_t p1, uint64_t p2, uint32_t p3, uint16_t p4) {
    uint64_t inlined = OptInlineMix<uint64_t>(p1, p2);
    uint64_t total = inlined + p3 + p4; // OPT_INNER_FRAME_BP
    g_optSink = total;
    return total;
}

__declspec(noinline) uint64_t OptMidFrame(uint64_t a, uint64_t b, uint32_t c, uint16_t d) {
    // Hold values across a call so /O2 keeps them in non-volatile GPRs (RBX/RSI/RDI/R12..R15)!
    uint64_t keepA = a + 100u;
    uint64_t keepB = b + 200u;
    uint64_t r1 = OptInnerLeafFrame(keepA, keepB, c, d); // OPT_MID_CALL_BP
    uint64_t r2 = keepA + keepB + r1;                    // OPT_MID_AFTER_BP
    g_optSink = r2;
    return r2;
}

// B32: the caller keeps doubles in non-volatile XMM6+ across a call into a callee that ALSO keeps doubles
// live across a call, so the callee's prolog saves XMM6+ (UWOP_SAVE_XMM128). Stopped in the callee, the
// caller frame's locals must show the caller's values (restored by the unwinder), not the callee's.
static volatile double g_optSinkD = 0.0;
using PfnOpaque = uint64_t (*)(uint64_t, uint64_t);
static PfnOpaque volatile g_opaqueCall = &OptTailTarget;  // opaque to the optimizer: clobbers all volatiles

__declspec(noinline) double OptXmmCallee(double x, double y) {
    double a = x * 1.5;
    double b = y * 2.5;
    double c = x + y;
    double d = x - y;
    g_optSink = g_opaqueCall(static_cast<uint64_t>(a), static_cast<uint64_t>(b));
    double r = a * b + c * d; // OPT_XMM_CALLEE_BP
    g_optSinkD = r;
    return r + a + b + c + d;
}

__declspec(noinline) double OptXmmCaller(double seedD) {
    double keepX = seedD * 4.25;                  // seed 7 -> 29.75
    double keepY = seedD + 0.75;                  // seed 7 -> 7.75
    double r = OptXmmCallee(seedD, seedD + 1.0);  // OPT_XMM_CALLER_CALL
    g_optSinkD = keepX;
    g_optSinkD = keepY;
    return r * keepX - keepY;
}

extern "C" __declspec(dllexport) uint64_t __cdecl FakeD3D12OptRun(uint32_t seed) {
    double fRes = OptComputeFloat(3.5, 1.25f, seed, 1u); // OPT_ENTRY_BP
    uint64_t mRes = OptMidFrame(seed + 10u, seed + 20u, seed + 30u, static_cast<uint16_t>(seed + 40u));
    uint64_t tRes = OptTailCaller(mRes, static_cast<uint64_t>(fRes));
    uint64_t xRes = static_cast<uint64_t>(OptXmmCaller(static_cast<double>(seed)));
    return mRes + tRes + xRes; // OPT_EXIT_BP
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID /*lpReserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
    }
    return TRUE;
}
