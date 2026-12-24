#pragma once

// OS-free Linux perf.data & Android simpleperf (PERFILE2) binary reader (HANDOFF §8.3, §8.4, §8.6).
// Decodes MMAP/MMAP2, COMM, EVENT_DESC, SAMPLE (ip, tid, time, cpu, period, callchain, grouped PMU
// PERF_SAMPLE_READ deltas, user regs/stack), and maps raw ARMv8 PMU events to normalized CounterKind.

#include "profile_model.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace wdbg::prof {

// Linux perf_event UAPI constants (little-endian 64-bit)
namespace perf_uapi {
constexpr uint32_t kTypeHardware = 0;
constexpr uint32_t kTypeSoftware = 1;
constexpr uint32_t kTypeTracepoint = 2;
constexpr uint32_t kTypeRaw = 4;

constexpr uint64_t kSampleIp = 1ULL << 0;
constexpr uint64_t kSampleTid = 1ULL << 1;
constexpr uint64_t kSampleTime = 1ULL << 2;
constexpr uint64_t kSampleAddr = 1ULL << 3;
constexpr uint64_t kSampleRead = 1ULL << 4;
constexpr uint64_t kSampleCallchain = 1ULL << 5;
constexpr uint64_t kSampleId = 1ULL << 6;
constexpr uint64_t kSampleCpu = 1ULL << 7;
constexpr uint64_t kSamplePeriod = 1ULL << 8;
constexpr uint64_t kSampleStreamId = 1ULL << 9;
constexpr uint64_t kSampleRaw = 1ULL << 10;
constexpr uint64_t kSampleBranchStack = 1ULL << 11;
constexpr uint64_t kSampleRegsUser = 1ULL << 12;
constexpr uint64_t kSampleStackUser = 1ULL << 13;
constexpr uint64_t kSampleWeight = 1ULL << 14;
constexpr uint64_t kSampleDataSrc = 1ULL << 15;
constexpr uint64_t kSampleIdentifier = 1ULL << 16;
constexpr uint64_t kSampleTransaction = 1ULL << 17;
constexpr uint64_t kSampleRegsIntr = 1ULL << 18;

constexpr uint64_t kFormatTotalTimeEnabled = 1ULL << 0;
constexpr uint64_t kFormatTotalTimeRunning = 1ULL << 1;
constexpr uint64_t kFormatId = 1ULL << 2;
constexpr uint64_t kFormatGroup = 1ULL << 3;
constexpr uint64_t kFormatLost = 1ULL << 4;

constexpr uint32_t kRecMmap = 1;
constexpr uint32_t kRecLost = 2;
constexpr uint32_t kRecComm = 3;
constexpr uint32_t kRecExit = 4;
constexpr uint32_t kRecFork = 7;
constexpr uint32_t kRecSample = 9;
constexpr uint32_t kRecMmap2 = 10;

constexpr uint32_t kFeatEventDesc = 12;
constexpr uint64_t kPerfContextMax = 0xFFFFFFFFFFFFFE00ULL; // PERF_CONTEXT_HV..PERF_CONTEXT_USER
} // namespace perf_uapi

struct PerfAttrDesc {
    uint32_t type = 0;
    uint32_t size = 0;
    uint64_t config = 0;
    uint64_t samplePeriod = 0;
    uint64_t sampleType = 0;
    uint64_t readFormat = 0;
    uint64_t flags = 0;
    uint64_t sampleRegsUser = 0;
    uint64_t sampleRegsIntr = 0;
    std::string name;
    std::vector<uint64_t> ids;
    uint16_t counterKind = 0; // Normalized CounterKind (0 if non-PMU / tracepoint)
    bool isOffCpuEvent = false;
};

struct PerfMmapRecord {
    uint32_t pid = 0;
    uint32_t tid = 0;
    uint64_t addr = 0;
    uint64_t len = 0;
    uint64_t pgoff = 0;
    uint32_t prot = 0;
    std::string filename;
};

struct PerfCommRecord {
    uint32_t pid = 0;
    uint32_t tid = 0;
    std::string comm;
};

struct PerfReadEntry {
    uint64_t eventId = 0;
    uint64_t value = 0;
};

struct PerfSampleRecord {
    uint64_t eventId = 0;
    uint64_t ip = 0;
    uint32_t pid = 0;
    uint32_t tid = 0;
    uint64_t timeNs = 0;
    uint32_t cpu = 0;
    uint64_t period = 0;
    uint16_t misc = 0;
    bool isOffCpu = false;
    bool hasTimeEnabled = false;
    bool hasTimeRunning = false;
    uint64_t timeEnabled = 0;
    uint64_t timeRunning = 0;
    std::vector<uint64_t> callchain; // leaf-first user/kernel IPs (PERF_CONTEXT_* stripped)
    std::vector<ProfCounterValue> counters; // Normalized CounterKind deltas for this sample
    std::vector<uint8_t> stackBytes;
    std::vector<uint64_t> userRegs;
};

struct PerfDataFile {
    std::vector<PerfAttrDesc> attrs;
    std::vector<PerfMmapRecord> mmaps;
    std::vector<PerfCommRecord> comms;
    std::vector<PerfSampleRecord> samples;
    std::unordered_map<uint64_t, size_t> attrIndexByEventId;
};

// Maps Linux perf / Android simpleperf event names & raw ARMv8 PMU config codes -> normalized CounterKind.
inline uint16_t MapPerfEventToCounterKind(uint32_t type, uint64_t config, const std::string& name, bool& outIsOffCpu) {
    outIsOffCpu = false;
    std::string low = name;
    for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

    if (low.find("sched_switch") != std::string::npos || low.find("sched:sched_switch") != std::string::npos ||
        low.find("offcpu") != std::string::npos) {
        outIsOffCpu = true;
        return 0;
    }

    // Named simpleperf / perf events (check specific events before generic substrings)
    if (low.find("l1d-cache-refill") != std::string::npos || low.find("l1d_cache_refill") != std::string::npos ||
        low.find("l1-dcache-load-misses") != std::string::npos) {
        return static_cast<uint16_t>(CounterKind::L1dCacheRefill);
    }
    if (low.find("l2d-cache-refill") != std::string::npos || low.find("l2d_cache_refill") != std::string::npos ||
        low.find("llc-load-misses") != std::string::npos) {
        return static_cast<uint16_t>(CounterKind::L2dCacheRefill);
    }
    if (low.find("br-mis-pred") != std::string::npos || low.find("br_mis_pred") != std::string::npos ||
        low.find("branch-misses") != std::string::npos) {
        return static_cast<uint16_t>(CounterKind::BranchMispred);
    }
    if (low.find("stall-frontend") != std::string::npos || low.find("stall_frontend") != std::string::npos) {
        return static_cast<uint16_t>(CounterKind::StallFrontend);
    }
    if (low.find("stall-backend") != std::string::npos || low.find("stall_backend") != std::string::npos) {
        return static_cast<uint16_t>(CounterKind::StallBackend);
    }
    if (low.find("l1i-tlb-refill") != std::string::npos || low.find("l1i_tlb_refill") != std::string::npos) {
        return static_cast<uint16_t>(CounterKind::L1iTlbRefill);
    }
    if (low.find("l1d-tlb-refill") != std::string::npos || low.find("l1d_tlb_refill") != std::string::npos) {
        return static_cast<uint16_t>(CounterKind::L1dTlbRefill);
    }
    if (low.find("cpu-cycles") != std::string::npos || low.find("cpu_cycles") != std::string::npos ||
        low == "cycles") {
        return static_cast<uint16_t>(CounterKind::CpuCycles);
    }
    if (low.find("inst-retired") != std::string::npos || low.find("inst_retired") != std::string::npos ||
        low.find("instructions") != std::string::npos) {
        return static_cast<uint16_t>(CounterKind::Instructions);
    }

    // Fallback: decode numeric Linux perf_event_attr type + config directly
    if (type == perf_uapi::kTypeHardware) {
        switch (config) {
        case 0: return static_cast<uint16_t>(CounterKind::CpuCycles);
        case 1: return static_cast<uint16_t>(CounterKind::Instructions);
        case 5: return static_cast<uint16_t>(CounterKind::BranchMispred);
        default: break;
        }
    } else if (type == perf_uapi::kTypeRaw) {
        // ARMv8 PMUv3 architectural event numbers (HANDOFF §8.3)
        switch (config & 0xFFFFu) {
        case 0x11: return static_cast<uint16_t>(CounterKind::CpuCycles);      // CPU_CYCLES
        case 0x08: return static_cast<uint16_t>(CounterKind::Instructions);   // INST_RETIRED
        case 0x03: return static_cast<uint16_t>(CounterKind::L1dCacheRefill); // L1D_CACHE_REFILL
        case 0x17: return static_cast<uint16_t>(CounterKind::L2dCacheRefill); // L2D_CACHE_REFILL
        case 0x10: return static_cast<uint16_t>(CounterKind::BranchMispred);  // BR_MIS_PRED
        case 0x23: return static_cast<uint16_t>(CounterKind::StallFrontend);  // STALL_FRONTEND
        case 0x24: return static_cast<uint16_t>(CounterKind::StallBackend);   // STALL_BACKEND
        case 0x02: return static_cast<uint16_t>(CounterKind::L1iTlbRefill);   // L1I_TLB_REFILL
        case 0x05: return static_cast<uint16_t>(CounterKind::L1dTlbRefill);   // L1D_TLB_REFILL
        default: break;
        }
    }
    return 0;
}

class PerfDataReader {
public:
    static bool ParseFile(const std::string& path, PerfDataFile& out, std::string& outErr) {
        std::ifstream ifs(path, std::ios::binary | std::ios::ate);
        if (!ifs) {
            outErr = "Failed to open perf.data file: " + path;
            return false;
        }
        const auto sz = ifs.tellg();
        if (sz < 104) {
            outErr = "perf.data file is truncated (< 104 bytes)";
            return false;
        }
        std::vector<uint8_t> buf(static_cast<size_t>(sz));
        ifs.seekg(0, std::ios::beg);
        if (!ifs.read(reinterpret_cast<char*>(buf.data()), sz)) {
            outErr = "Failed to read perf.data file";
            return false;
        }
        return ParseBuffer(buf.data(), buf.size(), out, outErr);
    }

    static bool ParseBuffer(const uint8_t* data, size_t size, PerfDataFile& out, std::string& outErr) {
        out = PerfDataFile{};
        outErr.clear();

        if (!data || size < 104) {
            outErr = "Buffer too small for perf_file_header";
            return false;
        }
        if (std::memcmp(data, "PERFILE2", 8) != 0) {
            outErr = "Invalid perf.data magic (expected PERFILE2)";
            return false;
        }

        const uint64_t hdrSize = RdU64(data + 8);
        const uint64_t attrFileSize = RdU64(data + 16);
        const uint64_t attrsOff = RdU64(data + 24);
        const uint64_t attrsLen = RdU64(data + 32);
        const uint64_t dataOff = RdU64(data + 40);
        const uint64_t dataLen = RdU64(data + 48);
        uint64_t features[4]{};
        for (int i = 0; i < 4; ++i) {
            features[i] = RdU64(data + 72 + static_cast<size_t>(i) * 8);
        }

        if (hdrSize < 104 || attrsOff + attrsLen > size || dataOff + dataLen > size) {
            outErr = "Malformed perf.data section bounds";
            return false;
        }

        // 1. Parse attrs section
        if (attrFileSize >= 24 && attrsLen >= attrFileSize) {
            const size_t entryCount = static_cast<size_t>(attrsLen / attrFileSize);
            const size_t attrBytes = static_cast<size_t>(attrFileSize - 16);
            for (size_t i = 0; i < entryCount; ++i) {
                const uint8_t* p = data + attrsOff + i * static_cast<size_t>(attrFileSize);
                PerfAttrDesc ad = ParseAttrBytes(p, attrBytes);
                const uint64_t idsOff = RdU64(p + attrBytes);
                const uint64_t idsLen = RdU64(p + attrBytes + 8);
                if (idsOff + idsLen <= size && (idsLen % 8) == 0) {
                    const size_t nIds = static_cast<size_t>(idsLen / 8);
                    ad.ids.reserve(nIds);
                    for (size_t k = 0; k < nIds; ++k) {
                        ad.ids.push_back(RdU64(data + idsOff + k * 8));
                    }
                }
                ad.counterKind = MapPerfEventToCounterKind(ad.type, ad.config, ad.name, ad.isOffCpuEvent);
                out.attrs.push_back(std::move(ad));
            }
        }

        // 2. Parse feature sections (immediately after data section, one perf_file_section per set feature bit)
        size_t featCursor = static_cast<size_t>(dataOff + dataLen);
        for (uint32_t bit = 1; bit < 256; ++bit) {
            const uint64_t word = features[bit / 64];
            if ((word & (1ULL << (bit % 64))) == 0) continue;
            if (featCursor + 16 > size) break;
            const uint64_t secOff = RdU64(data + featCursor);
            const uint64_t secLen = RdU64(data + featCursor + 8);
            featCursor += 16;

            if (bit == perf_uapi::kFeatEventDesc && secOff + secLen <= size) {
                ParseEventDescSection(data + secOff, static_cast<size_t>(secLen), out);
            }
        }

        // Build event_id -> attr index lookup
        out.attrIndexByEventId.clear();
        for (size_t i = 0; i < out.attrs.size(); ++i) {
            out.attrs[i].counterKind = MapPerfEventToCounterKind(
                out.attrs[i].type, out.attrs[i].config, out.attrs[i].name, out.attrs[i].isOffCpuEvent);
            for (uint64_t id : out.attrs[i].ids) {
                out.attrIndexByEventId[id] = i;
            }
        }

        // 3. Walk data section records
        // Collect raw PERF_RECORD_SAMPLE entries first so we can sort chronologically by timeNs BEFORE
        // computing cumulative PERF_SAMPLE_READ deltas. Linux perf.data per-CPU ring buffers are not strictly
        // time-ordered across CPUs, and out-of-order cumulative reads would otherwise trigger wrap-around spikes.
        struct RawSample {
            PerfSampleRecord rec{};
            uint16_t attrCounterKind = 0;
            std::vector<PerfReadEntry> readEntries;
        };
        std::vector<RawSample> rawSamples;

        size_t pos = static_cast<size_t>(dataOff);
        const size_t dataEnd = static_cast<size_t>(dataOff + dataLen);
        while (pos + 8 <= dataEnd) {
            const uint32_t recType = RdU32(data + pos);
            const uint16_t recMisc = RdU16(data + pos + 4);
            const uint16_t recSize = RdU16(data + pos + 6);
            if (recSize < 8 || pos + recSize > dataEnd) break;

            const uint8_t* rec = data + pos + 8;
            const size_t recPayload = static_cast<size_t>(recSize - 8);

            if (recType == perf_uapi::kRecMmap && recPayload >= 32) {
                PerfMmapRecord m{};
                m.pid = RdU32(rec);
                m.tid = RdU32(rec + 4);
                m.addr = RdU64(rec + 8);
                m.len = RdU64(rec + 16);
                m.pgoff = RdU64(rec + 24);
                m.filename = RdCString(rec + 32, recPayload - 32);
                out.mmaps.push_back(std::move(m));
            } else if (recType == perf_uapi::kRecMmap2 && recPayload >= 64) {
                PerfMmapRecord m{};
                m.pid = RdU32(rec);
                m.tid = RdU32(rec + 4);
                m.addr = RdU64(rec + 8);
                m.len = RdU64(rec + 16);
                m.pgoff = RdU64(rec + 24);
                m.prot = RdU32(rec + 56);
                m.filename = RdCString(rec + 64, recPayload - 64);
                out.mmaps.push_back(std::move(m));
            } else if (recType == perf_uapi::kRecComm && recPayload >= 8) {
                PerfCommRecord c{};
                c.pid = RdU32(rec);
                c.tid = RdU32(rec + 4);
                c.comm = RdCString(rec + 8, recPayload - 8);
                out.comms.push_back(std::move(c));
            } else if (recType == perf_uapi::kRecSample && !out.attrs.empty()) {
                RawSample rs{};
                if (ParseSampleRecord(rec, recPayload, recMisc, out, rs.rec, rs.attrCounterKind, rs.readEntries)) {
                    rawSamples.push_back(std::move(rs));
                }
            }

            pos += recSize;
        }

        // Chronological sort (preserving record order on equal/zero timestamps) before delta computation
        std::stable_sort(rawSamples.begin(), rawSamples.end(), [](const RawSample& a, const RawSample& b) {
            if (a.rec.timeNs == 0 || b.rec.timeNs == 0) return false;
            return a.rec.timeNs < b.rec.timeNs;
        });

        struct TidEvtKey {
            uint32_t tid;
            uint64_t eventId;
            bool operator==(const TidEvtKey& o) const { return tid == o.tid && eventId == o.eventId; }
        };
        struct TidEvtHash {
            size_t operator()(const TidEvtKey& k) const {
                return std::hash<uint64_t>{}(k.eventId) ^ (std::hash<uint32_t>{}(k.tid) * 2654435761u);
            }
        };
        struct PrevReadState {
            uint64_t value = 0;
            uint64_t timeRunning = 0;
            bool hasTimeRunning = false;
        };
        std::unordered_map<TidEvtKey, PrevReadState, TidEvtHash> prevReadVal;

        out.samples.reserve(rawSamples.size());
        for (auto& rs : rawSamples) {
            auto& s = rs.rec;
            if (!rs.readEntries.empty()) {
                for (const auto& re : rs.readEntries) {
                    uint16_t ck = 0;
                    if (auto it = out.attrIndexByEventId.find(re.eventId); it != out.attrIndexByEventId.end()) {
                        ck = out.attrs[it->second].counterKind;
                    } else {
                        ck = rs.attrCounterKind;
                    }
                    if (ck == 0) continue;

                    const TidEvtKey key{s.tid, re.eventId};
                    uint64_t delta = re.value;
                    bool groupRan = true;
                    auto pit = prevReadVal.find(key);
                    if (pit != prevReadVal.end()) {
                        if (s.hasTimeRunning && pit->second.hasTimeRunning &&
                            s.timeRunning <= pit->second.timeRunning) {
                            // Counter group wasn't scheduled during this interval (multiplexed out)
                            groupRan = false;
                        }
                        delta = (re.value >= pit->second.value) ? (re.value - pit->second.value) : 0;
                        pit->second = PrevReadState{re.value, s.timeRunning, s.hasTimeRunning};
                    } else {
                        if (s.hasTimeRunning && s.timeRunning == 0) groupRan = false;
                        prevReadVal[key] = PrevReadState{re.value, s.timeRunning, s.hasTimeRunning};
                    }
                    if (groupRan && delta > 0) {
                        s.counters.push_back(ProfCounterValue{ck, delta});
                    }
                }
            } else if (rs.attrCounterKind != 0 && s.period > 0) {
                // Single-event sampling without PERF_SAMPLE_READ: attribute sample period to this event's counter
                s.counters.push_back(ProfCounterValue{rs.attrCounterKind, s.period});
            }
            out.samples.push_back(std::move(s));
        }

        return true;
    }

private:
    static uint16_t RdU16(const uint8_t* p) {
        uint16_t v = 0;
        std::memcpy(&v, p, 2);
        return v;
    }
    static uint32_t RdU32(const uint8_t* p) {
        uint32_t v = 0;
        std::memcpy(&v, p, 4);
        return v;
    }
    static uint64_t RdU64(const uint8_t* p) {
        uint64_t v = 0;
        std::memcpy(&v, p, 8);
        return v;
    }
    static std::string RdCString(const uint8_t* p, size_t maxLen) {
        size_t len = 0;
        while (len < maxLen && p[len] != 0) ++len;
        return std::string(reinterpret_cast<const char*>(p), len);
    }
    static uint32_t PopCount64(uint64_t x) {
        uint32_t c = 0;
        while (x) {
            x &= (x - 1);
            ++c;
        }
        return c;
    }

    static PerfAttrDesc ParseAttrBytes(const uint8_t* p, size_t len) {
        PerfAttrDesc ad{};
        if (len >= 4) ad.type = RdU32(p + 0);
        if (len >= 8) ad.size = RdU32(p + 4);
        if (len >= 16) ad.config = RdU64(p + 8);
        if (len >= 24) ad.samplePeriod = RdU64(p + 16);
        if (len >= 32) ad.sampleType = RdU64(p + 24);
        if (len >= 40) ad.readFormat = RdU64(p + 32);
        if (len >= 48) ad.flags = RdU64(p + 40);
        if (len >= 88) ad.sampleRegsUser = RdU64(p + 80);
        if (len >= 104) ad.sampleRegsIntr = RdU64(p + 96);
        return ad;
    }

    static void ParseEventDescSection(const uint8_t* p, size_t len, PerfDataFile& out) {
        if (len < 8) return;
        const uint32_t nrEvents = RdU32(p);
        const uint32_t attrSize = RdU32(p + 4);
        if (nrEvents == 0 || nrEvents > 4096 || attrSize < 32) return;

        size_t off = 8;
        std::vector<PerfAttrDesc> parsed;
        parsed.reserve(nrEvents);
        for (uint32_t i = 0; i < nrEvents; ++i) {
            if (off + attrSize + 8 > len) return;
            PerfAttrDesc ad = ParseAttrBytes(p + off, attrSize);
            off += attrSize;
            const uint32_t nrIds = RdU32(p + off);
            off += 4;
            const uint32_t nameLen = RdU32(p + off);
            off += 4;
            if (off + nameLen > len) return;
            ad.name = RdCString(p + off, nameLen);
            off += nameLen;
            if (nrIds > 65536 || off + static_cast<size_t>(nrIds) * 8 > len) return;
            ad.ids.reserve(nrIds);
            for (uint32_t k = 0; k < nrIds; ++k) {
                ad.ids.push_back(RdU64(p + off));
                off += 8;
            }
            parsed.push_back(std::move(ad));
        }

        // Merge event names/ids into out.attrs (or replace if attrs was empty)
        if (out.attrs.empty()) {
            out.attrs = std::move(parsed);
            return;
        }
        for (size_t i = 0; i < parsed.size(); ++i) {
            bool matched = false;
            if (i < out.attrs.size() && out.attrs[i].type == parsed[i].type &&
                out.attrs[i].config == parsed[i].config) {
                out.attrs[i].name = parsed[i].name;
                if (out.attrs[i].ids.empty()) out.attrs[i].ids = parsed[i].ids;
                matched = true;
            }
            if (!matched) {
                for (auto& existing : out.attrs) {
                    if (existing.type == parsed[i].type && existing.config == parsed[i].config && existing.name.empty()) {
                        existing.name = parsed[i].name;
                        if (existing.ids.empty()) existing.ids = parsed[i].ids;
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched) {
                out.attrs.push_back(std::move(parsed[i]));
            }
        }
    }

    static bool ParseSampleRecord(const uint8_t* rec, size_t len, uint16_t misc, PerfDataFile& out,
                                  PerfSampleRecord& s, uint16_t& outAttrCounterKind,
                                  std::vector<PerfReadEntry>& readEntries) {
        size_t pos = 0;
        const PerfAttrDesc* attr = &out.attrs[0];
        uint64_t eventId = attr->ids.empty() ? 0 : attr->ids[0];

        // If PERF_SAMPLE_IDENTIFIER is set on attrs[0], read leading u64 id first to resolve the exact attr.
        if ((attr->sampleType & perf_uapi::kSampleIdentifier) != 0) {
            if (pos + 8 > len) return false;
            eventId = RdU64(rec + pos);
            pos += 8;
            if (auto it = out.attrIndexByEventId.find(eventId); it != out.attrIndexByEventId.end()) {
                attr = &out.attrs[it->second];
            }
        }

        const uint64_t st = attr->sampleType;
        s = PerfSampleRecord{};
        s.eventId = eventId;
        s.misc = misc;
        readEntries.clear();

        auto readU64 = [&](uint64_t& dst) -> bool {
            if (pos + 8 > len) return false;
            dst = RdU64(rec + pos);
            pos += 8;
            return true;
        };
        auto readU32 = [&](uint32_t& dst) -> bool {
            if (pos + 4 > len) return false;
            dst = RdU32(rec + pos);
            pos += 4;
            return true;
        };

        if (st & perf_uapi::kSampleIp) {
            if (!readU64(s.ip)) return false;
        }
        if (st & perf_uapi::kSampleTid) {
            if (!readU32(s.pid) || !readU32(s.tid)) return false;
        }
        if (st & perf_uapi::kSampleTime) {
            if (!readU64(s.timeNs)) return false;
        }
        if (st & perf_uapi::kSampleAddr) {
            uint64_t dummy = 0;
            if (!readU64(dummy)) return false;
        }
        if (st & perf_uapi::kSampleId) {
            if (!readU64(s.eventId)) return false;
            if (auto it = out.attrIndexByEventId.find(s.eventId); it != out.attrIndexByEventId.end()) {
                attr = &out.attrs[it->second];
            }
        }
        if (st & perf_uapi::kSampleStreamId) {
            uint64_t dummy = 0;
            if (!readU64(dummy)) return false;
        }
        if (st & perf_uapi::kSampleCpu) {
            uint32_t res = 0;
            if (!readU32(s.cpu) || !readU32(res)) return false;
        }
        if (st & perf_uapi::kSamplePeriod) {
            if (!readU64(s.period)) return false;
        } else {
            s.period = attr->samplePeriod;
        }

        // PERF_SAMPLE_READ: single counter or grouped PMU counters (simpleperf --group)
        if (st & perf_uapi::kSampleRead) {
            const uint64_t rf = attr->readFormat;
            if (rf & perf_uapi::kFormatGroup) {
                uint64_t nr = 0;
                if (!readU64(nr) || nr > 64) return false;
                if (rf & perf_uapi::kFormatTotalTimeEnabled) {
                    if (!readU64(s.timeEnabled)) return false;
                    s.hasTimeEnabled = true;
                }
                if (rf & perf_uapi::kFormatTotalTimeRunning) {
                    if (!readU64(s.timeRunning)) return false;
                    s.hasTimeRunning = true;
                }
                readEntries.reserve(static_cast<size_t>(nr));
                for (uint64_t i = 0; i < nr; ++i) {
                    PerfReadEntry re{};
                    if (!readU64(re.value)) return false;
                    if (rf & perf_uapi::kFormatId) {
                        if (!readU64(re.eventId)) return false;
                    } else if (i < out.attrs.size() && !out.attrs[static_cast<size_t>(i)].ids.empty()) {
                        re.eventId = out.attrs[static_cast<size_t>(i)].ids[0];
                    }
                    if (rf & perf_uapi::kFormatLost) { uint64_t l = 0; if (!readU64(l)) return false; }
                    readEntries.push_back(re);
                }
            } else {
                PerfReadEntry re{};
                re.eventId = s.eventId;
                if (!readU64(re.value)) return false;
                if (rf & perf_uapi::kFormatTotalTimeEnabled) {
                    if (!readU64(s.timeEnabled)) return false;
                    s.hasTimeEnabled = true;
                }
                if (rf & perf_uapi::kFormatTotalTimeRunning) {
                    if (!readU64(s.timeRunning)) return false;
                    s.hasTimeRunning = true;
                }
                if (rf & perf_uapi::kFormatId) { if (!readU64(re.eventId)) return false; }
                if (rf & perf_uapi::kFormatLost) { uint64_t l = 0; if (!readU64(l)) return false; }
                readEntries.push_back(re);
            }
        }

        if (st & perf_uapi::kSampleCallchain) {
            uint64_t nr = 0;
            if (!readU64(nr) || nr > 1024) return false;
            s.callchain.reserve(static_cast<size_t>(nr));
            for (uint64_t i = 0; i < nr; ++i) {
                uint64_t ip = 0;
                if (!readU64(ip)) return false;
                if (ip >= perf_uapi::kPerfContextMax || ip == 0) continue; // Strip PERF_CONTEXT_* sentinels
                s.callchain.push_back(ip);
            }
        }

        if (st & perf_uapi::kSampleRaw) {
            uint32_t rawSize = 0;
            if (!readU32(rawSize) || pos + rawSize > len) return false;
            pos += rawSize;
        }
        if (st & perf_uapi::kSampleBranchStack) {
            uint64_t bnr = 0;
            if (!readU64(bnr) || bnr > 4096 || pos + static_cast<size_t>(bnr) * 24 > len) return false;
            pos += static_cast<size_t>(bnr) * 24;
        }
        if (st & perf_uapi::kSampleRegsUser) {
            uint64_t abi = 0;
            if (!readU64(abi)) return false;
            if (abi != 0) {
                const uint32_t nRegs = PopCount64(attr->sampleRegsUser);
                s.userRegs.reserve(nRegs);
                for (uint32_t i = 0; i < nRegs; ++i) {
                    uint64_t r = 0;
                    if (!readU64(r)) return false;
                    s.userRegs.push_back(r);
                }
            }
        }
        if (st & perf_uapi::kSampleStackUser) {
            uint64_t stkSize = 0;
            if (!readU64(stkSize) || stkSize > 65536 || pos + stkSize > len) return false;
            if (stkSize > 0) {
                const uint8_t* stkPtr = rec + pos;
                pos += static_cast<size_t>(stkSize);
                uint64_t dynSize = stkSize;
                if (pos + 8 <= len) {
                    readU64(dynSize);
                }
                const size_t copyLen = static_cast<size_t>((std::min)(stkSize, dynSize));
                s.stackBytes.assign(stkPtr, stkPtr + copyLen);
            }
        }

        s.isOffCpu = attr->isOffCpuEvent;
        outAttrCounterKind = attr->counterKind;
        return true;
    }
};

// Minimal binary PERFILE2 builder for deterministic unit tests and fixture generation.
class PerfDataBuilder {
public:
    void AddAttr(uint32_t type, uint64_t config, uint64_t samplePeriod, uint64_t sampleType,
                 uint64_t readFormat, const std::string& name, const std::vector<uint64_t>& ids) {
        AttrEntry e{};
        e.type = type;
        e.config = config;
        e.samplePeriod = samplePeriod;
        e.sampleType = sampleType;
        e.readFormat = readFormat;
        e.name = name;
        e.ids = ids;
        m_attrs.push_back(std::move(e));
    }

    void AddMmap2(uint32_t pid, uint32_t tid, uint64_t addr, uint64_t len, uint64_t pgoff,
                  const std::string& filename, uint32_t prot = 5) {
        std::vector<uint8_t> p;
        PushU32(p, pid);
        PushU32(p, tid);
        PushU64(p, addr);
        PushU64(p, len);
        PushU64(p, pgoff);
        PushU32(p, 0); // maj
        PushU32(p, 0); // min
        PushU64(p, 0); // ino
        PushU64(p, 0); // ino_gen
        PushU32(p, prot);
        PushU32(p, 0); // flags
        PushCStringAligned8(p, filename);
        AppendRecord(perf_uapi::kRecMmap2, 2, p);
    }

    void AddComm(uint32_t pid, uint32_t tid, const std::string& comm) {
        std::vector<uint8_t> p;
        PushU32(p, pid);
        PushU32(p, tid);
        PushCStringAligned8(p, comm);
        AppendRecord(perf_uapi::kRecComm, 0, p);
    }

    // Emits a PERF_RECORD_SAMPLE matching sampleType (supports IDENTIFIER|IP|TID|TIME|ID|CPU|PERIOD|READ|CALLCHAIN)
    void AddSample(uint64_t sampleType, uint64_t readFormat, uint64_t eventId, uint64_t ip,
                   uint32_t pid, uint32_t tid, uint64_t timeNs, uint32_t cpu, uint64_t period,
                   const std::vector<PerfReadEntry>& readGroup, const std::vector<uint64_t>& callchain,
                   uint16_t misc = 2, uint64_t timeEnabledOverride = 0, uint64_t timeRunningOverride = 0) {
        std::vector<uint8_t> p;
        if (sampleType & perf_uapi::kSampleIdentifier) PushU64(p, eventId);
        if (sampleType & perf_uapi::kSampleIp) PushU64(p, ip);
        if (sampleType & perf_uapi::kSampleTid) { PushU32(p, pid); PushU32(p, tid); }
        if (sampleType & perf_uapi::kSampleTime) PushU64(p, timeNs);
        if (sampleType & perf_uapi::kSampleId) PushU64(p, eventId);
        if (sampleType & perf_uapi::kSampleCpu) { PushU32(p, cpu); PushU32(p, 0); }
        if (sampleType & perf_uapi::kSamplePeriod) PushU64(p, period);
        if (sampleType & perf_uapi::kSampleRead) {
            const uint64_t tEn = timeEnabledOverride ? timeEnabledOverride : (timeNs ? timeNs : 1000ULL);
            const uint64_t tRun = timeRunningOverride ? timeRunningOverride : tEn;
            if (readFormat & perf_uapi::kFormatGroup) {
                PushU64(p, static_cast<uint64_t>(readGroup.size()));
                if (readFormat & perf_uapi::kFormatTotalTimeEnabled) PushU64(p, tEn);
                if (readFormat & perf_uapi::kFormatTotalTimeRunning) PushU64(p, tRun);
                for (const auto& re : readGroup) {
                    PushU64(p, re.value);
                    if (readFormat & perf_uapi::kFormatId) PushU64(p, re.eventId);
                }
            } else if (!readGroup.empty()) {
                PushU64(p, readGroup[0].value);
                if (readFormat & perf_uapi::kFormatTotalTimeEnabled) PushU64(p, tEn);
                if (readFormat & perf_uapi::kFormatTotalTimeRunning) PushU64(p, tRun);
                if (readFormat & perf_uapi::kFormatId) PushU64(p, readGroup[0].eventId);
            }
        }
        if (sampleType & perf_uapi::kSampleCallchain) {
            PushU64(p, static_cast<uint64_t>(callchain.size()));
            for (uint64_t frame : callchain) PushU64(p, frame);
        }
        AppendRecord(perf_uapi::kRecSample, misc, p);
    }

    std::vector<uint8_t> Build() const {
        constexpr uint32_t kAttrBytes = 112;
        constexpr uint64_t kAttrFileSize = kAttrBytes + 16;

        std::vector<uint8_t> out(104, 0);
        std::memcpy(out.data(), "PERFILE2", 8);

        // Write id arrays right after header
        std::vector<std::pair<uint64_t, uint64_t>> idSecs;
        for (const auto& a : m_attrs) {
            const uint64_t off = out.size();
            for (uint64_t id : a.ids) PushU64(out, id);
            idSecs.emplace_back(off, static_cast<uint64_t>(a.ids.size() * 8));
        }

        // Write attrs section
        const uint64_t attrsOff = out.size();
        for (size_t i = 0; i < m_attrs.size(); ++i) {
            WriteAttrBytes(out, m_attrs[i], kAttrBytes);
            PushU64(out, idSecs[i].first);
            PushU64(out, idSecs[i].second);
        }
        const uint64_t attrsLen = out.size() - attrsOff;

        // Write data section
        const uint64_t dataOff = out.size();
        out.insert(out.end(), m_data.begin(), m_data.end());
        const uint64_t dataLen = m_data.size();

        // Build HEADER_EVENT_DESC feature payload (bit 12)
        std::vector<uint8_t> evDesc;
        PushU32(evDesc, static_cast<uint32_t>(m_attrs.size()));
        PushU32(evDesc, kAttrBytes);
        for (const auto& a : m_attrs) {
            WriteAttrBytes(evDesc, a, kAttrBytes);
            PushU32(evDesc, static_cast<uint32_t>(a.ids.size()));
            const uint32_t nameLen = static_cast<uint32_t>(a.name.size() + 1);
            PushU32(evDesc, nameLen);
            evDesc.insert(evDesc.end(), a.name.begin(), a.name.end());
            evDesc.push_back(0);
            for (uint64_t id : a.ids) PushU64(evDesc, id);
        }

        // Write 1 feature section descriptor (for bit 12) right after data, then the payload
        const uint64_t evDescOff = out.size() + 16;
        PushU64(out, evDescOff);
        PushU64(out, static_cast<uint64_t>(evDesc.size()));
        out.insert(out.end(), evDesc.begin(), evDesc.end());

        // Fill header fields
        PutU64(out, 8, 104);
        PutU64(out, 16, kAttrFileSize);
        PutU64(out, 24, attrsOff);
        PutU64(out, 32, attrsLen);
        PutU64(out, 40, dataOff);
        PutU64(out, 48, dataLen);
        PutU64(out, 72, 1ULL << perf_uapi::kFeatEventDesc);
        return out;
    }

private:
    struct AttrEntry {
        uint32_t type = 0;
        uint64_t config = 0;
        uint64_t samplePeriod = 0;
        uint64_t sampleType = 0;
        uint64_t readFormat = 0;
        std::string name;
        std::vector<uint64_t> ids;
    };

    static void PushU16(std::vector<uint8_t>& v, uint16_t x) {
        uint8_t b[2]; std::memcpy(b, &x, 2); v.insert(v.end(), b, b + 2);
    }
    static void PushU32(std::vector<uint8_t>& v, uint32_t x) {
        uint8_t b[4]; std::memcpy(b, &x, 4); v.insert(v.end(), b, b + 4);
    }
    static void PushU64(std::vector<uint8_t>& v, uint64_t x) {
        uint8_t b[8]; std::memcpy(b, &x, 8); v.insert(v.end(), b, b + 8);
    }
    static void PutU64(std::vector<uint8_t>& v, size_t off, uint64_t x) {
        std::memcpy(v.data() + off, &x, 8);
    }
    static void PushCStringAligned8(std::vector<uint8_t>& v, const std::string& s) {
        v.insert(v.end(), s.begin(), s.end());
        v.push_back(0);
        while (v.size() % 8 != 0) v.push_back(0);
    }
    static void WriteAttrBytes(std::vector<uint8_t>& v, const AttrEntry& a, uint32_t attrBytes) {
        const size_t base = v.size();
        v.resize(base + attrBytes, 0);
        std::memcpy(v.data() + base + 0, &a.type, 4);
        std::memcpy(v.data() + base + 4, &attrBytes, 4);
        std::memcpy(v.data() + base + 8, &a.config, 8);
        std::memcpy(v.data() + base + 16, &a.samplePeriod, 8);
        std::memcpy(v.data() + base + 24, &a.sampleType, 8);
        std::memcpy(v.data() + base + 32, &a.readFormat, 8);
    }
    void AppendRecord(uint32_t type, uint16_t misc, const std::vector<uint8_t>& payload) {
        PushU32(m_data, type);
        PushU16(m_data, misc);
        PushU16(m_data, static_cast<uint16_t>(8 + payload.size()));
        m_data.insert(m_data.end(), payload.begin(), payload.end());
    }

    std::vector<AttrEntry> m_attrs;
    std::vector<uint8_t> m_data;
};

} // namespace wdbg::prof
