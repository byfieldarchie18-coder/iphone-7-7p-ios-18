// audiofix: call audio (VoLTE, FaceTime, any VoiceProcessing IO) for the iOS 18 port on the iPhone 7.
// The port ships the iOS 15 VirtualAudio.plugin (iPhone 7 routing). iOS 18's audiomxd (MediaExperience
// vaemSetDeviceBufferDuration) sets the IO buffer with a newer VirtualAudio device property that takes a Float64
// duration; the 15 plugin does not know it and answers 'who?' (kAudioHardwareUnknownPropertyError). The hardware buffer
// then stays at 1024 frames @ 48 kHz (21.33 ms) instead of 20 ms, and avconferenced's AUIO drops every speaker buffer
// ("speaker sample buffer is too small (640). Expected=680") -> silent calls both ways.
// Fix: AudioObjectSetPropertyData is inline-hooked inside audiomxd. A Float64 set that fails with 'who?' and holds a
// plausible IO duration (2..100 ms) is retried as kAudioDevicePropertyBufferFrameSize ('fsiz', UInt32 frames =
// duration x the device's nominal sample rate), which the 15 plugin supports.
//
// Call tuning (PORT_LOG 2026-12-21). 18's libAudioDSP has no voice processing (VP) hardware row for the iPhone 7 / 7 Plus:
// their device numbers (6 d10, 7 d11, 11 d101, 12 d111) map to VP type 0 -> "Hardware unknown! default config!", VPV3
// and the Generic "gen-evil-vile-foul" tuning (no beamforming / mic EQ for these mics: quiet, swallowed speech while
// Voice Memos is fine). Hooks, all in the 18.7.12 shared cache (unslid addresses, each checked against its prologue
// first, so another build is left alone): the device -> VP type map answers the SE 2's type (7; d79, same body and mic
// layout), the VP version pick answers 5, and the tuning prefix getter answers "d10"/"d11" when it comes back empty, so
// VP loads the phone's own 15 tunings from Library/Audio/Tunings/<D101..>/VPV5/d10-<ref>-<mic>-<mode>-{ulnk,dlnk}
// (staged by run.tool from 15.8.8). Per phone: /var/mobile/audiofix_vptype (0 = leave unknown), audiofix_vpver
// (0 = don't change the version), audiofix_vpdev (diagnostic: answer for another device number), audiofix_dump
// (diagnostic: log the device number -> name / VP type table at start).
//
// /var/mobile/audiofix_off disables it. Logs to syslog as "audiofix: ...". Loaded by an LC_LOAD_WEAK_DYLIB
// /usr/lib/audiofix.dylib in /usr/libexec/audiomxd (stock binary kept as audiomxd.orig).
#include <stdint.h>
#include <stddef.h>
extern int open(const char *, int, ...);
extern int close(int);
extern void syslog(int, const char *, ...);
extern void *dlsym(void *, const char *);
extern void *mmap(void *, unsigned long, int, int, int, long long);
extern int mprotect(void *, unsigned long, int);
extern int mach_vm_protect(unsigned, uint64_t, uint64_t, int, int);
extern unsigned mach_task_self_;
extern void sys_icache_invalidate(void *, unsigned long);
extern long read(int, void *, unsigned long);
typedef const void *(*cache_range_t)(size_t *);
#define LOG(...) syslog(5, "audiofix: " __VA_ARGS__)
#define FCC(a, b, c, d) ((uint32_t)(a) << 24 | (uint32_t)(b) << 16 | (uint32_t)(c) << 8 | (uint32_t)(d))

typedef struct { uint32_t sel, scope, elem; } addr_t;
typedef int (*set_t)(uint32_t, const addr_t *, uint32_t, const void *, uint32_t, const void *);
typedef int (*get_t)(uint32_t, const addr_t *, uint32_t, const void *, uint32_t *, void *);

static int pcrel(uint32_t i) {
    return (i & 0x1f000000) == 0x10000000 || (i & 0x7c000000) == 0x14000000 || (i & 0x7e000000) == 0x34000000 ||
           (i & 0x7e000000) == 0x36000000 || (i & 0xff000010) == 0x54000000 || (i & 0x3b000000) == 0x18000000;
}
static int hook(uint32_t *t, void *repl, void **orig) {
    while ((t[0] & 0xfc000000) == 0x14000000) t += ((int32_t)(t[0] << 6)) >> 6;
    for (int k = 0; k < 4; k++) if (pcrel(t[k])) { LOG("hook: pc-relative insn %d %08x", k, t[k]); return -1; }
    uint32_t *tr = mmap(0, 0x4000, 3, 0x1002, -1, 0);
    if (tr == (void *)-1) return -2;
    for (int k = 0; k < 4; k++) tr[k] = t[k];
    tr[4] = 0x58000050; tr[5] = 0xd61f0200; *(uint64_t *)&tr[6] = (uint64_t)(t + 4);
    mprotect(tr, 0x4000, 1 | 4); sys_icache_invalidate(tr, 32);
    uint64_t pg = (uint64_t)t & ~0x3fffull, len = (((uint64_t)t + 16 + 0x3fff) & ~0x3fffull) - pg;
    int kr = mach_vm_protect(mach_task_self_, pg, len, 0, 1 | 2 | 0x10);
    if (kr) { LOG("hook: vm_protect rw %#x", kr); return -3; }
    t[0] = 0x58000050; t[1] = 0xd61f0200; *(uint64_t *)&t[2] = (uint64_t)repl;
    mach_vm_protect(mach_task_self_, pg, len, 0, 1 | 4);
    sys_icache_invalidate(t, 16);
    *orig = tr;
    return 0;
}

static void fcc(uint32_t v, char *o) {
    for (int i = 0; i < 4; i++) { char c = (char)(v >> (24 - 8 * i)); o[i] = (c >= 32 && c < 127) ? c : '.'; }
    o[4] = 0;
}

static set_t o_set;
static get_t g_get;
static int h_set(uint32_t obj, const addr_t *a, uint32_t qs, const void *q, uint32_t ds, const void *d) {
    int r = o_set(obj, a, qs, q, ds, d);
    if (r != (int)FCC('w', 'h', 'o', '?') || ds != 8 || !a || !d) return r;
    double dur = *(const double *)d;
    char s[5], sc[5]; fcc(a->sel, s); fcc(a->scope, sc);
    if (!(dur >= 0.002 && dur <= 0.1)) { LOG("obj %u set '%s'/'%s' %f -> 'who?' (left alone)", obj, s, sc, dur); return r; }
    double rate = 0; uint32_t rs = 8;
    addr_t ra = { FCC('n', 's', 'r', 't'), FCC('g', 'l', 'o', 'b'), 0 };
    int gr = g_get ? g_get(obj, &ra, 0, 0, &rs, &rate) : -1;
    if (gr || !(rate >= 8000 && rate <= 192000)) { LOG("obj %u '%s' %f: no sample rate (%d)", obj, s, dur, gr); return r; }
    uint32_t frames = (uint32_t)(dur * rate + 0.5);
    addr_t fa = { FCC('f', 's', 'i', 'z'), FCC('g', 'l', 'o', 'b'), 0 };
    int fr = o_set(obj, &fa, 0, 0, 4, &frames);
    LOG("obj %u set '%s'/'%s' %.4f s -> 'who?'; retried as 'fsiz' %u frames @ %.0f Hz -> %d", obj, s, sc, dur, frames, rate, fr);
    return fr ? r : 0;
}

// Voice processing hardware (diagnostic, 18.7.12 22H?? cache only): libAudioDSP maps a device number to its VP hardware
// type (switch at unslid 0x1b7df9ac8; out of range -> "Hardware unknown! default config!"). Log what it is asked, and with
// /var/mobile/audiofix_vpdev holding a decimal number, answer for that device number instead.
#define VPHW_UNSLID 0x1b7df9ac8ull
static const uint32_t vphw_pro[4] = { 0xd10143ff, 0xa90257f6, 0xa9034ff4, 0xa9047bfd };
static int (*o_vphw)(int);
static int vpdev = -1;
static uint64_t cache_start;
static volatile int vphw_forced;
static int vpver = 5;    // VP version for them: 5, the version of their iOS 15 tunings (D101/VPV5/d10-*)
static int vptype = 7;   // for the iPhone 7 boards (d10/d11/d101/d111): the SE 2's (d79) VP hardware type
static int h_vphw(int dev) {
    int use = vpdev >= 0 ? vpdev : dev;
    int r = o_vphw(use);
    int forced = 0;
    if (!r && vptype > 0 && (dev == 6 || dev == 7 || dev == 11 || dev == 12)) { r = vptype; forced = 1; }
    vphw_forced = forced;
    uint64_t ra = (uint64_t)__builtin_return_address(0) - cache_start + 0x180000000ull;
    LOG("VP hardware: device number %d -> used %d -> VP type %d%s (caller %#llx)", dev, use, r, forced ? " (forced)" : "", (unsigned long long)ra);
    return r;
}
// Tuning path (diagnostic + fix): libAudioDSP builds <Tunings>/<folder>/VPV<n>/<prefix>-<ref>-<mic>-<mode>-{ulnk,dlnk}
// from three getters (out std::string, VP object). For the iPhone 7 boards 18 has no prefix (device number has no name
// row), so the prefix comes back empty: answer "d10" (D10/D101) or "d11" (D11/D111), the names of the 15 tunings.
static void str_get(const void *s, const char **p, unsigned long *n) {
    const uint8_t *b = s;
    if (b[23] & 0x80) { *p = *(const char *const *)s; *n = *(const unsigned long *)(b + 8); }
    else { *p = (const char *)b; *n = b[23]; }
}
static void str_set_short(void *s, const char *v) {
    uint8_t *b = s; int n = 0; while (v[n] && n < 22) { b[n] = (uint8_t)v[n]; n++; }
    b[n] = 0; b[23] = (uint8_t)n;
}
typedef void (*sget_t)(void *, void *);
static sget_t o_folder, o_version, o_prefix;
static void logstr(const char *what, void *out, void *obj) {
    const char *p; unsigned long n; str_get(out, &p, &n);
    LOG("VP tuning %s: \"%.*s\" (device number %d)", what, (int)(n > 60 ? 60 : n), p, *(int *)((uint8_t *)obj + 0x44));
}
static void h_folder(void *out, void *obj) { o_folder(out, obj); logstr("folder", out, obj); }
static void h_version(void *out, void *obj) { o_version(out, obj); logstr("version", out, obj); }
static void h_prefix(void *out, void *obj) {
    o_prefix(out, obj);
    const char *p; unsigned long n; str_get(out, &p, &n);
    int dev = *(int *)((uint8_t *)obj + 0x44);
    if (!n && !(((uint8_t *)out)[23] & 0x80) && vptype > 0) {
        if (dev == 6 || dev == 11) str_set_short(out, "d10");
        else if (dev == 7 || dev == 12) str_set_short(out, "d11");
    }
    logstr("prefix", out, obj);
}
static int hook_checked(uint64_t unslid, const uint32_t *pro, void *repl, void **orig, const char *what) {
    uint32_t *f = (uint32_t *)(unslid - 0x180000000ull + cache_start);
    for (int k = 0; k < 4; k++) if (f[k] != pro[k]) { LOG("%s: prologue mismatch", what); return -9; }
    return hook(f, repl, orig);
}
// VP version (unslid 0x1b7c76998, the function that also asks the hardware type): with the forced type it would pick
// the SE 2's version (8), which has no tunings for these boards. Answer vpver instead (the vp_force_version default
// still wins: it bypasses this function). /var/mobile/audiofix_vpver: another version, 0 = don't change.
typedef int (*vsel_t)(void *, int, void *, int, void *);
static vsel_t o_vsel;
static int h_vsel(void *a, int b, void *c, int d, void *e) {
    vphw_forced = 0;
    int v = o_vsel(a, b, c, d, e);
    if (vphw_forced && vpver > 0 && v != vpver) { LOG("VP version %d -> %d (iPhone 7 tunings)", v, vpver); v = vpver; }
    return v;
}
static const uint32_t pro_vsel[4] = { 0xd102c3ff, 0xa9056ffc, 0xa90667fa, 0xa9075ff8 };
static const uint32_t pro_getter[4] = { 0xd2800009, 0x52800008, 0xf944902a, 0xb940014a };
static const uint32_t pro_version[4] = { 0xd10103ff, 0xa9024ff4, 0xa9037bfd, 0x9100c3fd };

static void hook_vphw(void) {
    size_t len = 0;
    cache_range_t cr = (cache_range_t)dlsym((void *)-2, "_dyld_get_shared_cache_range");
    const uint8_t *start = cr ? cr(&len) : 0;
    if (!start) { LOG("VP hardware: no shared cache range"); return; }
    cache_start = (uint64_t)start;
    uint32_t *f = (uint32_t *)(VPHW_UNSLID - 0x180000000ull + (uint64_t)start);
    for (int k = 0; k < 4; k++) if (f[k] != vphw_pro[k]) { LOG("VP hardware: prologue mismatch at %p (other build?)", f); return; }
    int fd = open("/var/mobile/audiofix_vpdev", 0);
    if (fd >= 0) {
        char t[8] = {0}; read(fd, t, sizeof t - 1); close(fd);
        int v = 0, n = 0; for (int k = 0; t[k] >= '0' && t[k] <= '9'; k++) { v = v * 10 + (t[k] - '0'); n++; }
        if (n) vpdev = v;
    }
    int dfd = open("/var/mobile/audiofix_dump", 0);
    if (dfd >= 0) {   // diagnostic: libAudioDSP's device number -> name table (unslid 0x1b803db40, returns a CFString)
        close(dfd);
        const void *(*name)(int) = (const void *(*)(int))(0x1b803db40ull - 0x180000000ull + (uint64_t)start);
        int (*gs)(const void *, char *, long, unsigned) = dlsym((void *)-2, "CFStringGetCString");
        unsigned long (*tid)(const void *) = dlsym((void *)-2, "CFGetTypeID");
        unsigned long (*stid)(void) = dlsym((void *)-2, "CFStringGetTypeID");
        void (*rel)(const void *) = dlsym((void *)-2, "CFRelease");
        for (int n = 1; n <= 200; n++) {
            const void *c = name(n); char t[64] = {0};
            if (!c) continue;
            if (tid(c) == stid() && gs(c, t, sizeof t, 0x08000100)) LOG("devname %d %s -> VP type %d", n, t, ((int (*)(int))(void *)f)(n));
            rel(c);
        }
    }
    fd = open("/var/mobile/audiofix_vptype", 0);   // a decimal VP type for the iPhone 7 boards; 0 = leave unknown
    if (fd >= 0) {
        char t[8] = {0}; read(fd, t, sizeof t - 1); close(fd);
        int v = 0, n = 0; for (int k = 0; t[k] >= '0' && t[k] <= '9'; k++) { v = v * 10 + (t[k] - '0'); n++; }
        if (n) vptype = v;
    }
    fd = open("/var/mobile/audiofix_vpver", 0);
    if (fd >= 0) {
        char t[8] = {0}; read(fd, t, sizeof t - 1); close(fd);
        int v = 0, n = 0; for (int k = 0; t[k] >= '0' && t[k] <= '9'; k++) { v = v * 10 + (t[k] - '0'); n++; }
        if (n) vpver = v;
    }
    LOG("VP version hook %d (iPhone 7 version %d)", hook_checked(0x1b7c76998ull, pro_vsel, (void *)h_vsel, (void **)&o_vsel, "version select"), vpver);
    int hr = hook(f, (void *)h_vphw, (void **)&o_vphw);
    LOG("VP tuning hooks: folder %d version %d prefix %d",
        hook_checked(0x1b7e450c8ull, pro_getter, (void *)h_folder, (void **)&o_folder, "folder"),
        hook_checked(0x1b7e451e8ull, pro_version, (void *)h_version, (void **)&o_version, "version"),
        hook_checked(0x1b7e45280ull, pro_getter, (void *)h_prefix, (void **)&o_prefix, "prefix"));
    LOG("VP hardware hook %d (override %d, iPhone 7 type %d) cache %p len %#lx fn %p now %08x; SetPropertyData unslid %#llx", hr, vpdev, vptype,
        start, (unsigned long)len, f, f[0], (unsigned long long)((uint64_t)dlsym((void *)-2, "AudioObjectSetPropertyData") - (uint64_t)start + 0x180000000ull));
}

__attribute__((constructor)) static void init(void) {
    int fd = open("/var/mobile/audiofix_off", 0);
    if (fd >= 0) { close(fd); LOG("disabled by /var/mobile/audiofix_off"); return; }
    uint32_t *f = dlsym((void *)-2, "AudioObjectSetPropertyData");
    g_get = dlsym((void *)-2, "AudioObjectGetPropertyData");
    if (!f || !g_get) { LOG("CoreAudio symbols not found (%p %p)", f, g_get); return; }
    int r = hook(f, (void *)h_set, (void **)&o_set);
    LOG("AudioObjectSetPropertyData hook %d", r);
    hook_vphw();
}
