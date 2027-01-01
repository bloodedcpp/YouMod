# DPI Lab: implementation and device verification

Snapshot: 2027-01-02. Target: YouTube 21.51.1, plain arm64. The device/iOS
combination supplied for testing is iPhone 11 / iOS 27.3.1. No IPA was built,
signed, changed or installed during this work. This document describes a tested
host implementation, not demonstrated carrier bypass or measured video speed.

## Build and integration

`Makefile` uses `$(wildcard Files/*.x)`. It was left unchanged. New production
components are headers included by `A13TLSSplitter.x`; no separately compiled
`.c` file, framework addition, private crypto symbol or global fishhook is used.
Network.framework was already linked. CommonCrypto uses public CCHmac/CCCrypt.

All transport preferences are launch snapshots and require a full app restart.
Preset 0 is the default even when old ClientHello Split preferences remain.
Off plus Network Diagnostics OFF creates no listener/thread/path monitor,
installs no socket bindings and installs neither HAM getters nor the nine
completion observers. There is therefore no ordinary-write Mach copy or socket
query from DPI Lab in that configuration. Loading the dylib, constructor checks,
registered defaults and compiled static storage still exist: literal zero
process overhead is not claimed.

Disable Envoy QUIC is independent. Its two existing ABI-checked getters are
installed before any Lab transport starts. It remains effective in Preset 0
when enabled. Network Diagnostics alone enables HAM baseline observations
without starting a proxy or binding socket functions.

Presets 1/2/3/4 implement the requested Rostelecom/MegaFon/Extreme/Split-only
combinations. Preset 5 arms only QUIC decoys. Presets 6/7 retain the direct
legacy TCP+NODELAY and two-record paths. Custom configures the loopback pipeline
and can also arm UDP decoys. The old Combined implementation remains intact for
regression coverage, although the new menu exposes the two requested legacy
comparison choices. Legacy allowlisting/accounting is deliberately unchanged;
the new API/other-domain matrix is a loopback policy and the UI says so.

## TCP engine

The main executable's connect/getpeername/close imports are rebound. The
dylib's own imports, FFmpegKit and libavformat imports are untouched. A dedicated
pthread runs nonblocking kqueue I/O with readiness and deadline-based pauses;
there is no sleep on Envoy/UI threads for TCP processing.

IPv4/IPv6 listeners are independent. Failure to bind one family bypasses that
family. At most 64 sessions/reservations exist. Own descriptors have a locked
token registry. Source family/local-port tuples identify redirected sockets:
the reservation precedes connect, and getpeername translates only a real peer
matching a live loopback listener. This handles dup/F_DUPFD aliases without
guessing the variadic fcntl ABI. close/close$NOCANCEL keep their exact syscall
behavior. An accepted map lives until actual connection EOF/cleanup; an
unaccepted reservation expires after five seconds. A stale tuple cannot be
overwritten by a reused ephemeral port.

All proxy/client sockets receive SO_NOSIGPIPE. Non-wildcard source bindings,
explicit physical-interface bindings and IPv4-mapped IPv6 destinations bypass
redirection. Those cases must not silently acquire different routing or the
wrong TTL family. Other untransferred socket options, local-address metadata,
traffic class and upstream connection timing are limitations of this proxy.

The upstream handshake timeout is 10 seconds; initial ClientHello buffering is
limited to 128 KiB and three seconds; partial/non-TLS/oversized/unhandled input
then becomes unchanged relay. Idle cleanup is 60 seconds. After the first
ClientHello, no subsequent TLS parsing, split scheduling or TTL manipulation
occurs. Relay buffers are normally 32 KiB each and provide backpressure. Up to
about 20 MiB of temporary first-flight buffers can exist at the full 64-session
limit; normal relay storage is approximately 4 MiB plus state/allocator overhead.

The new parser reassembles plaintext records, validates vector/extension
lengths and accepts unknown extensions. It supports large key-share payloads
without interpreting their cryptography. Unknown extension type alone is not
a bypass reason. Missing SNI bypasses by default; optional generic splitting
cannot attribute the encrypted hostname. With ECH and a visible outer SNI, only
that outer hostname is available and the normal allowlist still applies.

googlevideo.com is the media policy. youtube.com/ytimg.com/youtu.be/ggpht.com
require suffix-label boundaries and support Same/Light/Bypass. The exact
youtubei.googleapis.com hostname is OFF by default; other googleapis hosts and
subdomains of that exact API hostname are excluded. Light disables TTL and
pauses. Neither SNI case nor any other handshake byte is changed.

All requested TLS record and TCP split modes operate on the same prepared wire
buffer. Rejoining record payloads preserves the original handshake bytes;
record headers use the original legacy version. Inconsistent versions across
source fragments bypass. Reframing preserves any coalesced payload/tail, with
subsequent input relayed unchanged. HRR's later ClientHello takes the pure relay
path, so the engine does not apply a second first-flight strategy.

TTL disorder starts only after upstream TCP establishment. It saves the actual
TTL/hops, including IPv6 -1 (kernel default) or 0, applies the selected low TTL
to the head, waits on the worker deadline, restores and reads back the original
value, then sends the tail. TCP get failure uses the requested fallback 64 and
counts it explicitly; that fallback cannot preserve an unknown original value.
Every destruction/half-close/error path also attempts restoration. Failure to
restore/verify closes upstream. Tail splitting adds asynchronous write
boundaries; neither TCP segment boundaries nor three duplicate ACKs are promised.

The optional rotator applies only to recognized media hosts. It starts from a
split-only profile, rotates after two failures and learns only after more than
64 KiB received within 30 seconds. Wi-Fi and cellular slots are separate and
tagged with path generation. Path changes reset failure streaks and reject
stale in-flight feedback, while preserving the last successful preset per
interface kind. Reset explicitly clears both learned successes and failures.
Encrypted TLS alerts cannot be identified by inspecting encrypted application
records; the ring recognizes a visible initial alert, while HAM diagnostics
retain the actual task's NSError independently.

## QUIC engine

Only image 0 sendto/sendmsg imports are bound when enabled. SOCK_DGRAM and
destination port 443 are required; DNS, STUN and stream sockets forward unchanged.
The engine recognizes first QUIC v1/v2 Initial headers, CIDs, token/length
varints and packet bounds. Capture is bounded to 4096 bytes and 64 iovecs; larger
or unsupported calls forward unchanged. O_NONBLOCK is required for experiments.
Unknown/malformed ancillary data bypasses the decoy; recognized interface
selection is retained. Calls through other images remain outside this scope.

RFC mode derives public Initial keys, creates an independent TLS 1.3
ClientHello in CRYPTO, pads to 1200 bytes, applies AES-128-GCM and header
protection, and uses the real DCID. It supports all four requested decoy SNI
choices. Dummy mode emits a header-shaped random comparison packet and is not
claimed to authenticate.

The supplied v1 salt had a typo. The official RFC 9001 salt used by the code is
`38762cf7f55934b34d179ae6a4c80cadccbb7f0a`, not the supplied `...9af6...`.
v2 uses `0dede3def700a6db819381be6e269dcbf9bd2ed9` and quicv2 labels.
Full official Appendix A keys, ciphertext and HP vectors are checked for both
RFCs; merely encrypting and decrypting with the same implementation is not the
sole validation. Host tests substitute established SHA/AES providers, while
the actual public CommonCrypto declarations are checked by arm64 syntax tests.

A bounded 32-socket/four-DCID cache uses disabled kqueue knotes for fd lifetime.
A private dup pins the socket for decoys and TTL restoration. Hooked UDP443
writes are serialized while TTL is low. Original TTL read failure skips the
decoy rather than replacing an unknown caller setting. Restore is verified;
failure shuts down that pinned socket description. The real syscall still
runs with the caller's original arguments and returns its actual result/errno.
Other-image writes/aliases cannot be serialized by image-0-only rebinding.

The optional synchronous delay is confined to a new Initial/DCID and its
requested sleep is at most 10 ms. Lock contention and packet generation add
time beyond that sleep; the UI states this. A low TTL is not proof that a
packet expired before reaching a nearby endpoint. Settings remain experimental.

## Binary audit and published XNU contracts

Read-only source binary: executable from
`YouMod_21.51.1_v2027.1.1-4_downloader_A13.ipa`, SHA256
`cd4e51de2f9080406489ba61b9780a7a6429495647dcb2d21e7e7cfe2bd1e300`.
It is plain arm64 with chained fixups. Existing QUIC getter addresses are
0x104ff317c and 0x1011875e4; both names and ABI guards remain in the source.

Imports confirmed: connect, getpeername, getsockname, dup, fcntl,
close$NOCANCEL, send/sendto/sendmsg/write/writev/setsockopt/socket. No connectx,
close or dup2 import was found; optional close binding is harmlessly absent.
sendto GOT=0x10c57b570, sendmsg GOT=0x10c57b568.

Eight direct sendto stub callers:
0x100fc5c14, 0x104002278, 0x10402534c, 0x10404a29c,
0x104498c4c, 0x104499c9c, 0x1050d3668, 0x1072ea0ec.
Three sendmsg callers: 0x1040255bc, 0x10595901c, 0x10805cc4c.
Context strings identify MDX M-SEARCH at 0x100fc5c14 and Chromecast
GCKNUDPSocket sendPacket/sendScatteredPacket at 0x10402534c/0x1040255bc.
These are positive evidence for available socket entry points, not proof that
Envoy QUIC uses them. Indirect calls and system-framework routes are not ruled
out by this scan. Zero UDP443 counters are explicitly labeled in diagnostics.

Published XNU main-source inspection on 2027-01-02 establishes these contracts,
not the exact kernel build/entitlement behavior of the supplied device:

- ip_output.c IP_TTL stores the socket PCB value without a raw-socket
  privilege check in that option branch; tcp_output.c constructs IPv4 TTL from
  inp_ip_ttl and IPv6 hop limit through in6_selecthlim.
- ip6_output.c IPV6_UNICAST_HOPS accepts -1..255 and returns in6p_hops. -1
  means kernel default, so restoring a guessed 64 after a successful -1 read
  would be wrong. The implementation preserves the actual value.
- uipc_socket.c SO_NOSIGPIPE toggles SOF_NOSIGPIPE; it prevents SIGPIPE rather
  than hiding the send error. SO_ERROR reads and clears so_error.
- connect.2/uipc_syscalls.c document EINPROGRESS for incomplete nonblocking
  connect. Readiness alone is insufficient; upstream SO_ERROR and getpeername
  are checked. The app's redirected socket still reports the LOCAL connect,
  not a synchronized upstream connect; getpeername translation cannot change
  that SO_ERROR timing contract.
- tcp_usrreq.c TCP_NODELAY selects TF_NODELAY. It is not a promise that every
  send is one on-wire segment. Offload, scheduling, retransmission and ACK
  behavior require packet-level device measurements.

Primary sources (ordinary source references, not build dependencies):

```text
https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/ip_output.c
https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/tcp_output.c
https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/tcp_usrreq.c
https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet6/ip6_output.c
https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/uipc_socket.c
https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/uipc_syscalls.c
https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/connect.2
https://www.rfc-editor.org/rfc/rfc9001.txt
https://www.rfc-editor.org/rfc/rfc9369.txt
```

## Host validation

All commands were run with strict host Clang warnings. Full unit results are
kept outside the repository in the validation artifact directory.

| Suite | Result |
| --- | --- |
| Legacy parser / record plan | 45,211 / 61,292 PASS |
| Legacy TCP / Record+Combined contracts | 11,440 / 6,857,543 PASS |
| HAM metrics | 873 PASS + 2,000,000 concurrent samples |
| Getter ABI / fd guard | 471 / 46 PASS |
| Main-image rebinder | 5 groups PASS + real IPA GOT audit |
| Lab TLS/config | 649,716 PASS |
| Actual loopback functions with socket/kqueue mocks | 244 PASS |
| Preferences / actual transport installation | 100 / 11,606 PASS + launch integration guards |
| RFC 9001/9369 crypto/decoys | 3,289 PASS |
| Actual UDP wrappers with platform mocks | 1,912 PASS |

Real Logos is run with generator=MobileSubstrate and warnings=error for all
63 .x files. Generated arm64 Objective-C is syntax-checked with real Darwin,
libobjc and Apple CommonCrypto headers plus small Foundation/Network test
declarations. This is not a full iOS SDK compile/link. Brackets, LF, Python
syntax, duplicate Lab external definitions and git diff --check are checked.
Protected file and existing IPA hashes are compared to the pre-change snapshot.

Portable runners live under tools/test_dpi_lab*. Example host commands:

```powershell
python -B tools/test_dpi_lab_tls.py
python -B tools/test_dpi_lab_preferences.py
python -B tools/test_dpi_lab_loopback.py
python -B tools/test_dpi_lab_quic.py
# Supply local Logos/Darwin tool roots and the before-change hash manifest:
python -B tools/test_dpi_lab_integration.py --logos-root <package> --darwin-include <headers> --baseline <baseline.json>
```

## Device checklist

1. Build/link with the real iOS SDK before signing. Install the resulting test
   build through the existing workflow; this work does not publish or push it.
2. Off, diagnostics OFF, Disable Envoy QUIC OFF: fully restart. Open diagnostics on demand:
   transport/UDP/HAM/completion hooks should say Off; listeners unavailable,
   active/processed/call counters zero. Check login, feed and FFmpeg download.
3. Off, diagnostics ON: restart. HAM counters/errors should sample, sockets
   and listeners remain Off. Save Copy diagnostics after a fixed playback test.
4. Enable Disable Envoy QUIC independently and restart. Record both getter
   statuses/calls. Zero calls means the hooked getter has not been observed;
   do not infer that QUIC was actually disabled from hook installation alone.
5. On each network separately, test Legacy TCP then Legacy TLS Record. Restart
   each time. Use the same video/quality and save SNI/first-send/NSError results.
6. Test Preset 4 before TTL modes. Verify listener status, nonzero proxied/CH
   counters, googlevideo.com suffix offsets, HAM received bytes and no growth
   of active sessions after playback stops. Zero processed with bypass growth
   can mean caller interface bindings or another networking image.
7. Test Preset 1 on Wi-Fi and 2 on LTE, then 3 only for comparison. Keep API
   OFF, Other domains Light, rotator OFF. Each TTL attempt should have a
   successful restoration or an explicitly closed failed connection. Observe
   errno/counters, not just whether the first video seconds appeared.
8. For each candidate, play at fixed 720p and 1080p for at least ten minutes,
   seek forward/back, open three different videos, pause/resume, background/
   foreground and switch Wi-Fi/LTE. Measure stalls and throughput. The >64KiB
   learning threshold is not a substitute for these playback checks.
9. In Custom, isolate record modes first with TCP split/disorder OFF, then
   split modes with records/disorder OFF, then add pauses/disorder/tail split.
   Test IPv4 and actual IPv6; listener success alone does not prove IPv6 use.
   Test exact API ON separately and return OFF if login/feed regresses.
10. Enable rotator last: trigger two failures, observe preset transition, then
    >64KiB reception and path generation. Reset while active; only new choices
    should change. Confirm sessions drain/expire rather than accumulating.
11. QUIC test: Disable Envoy QUIC OFF, Preset 5, restart. Save UDP443/Initial/
    decoy/set/restore counters. If all are zero, stop attributing behavior to
    the decoy: Envoy may use a framework/different syscall or QUIC may be off.
    Compare RFC and Dummy only in Custom with equivalent settings; use UDP
    pause 0 first. DNS/STUN and FFmpeg must still function.
12. Where router-side packet capture is available, verify actual TLS records,
    segment spacing, low TTL/hops at egress, restored TTL on the tail and on
    retransmissions, and actual duplicate ACK/RTO behavior. Without this, the
    XNU/radio/QUIC routing claims remain unverified. A restore getsockopt proves
    the current socket option, not how an earlier queued packet was emitted.
13. Return to Off plus diagnostics OFF, restart and repeat baseline checks.
    Test network loss/RST, airplane mode and repeated playback close/open for
    SIGPIPE/crashes, fd leaks, stale destinations and battery/CPU regressions.

## Files to stage

This stage changes Files/A13TLSSplitter.x, Files/Settings.x,
tools/test_a13_tls_runtime_status.py and tools/test_a13_main_rebinder.py (the
real IPA audit now also requires connect/getpeername/close$NOCANCEL GOT slots).
The earlier diagnostics changes still
present in the working tree also require Files/Headers/YMA13TLSTaskMetrics.h,
tools/test_a13_tls_splitter.py, tools/test_a13_tls_record_splitter.py and
tools/test_a13_tls_task_metrics.c if they have not already been staged.

New production files:

- Files/Headers/YMDPILabConfig.h
- Files/Headers/YMDPILabTLS.h
- Files/Headers/YMDPILabPreferences.h
- Files/Headers/YMDPILabLoopback.h
- Files/Headers/YMDPILabQUICCrypto.h
- Files/Headers/YMDPILabQUIC.h

New test/report files:

- tools/test_dpi_lab_tls.c
- tools/test_dpi_lab_tls.py
- tools/test_dpi_lab_preferences.py
- tools/test_dpi_lab_loopback.py
- tools/test_dpi_lab_quic.py
- tools/test_dpi_lab_quic_runtime.c
- tools/test_dpi_lab_quic_vectors.json
- tools/test_dpi_lab_integration.py
- DPI_LAB.md

The vector fixture matches the repository's existing *.json ignore rule:
include `git add -f tools/test_dpi_lab_quic_vectors.json` when staging. It is
required by the QUIC tests. No git add/commit/push was performed here.
Other dirty files, the preexisting modified ipa.yml and unrelated untracked
notes belong to separate work and must not be swept into this patch.

Protected: A13DeadlockFix.x, A13NotificationsOff.x, A13AdaptivePolicy.x,
A13StartupTasksTrim.x, YMFFmpeg.x, PlayerResolver.x, .github/workflows/ipa.yml,
Makefile and all five preexisting .ipa files are checked unchanged relative
to the start of this task, including the already-dirty workflow.
