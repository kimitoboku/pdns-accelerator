# Blog workload benchmark

Generated: 2026-12-20T05:50:13Z

Local one-host comparison of PowerDNS 5.0.10 gmysql, the C++ MySQL
handler over UDS, and the in-memory auth-server backend. PowerDNS
packet/query/negative caches are off; DNSSEC is off; each target is
closed-loop dnsperf for 5s, median of 5
repetitions on one zone. Server side (including MySQL) is pinned to
CPUs 5-9; the loader uses CPUs 0-4,10-19.

These are fixture-local measurements, not a production capacity claim.

## Target configuration

| Target | Loader (threads/clients/outstanding) | Notes |
|---|---|---|
| powerdns | 8/16/512 | gmysql, caches off, 8x receiver/distributor |
| handler | 4/8/128 | C++ plugin, 32 RPC connections |
| memory | 4/8/128 | `--zone-dir`, MemoryStorage |

## Results

### 1. NXDOMAIN ratio

QPS (median):

| Condition | powerdns | handler | memory |
|---|---:|---:|---:|
| 0% NXDOMAIN | 21,982 | 115,542 | 606,387 |
| 25% NXDOMAIN | 20,506 | 113,770 | 568,942 |
| 50% NXDOMAIN | 19,141 | 111,957 | 533,935 |
| 75% NXDOMAIN | 18,129 | 110,473 | 502,918 |
| 100% NXDOMAIN | 17,165 | 109,521 | 477,388 |

p99 latency (median ms):

| Condition | powerdns | handler | memory |
|---|---:|---:|---:|
| 0% NXDOMAIN | 119.8 | 6.6 | 0.2 |
| 25% NXDOMAIN | 157.7 | 7.1 | 0.3 |
| 50% NXDOMAIN | 157.7 | 7.0 | 0.3 |
| 75% NXDOMAIN | 145.4 | 7.4 | 0.3 |
| 100% NXDOMAIN | 149.5 | 7.5 | 0.4 |

### 2. Kaminsky-style random subdomains

100% unique NXDOMAIN queries with 8-character random labels at each
label depth. QPS (median) and p99 in milliseconds:

| Condition | powerdns | handler | memory |
|---|---:|---:|---:|
| label depth 1 | 17,351 (153.6 ms) | 109,908 (7.1 ms) | 556,883 (0.3 ms) |
| label depth 4 | 5,714 (380.9 ms) | 83,181 (10.4 ms) | 413,791 (0.5 ms) |
| label depth 8 | 3,013 (548.9 ms) | 60,768 (11.9 ms) | 278,396 (0.8 ms) |

### 3. REFUSED and mixed RCODE workloads

QPS (median), with the observed RCODE distribution collected across
repetitions:

| Condition | Target | QPS | p99 ms | Observed RCODE ratios |
|---|---|---:|---:|---|
| 100% REFUSED | powerdns | 812,246 | 1.55 | REFUSED 100.00% |
| 100% REFUSED | handler | 185,081 | 2.46 | REFUSED 100.00% |
| 100% REFUSED | memory | 572,076 | 0.32 | REFUSED 100.00% |
| 50% NXDOMAIN / 50% REFUSED | powerdns | 33,380 | 84.99 | NXDOMAIN 50.00%, REFUSED 50.00% |
| 50% NXDOMAIN / 50% REFUSED | handler | 130,011 | 4.29 | NXDOMAIN 50.00%, REFUSED 50.00% |
| 50% NXDOMAIN / 50% REFUSED | memory | 587,469 | 0.26 | NXDOMAIN 50.00%, REFUSED 50.00% |
| 25% NOERROR / 25% NXDOMAIN / 50% REFUSED | powerdns | 36,838 | 87.04 | NOERROR 25.00%, NXDOMAIN 25.00%, REFUSED 50.00% |
| 25% NOERROR / 25% NXDOMAIN / 50% REFUSED | handler | 131,660 | 4.16 | NOERROR 25.00%, NXDOMAIN 25.00%, REFUSED 50.00% |
| 25% NOERROR / 25% NXDOMAIN / 50% REFUSED | memory | 622,194 | 0.25 | NOERROR 25.00%, NXDOMAIN 25.00%, REFUSED 50.00% |

### 4. Large TXT responses over TCP

| Size | Target | QPS | p50 ms | p99 ms | Avg response bytes | Response MiB/s |
|---:|---|---:|---:|---:|---:|---:|
| 256 B TXT | powerdns | 1,782 | 247.81 | 892.93 | 317 | 0.5 |
| 256 B TXT | handler | 82,206 | 1.49 | 2.98 | 346 | 27.1 |
| 256 B TXT | memory | 574,635 | 0.14 | 0.78 | 346 | 189.6 |
| 1024 B TXT | powerdns | 1,731 | 243.71 | 876.54 | 1,089 | 1.8 |
| 1024 B TXT | handler | 74,275 | 1.65 | 3.29 | 1,119 | 79.3 |
| 1024 B TXT | memory | 535,915 | 0.15 | 0.84 | 1,119 | 571.9 |
| 4096 B TXT | powerdns | 1,267 | 331.78 | 1163.26 | 4,173 | 5.0 |
| 4096 B TXT | handler | 55,862 | 2.21 | 4.29 | 4,203 | 223.9 |
| 4096 B TXT | memory | 481,198 | 0.17 | 0.98 | 4,203 | 1,928.8 |
| 16384 B TXT | powerdns | 578 | 827.39 | 1687.55 | 16,510 | 9.1 |
| 16384 B TXT | handler | 29,185 | 4.29 | 8.57 | 16,541 | 460.4 |
| 16384 B TXT | memory | 393,789 | 0.22 | 1.14 | 16,541 | 6,211.9 |

## Validity

- 225 measured runs, 254,853,544 completed queries, 414 lost, 0 SERVFAIL.
- Accepted thresholds per run: lost ratio <= 0.1%, SERVFAIL ratio <= 0.1%, expected RCODE ratios within 1%.
- Validation failures: 0.
- Raw per-run JSON is in `raw.jsonl`; full dnsperf output is in `raw/`.
- The large TXT workload uses TCP so responses are not UDP-truncated.
- The Kaminsky-style workload emulates unique random-subdomain
  NXDOMAIN queries; it does not spoof transaction IDs or source ports.

## Environment

```
Architecture:                            aarch64
CPU op-mode(s):                          64-bit
Byte Order:                              Little Endian
CPU(s):                                  20
On-line CPU(s) list:                     0-19
Vendor ID:                               ARM
Model name:                              Cortex-X925
Model:                                   1
Thread(s) per core:                      1
Core(s) per socket:                      10
Socket(s):                               1
Stepping:                                r0p1
Frequency boost:                         disabled
CPU(s) scaling MHz:                      100%
CPU max MHz:                             3900.0000
CPU min MHz:                             1378.0000
BogoMIPS:                                2000.00
Flags:                                   fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm dit uscat ilrcpc flagm sb paca pacg dcpodp sve2 sveaes svepmull svebitperm svesha3 svesm4 flagm2 frint svei8mm svebf16 i8mm bf16 dgh bti ecv afp wfxt
Model name:                              Cortex-A725
Model:                                   1
Thread(s) per core:                      1
Core(s) per socket:                      10
Socket(s):                               1
Stepping:                                r0p1
CPU(s) scaling MHz:                      100%
CPU max MHz:                             2808.0000
CPU min MHz:                             338.0000
BogoMIPS:                                2000.00
Flags:                                   fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm dit uscat ilrcpc flagm sb paca pacg dcpodp sve2 sveaes svepmull svebitperm svesha3 svesm4 flagm2 frint svei8mm svebf16 i8mm bf16 dgh bti ecv afp wfxt
L1d cache:                               1.3 MiB (20 instances)
L1i cache:                               1.3 MiB (20 instances)
L2 cache:                                25 MiB (20 instances)
L3 cache:                                24 MiB (2 instances)
NUMA node(s):                            1
NUMA node0 CPU(s):                       0-19
Vulnerability Gather data sampling:      Not affected
Vulnerability Ghostwrite:                Not affected
Vulnerability Indirect target selection: Not affected
Vulnerability Itlb multihit:             Not affected
Vulnerability L1tf:                      Not affected
Vulnerability Mds:                       Not affected
Vulnerability Meltdown:                  Not affected
Vulnerability Mmio stale data:           Not affected
Vulnerability Old microcode:             Not affected
Vulnerability Reg file data sampling:    Not affected
Vulnerability Retbleed:                  Not affected
Vulnerability Spec rstack overflow:      Not affected
Vulnerability Spec store bypass:         Mitigation; Speculative Store Bypass disabled via prctl
Vulnerability Spectre v1:                Mitigation; __user pointer sanitization
Vulnerability Spectre v2:                Mitigation; CSV2, BHB
Vulnerability Srbds:                     Not affected
Vulnerability Tsa:                       Not affected
Vulnerability Tsx async abort:           Not affected
Vulnerability Vmscape:                   Not affected
total        used        free      shared  buff/cache   available
Mem:           121Gi       6.2Gi       107Gi       2.3Mi       9.0Gi       115Gi
Swap:           15Gi          0B        15Gi
Linux sparkunn 7.0.0-1027-nvidia #28~24.04.1-Ubuntu SMP PREEMPT_DYNAMIC Thu Dec  3 01:49:45 UTC 2 aarch64 aarch64 aarch64 GNU/Linux
Client: Docker Engine - Community
 Version:           29.6.2
 API version:       1.55
 Go version:        go1.26.5
 Git commit:        dfc4efb
 Built:             Thu Jul 16 16:13:09 2026
 OS/Arch:           linux/arm64
 Context:           default

Server: Docker Engine - Community
 Engine:
  Version:          29.6.2
  API version:      1.55 (minimum version 1.40)
  Go version:       go1.26.5
  Git commit:       3d80467
  Built:            Thu Jul 16 16:13:09 2026
  OS/Arch:          linux/arm64
  Experimental:     false
 containerd:
  Version:          v2.2.5
  GitCommit:        e53c7c1516c3b2bff98eb76f1f4117477e6f4e66
 runc:
  Version:          1.3.6
  GitCommit:        v1.3.6-0-g491b69ba
 docker-init:
  Version:          0.19.0
  GitCommit:        de40ad0
6d4cd3a feat(p7): complete continuous CDC serving for ADR 0011
```
