# Storage-backend DNS benchmark

Generated: 2026-12-06T06:45:40Z

All values are dnsperf closed-loop measurements on one host. DNSSEC is
off, PowerDNS packet/query caches are off, and the server side is pinned
to CPUs 5-9; the loader uses CPUs 0-4,10-19.
These are local fixture measurements, not a production capacity claim.

## Target configuration

| Target | Loader (threads/clients/outstanding) | Notes |
|---|---|---|
| powerdns | 8/16/512 | gmysql, caches off, 8x receiver/distributor threads |
| memory | 4/8/128 | `--zone-dir` |
| name-index | 4/8/128 | P7 full-build snapshot |
| sql-reference | 1/2/8 | reference adapter, `pdns_ref` schema |
| handler | 4/8/128 | C++ plugin, 32 RPC connections |

## Scaling at 50% NXDOMAIN

| Dataset | Zones | Records/zone | Total records | powerdns | memory | name-index | sql-reference | handler |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| z1-r1k | 1 | 1000 | 1,000 | 21,680 (p99 149.5 ms) | 554,513 (p99 0.3 ms) | 537,971 (p99 0.4 ms) | 5,551 (p99 2.4 ms) | 113,176 (p99 6.1 ms) |
| z10-r1k | 10 | 1000 | 10,000 | 21,454 (p99 149.5 ms) | 591,775 (p99 0.2 ms) | 508,595 (p99 0.4 ms) | 5,447 (p99 2.5 ms) | 112,103 (p99 6.3 ms) |
| z100-r1k | 100 | 1000 | 100,000 | 20,058 (p99 178.2 ms) | 439,668 (p99 0.4 ms) | 514,760 (p99 0.4 ms) | 5,362 (p99 2.6 ms) | 107,173 (p99 7.1 ms) |
| z1-r10k | 1 | 10000 | 10,000 | 20,447 (p99 157.7 ms) | 585,462 (p99 0.2 ms) | 533,035 (p99 0.4 ms) | 5,438 (p99 2.5 ms) | 111,020 (p99 6.1 ms) |
| z1-r100k | 1 | 100000 | 100,000 | 19,924 (p99 165.9 ms) | 559,818 (p99 0.3 ms) | 517,102 (p99 0.4 ms) | 5,406 (p99 2.5 ms) | 111,093 (p99 6.3 ms) |
| z10-r100k | 10 | 100000 | 1,000,000 | 19,117 (p99 137.2 ms) | 546,891 (p99 0.3 ms) | 532,873 (p99 0.4 ms) | 5,237 (p99 2.6 ms) | 107,163 (p99 7.2 ms) |
| z100-r10k | 100 | 10000 | 1,000,000 | 18,993 (p99 186.4 ms) | 420,058 (p99 0.4 ms) | 522,584 (p99 0.4 ms) | 5,114 (p99 2.7 ms) | 105,210 (p99 7.6 ms) |
| z1000-r1k | 1000 | 1000 | 1,000,000 | 19,649 (p99 149.5 ms) | 123,733 (p99 1.8 ms) | 581,234 (p99 0.3 ms) | 5,204 (p99 2.7 ms) | 101,237 (p99 8.6 ms) |
| z1-r1m | 1 | 1000000 | 1,000,000 | 18,768 (p99 157.7 ms) | 533,127 (p99 0.3 ms) | 518,473 (p99 0.4 ms) | 5,281 (p99 2.6 ms) | 107,726 (p99 7.1 ms) |

## NXDOMAIN sweep: z1-r1m

| NXDOMAIN | powerdns | memory | name-index | sql-reference | handler |
|---:|---:|---:|---:|---:|---:|
| 0% | 21,573 | 581,943 | 510,949 | 5,452 | 110,729 |
| 25% | 19,869 | 549,580 | 549,667 | 5,320 | 108,800 |
| 50% | 18,768 | 533,127 | 518,473 | 5,281 | 107,726 |
| 75% | 17,749 | 503,467 | 506,873 | 5,103 | 106,681 |
| 100% | 16,743 | 476,762 | 524,987 | 4,961 | 105,153 |

## NXDOMAIN sweep: z1000-r1k

| NXDOMAIN | powerdns | memory | name-index | sql-reference | handler |
|---:|---:|---:|---:|---:|---:|
| 0% | 23,041 | 127,785 | 560,480 | 5,549 | 106,415 |
| 25% | 21,213 | 125,949 | 579,129 | 5,485 | 103,191 |
| 50% | 19,649 | 123,733 | 581,234 | 5,204 | 101,237 |
| 75% | 18,558 | 122,010 | 579,419 | 5,062 | 99,411 |
| 100% | 17,226 | 121,166 | 527,754 | 4,986 | 98,245 |

## Validity

- Maximum accepted lost ratio: 0.1% per run.
- Maximum accepted SERVFAIL ratio: 0.1% per run.
- Median of the configured repetitions; raw dnsperf output is in `raw/`.
- The SQL reference adapter is a comparison/test adapter, not a
  production fallback. Its 50 ms deadline turns overload into SERVFAIL.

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
Mem:           121Gi       6.2Gi        89Gi       2.3Mi        26Gi       115Gi
Swap:           15Gi          0B        15Gi
Linux sparkunn 6.17.0-1014-nvidia #14-Ubuntu SMP PREEMPT_DYNAMIC Tue Mar 17 19:01:40 UTC 2026 aarch64 aarch64 aarch64 GNU/Linux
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
6bf5079 docs(ci): record binlog transport and online-signing conformance
```
