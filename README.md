# fd-sentinel 2.0

Read-only Linux file descriptor inventory and pressure diagnostics. Go 1.18+; standard library only. GPL-3.0-only.

## Build

```sh
go build -o fd-sentinel main.go
./fd-sentinel -color
```

## Examples

```sh
./fd-sentinel -all
./fd-sentinel -sort sockets -limit 20
./fd-sentinel -pid 1234 -deep -json
./fd-sentinel -interval 2s -count 10 -color
./fd-sentinel -interval 5s -json > descriptors.jsonl
```

Original flags remain available; use `-h` for all options. JSON emits complete selected-scope observations, independent of display limits and minimum-FD filters. `-deep` adds raw cgroup membership to JSON. `-color` explicitly enables ANSI header coloring. Watch interval is a delay after each scan, not a fixed sampling period.

## Accounting

Process identity is PID plus start time, checked before and after scanning. Descriptor counts reflect enumerated entries; unresolved links are counted separately. Soft/hard limits come from procfs; utilization is count divided by finite positive soft limit, not a guarantee of available descriptor slots. Highest descriptor is reported separately. Growth is a count difference between consecutive observations with resolved links and matching process identity; it is not proof of a leak.

Kernel file table counts are open file descriptions, not the sum of process descriptors. Permissions, PID namespaces and process churn affect coverage. A PID filter scopes the process summary but not kernel file-table counters. Deleted candidates are verified as unlinked regular files when stat succeeds; unique totals use device and inode. Allocated bytes are st_blocks times 512, not guaranteed reclaimable space. Memory-backed files may be included. Failed stat is unknown, not zero. Scans are non-atomic and descriptor reuse can still race with inspection.

Anonymous inode subtypes appear in JSON. No socket endpoint correlation or fdinfo decoding is implemented. No persistent snapshot diff or automatic leak diagnosis is implemented. Sequential scanning deliberately limits concurrency. JSON may contain sensitive paths and process metadata; protect exported files.

## Validation

Build and vet with Go 1.23.2; native scan, two-sample JSON stream and a deleted-file fixture with duplicated descriptors exercised in a restricted Linux environment. Production permission and load behavior require local verification.
