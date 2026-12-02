# Batched `inspect` cost for tree badges (plan-smb-gui open question 13)

Candidate: permissionreset @ `c3832f1`. Run 2026-12-01 on one macOS workstation (Apple M3 Pro),
.NET SDK 10.0.301 (the repo pins 10.0.115; the pinned SDK was not installed, so these are
not release builds). No share, no array, no Windows.

## What was measured

`harness/` (`dotnet build -c Release -o out`, then `out/q13h <scratch dir> <permissionreset-smb apphost>`):

1. A local folder of 10,000 empty files, listed with `Directory.EnumerateFileSystemEntries`.
2. CLI side without the Win32 read: `Descriptor.Decode` and one JSON line per path, with the
   options and record shape of `Program.Inspect`. The descriptor is synthetic: owner, group and a
   6-ACE DACL (2 own, 4 inherited), built with `DescriptorBuilder`.
3. GUI side: the `InspectParser` logic (copied, because the GUI project is Windows-only), a second
   `Descriptor.Decode`, and a badge from the DACL shape.
4. Process start: 200 runs of `permissionreset-smb inspect --no-sacl` with 50 paths each (the
   `Inspector.BatchSize`). On macOS the CLI parses its arguments and then refuses ("runs only on
   Windows"), so this is the start-up cost of one call with no read.

## Results (3 runs)

| Step | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| List 10,000 entries | 5.9 ms | 5.1 ms | 7.0 ms |
| CLI decode + serialize, 10,000 lines | 123 ms | 166 ms | 131 ms |
| GUI parse + decode + badge, 10,000 lines | 153 ms | 275 ms | 155 ms |
| 200 process starts, total | 12.1 s | 9.8 s | 11.4 s |
| One process start, p50 / p95 | 57 / 68 ms | 48 / 62 ms | 56 / 65 ms |

Each line is 1,534 bytes (15.3 MB of stdout for 10,000 paths): the JSON carries the decoded
descriptor as well as `raw`.

## Not measured

- The Win32 read (`Win32Security.ReadDescriptor`: open with backup intent, query, close) over SMB.
  `inspect` reads its paths one at a time, so a level of 10,000 entries is 10,000 serial reads, each
  at least one round trip to the share. Not verified against a share or an array.
- Windows process start-up for the single-file self-contained exe. Not verified on Windows.
