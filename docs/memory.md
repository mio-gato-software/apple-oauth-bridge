# Release memory baseline

Measured 2026-12-13 on Linux x86_64, kernel 7.3.8, Docker Engine 29.10.1,
Rust 1.95, Debian bookworm-slim, Chromium 159.0.8154.58. Local release image
manifest `sha256:6e37d294dc9a2e2445edc19bda6ee35de46c5af10d196bb6277b9cff3a2a961c`.
These are short synthetic observations, not production sizing data.

Three independent container starts using the same release image. Each run used a fresh
test P-256 key, one HTTP health check, five seconds idle, one browser authorization
and cross-site cancellation with HTTPS terminated outside the container, and another
five seconds idle. No Apple exchange, database or upstream traffic occurred here.
Reproduce with the browser command in the README three times on Linux with cgroup v2.

| Run | Idle RSS KiB | After RSS KiB | Idle anonymous KiB | After anonymous KiB | Idle cgroup bytes | After cgroup bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 4952 | 4968 | 332 | 348 | 716800 | 733184 |
| 2 | 4732 | 4748 | 328 | 344 | 720896 | 733184 |
| 3 | 4884 | 4900 | 332 | 348 | 995328 | 733184 |

Median process RSS was **4.77 MiB idle** and **4.79 MiB after cancellation**.
All six samples showed one thread. RSS is VmRSS from /proc/PID/status, including
resident shared file mappings. RssAnon is the anonymous subset. The cgroup v2
memory.current metric charges shared pages differently and includes other allocations.
Do not add the metrics or interpret them as interchangeable. These measurements exclude
the reverse proxy, Rauthy, browser and test driver. They do not demonstrate savings
relative to another language or service.

For a follow-up use the same host and image, record the exact release and test duration,
exercise first and repeat sign-ins, key refresh and controlled concurrency. Capture
memory.peak, RSS, PSS, CPU and request latency before, during and after load, and sample
again after a long idle period. Report errors and variance. Keep authentication
material and personal data out of measurement artifacts.
