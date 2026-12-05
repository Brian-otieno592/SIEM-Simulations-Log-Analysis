# Detection Rules — Explained

Each rule in `local.rules` is documented below with:
- What it detects
- Why it matters
- How to tune it

---

## SID 1000001 — TCP SYN Port Scan

**Detects:** 20+ SYN packets (no ACK) from the same source to different ports within 2 seconds.

**Why it matters:** A SYN scan is the first step in most external recon. nmap's default scan
mode (`-sS`) sends SYN packets without completing the handshake. Detecting it early gives
you a heads-up before an exploit attempt.

**Tune:** Raise the `count` value if your environment has legitimate high-rate connection
sources (load balancers, health checks). Lower it if you want earlier detection.

---

## SID 1000010 — SSH Brute Force

**Detects:** More than 5 TCP SYN packets to port 22 from the same source in 60 seconds.

**Why it matters:** SSH brute force is one of the most common attacks against internet-facing
Linux systems. Even with key-based auth, detecting the attempt gives you the attacker's IP.

**Tune:** Adjust `count` based on your environment. If you have automated SSH health checks,
whitelist their IPs with a `pass` rule above this one.

---

## SID 1000020 — DNS Tunnelling

**Detects:** DNS query payloads larger than 100 bytes.

**Why it matters:** Legitimate DNS queries for most domains are 30–60 bytes. DNS tunnelling
tools (dnscat2, iodine) encode data in long subdomains — query sizes of 100+ bytes are a
strong indicator.

**Tune:** `dsize:>100` may fire on some legitimate DNSBL queries. Review alerts and add
pass rules for known-good resolvers.

---

## SID 1000030 — SQL Injection

**Detects:** HTTP URIs containing `UNION` followed by `SELECT` (case-insensitive).

**Why it matters:** `UNION SELECT` is the most common payload pattern in SQL injection
exploitation. It allows attackers to retrieve data from other database tables.

**Tune:** This may fire on legitimate search queries containing these words. Use
`http.uri` and tighten the PCRE to match only clearly malicious patterns.

---

## SID 1000032 — Cleartext Credentials

**Detects:** HTTP POST requests on port 80 that contain `password=` in the request body.

**Why it matters:** Any application accepting passwords over plain HTTP is a security failure.
This rule detects both intentional design flaws and accidental downgrades.

**Tune:** Scope to `$HTTP_SERVERS` destination if you want to watch your own servers only.

---

## SID 1000050 — Unusual Outbound Ports

**Detects:** Outbound TCP SYN to ports 4444, 4445, 8888, 9001, 31337.

**Why it matters:** These ports are associated with popular C2 frameworks:
- 4444: Metasploit default meterpreter listener
- 9001: Tor relay / Covenant C2
- 31337: Elite hacker port (historical), still used in some RATs

**Tune:** Add any legitimate services using these ports to the `pass` list.
Consider adding 1337, 6666, 6667, 8443 depending on your threat model.
