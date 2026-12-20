# Bug bounty

**When:** after adoption justifies it. Until then the free baseline is SECURITY.md plus GitHub private vulnerability reporting.
**Who:** the owner (budget, platform account). **Cost:** quote-only; aggregator figures conflict (Bugcrowd $5k–120k/month,
HackerOne $10k–255k/month) and are **unverified**. Source: <https://www.intigriti.com/stop-overpaying-for-bug-bounty-programs>.

## Options, EU first

- **Intigriti** (Belgium) and **YesWeHack** (France): EU platforms, custom quotes. YesWeHack was not researched: **verify before relying on it**.
- **HackerOne Community Edition** (US): free for OSS projects, but it prefers non-commercial projects; eligibility for a vendor SDK is doubtful.
- **Bugcrowd** (US): quote-only.
- huntr no longer takes OSS submissions (stopped 2026-06-30; <https://blog.huntr.com/huntr-2-0-faq>).

## Steps

1. Keep the free baseline running ([security-fix-runbook](security-fix-runbook.md)).
2. When ready: define scope (this repo's `dist/`, `bin/`, the formats) and out-of-scope (Web Crypto engines).
3. Get two quotes; start with a private programme and a small invited researcher pool.
4. Set reward bands and a safe-harbour statement; link from SECURITY.md.

## Evidence to publish

The programme page and the disclosure statistics, if the platform provides them.

## Do not claim

"Tested by researchers" without a count of hours or reports.
