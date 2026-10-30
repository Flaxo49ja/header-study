Universidade São Tomás de Moçambique

Faculty of Computer Science

TEST II: RESEARCH TOPIC, OBJECTIVES DEFINITION, PROBLEM ANALYSIS AND PROTOTYPE

An Automated Analysis of HTTP Security Header Implementation Across Popular Websites: Identifying Common Misconfigurations and Gaps in Web Security Posture

Prepared by: Anayo Chibuike Anyafulu
Third-Year Computer Science Student
Course: Research Methodology (RM_2026-ii)
Maputo, Mozambique
September 2026

## Background and Context

HTTP security headers are directives issued by a web server that instruct the browser on how to handle the content it delivers, forming a low-cost first line of defense against several of the most common web-based attacks. Content-Security-Policy (CSP) restricts the sources from which a browser may load content, mitigating Cross-Site Scripting (XSS); Strict-Transport-Security (HSTS) forces HTTPS-only communication, preventing downgrade and man-in-the-middle attacks; X-Frame-Options protects against clickjacking; X-Content-Type-Options prevents MIME-type sniffing; Referrer-Policy limits how much referrer information leaks to third parties; and Permissions-Policy restricts which browser features and APIs a page may use.

Large-scale studies of the Alexa/Tranco Top One Million websites (Buchanan, Helme, and Woodward, 2018; Lavrenovs and Rubio Melón, 2018) found that, despite growing awareness, headers such as CSP and HSTS were implemented on only a minority of sites, and related work on clickjacking protection (Calzavara et al., 2020) reported similarly inconsistent results. These findings establish that header adoption is a real, persistent, and measurable problem rather than a solved one.

Ongoing commercial scanners such as Mozilla Observatory and SecurityHeaders.com (Helme, 2024) publish continuously updated global adoption statistics, and academic work in this space has followed the same pattern: both are concentrated on well-known, high-traffic, predominantly Western websites. No independent, reproducible dataset examines header implementation across websites relevant to Africa, and specifically Mozambique, where organisations often operate with fewer dedicated security resources, less regulatory pressure, and lower awareness of these baseline protections. The gap this research occupies is therefore specific: not whether security headers matter in general (that is established), but whether and how their adoption differs in an under-studied, resource-constrained regional context.

## Problem Statement

The core problem, and the unit of analysis for this study, is the inconsistent and often incorrect implementation of HTTP security headers across the websites citizens rely on. This leaves websites needlessly exposed to preventable attack classes (XSS, clickjacking, data interception) even though the defenses are free to deploy and require no architectural change.

## Problem Analysis

Why the problem exists. Three compounding gaps in the existing literature and tooling explain why the problem persists and remains undocumented:

- Data gap: most existing adoption figures come from commercial tools (Mozilla Observatory, SecurityHeaders.com) whose scoring logic and sampling methodology are not fully published, making independent verification difficult.
- Geographic gap: academic and commercial studies alike sample from global Top-N site lists dominated by high-resource, high-traffic Western organisations; Mozambican and, more broadly, African infrastructure is essentially invisible in the published record.
- Reproducibility gap: no open, documented tool exists that a researcher (or the sites themselves) could re-run to track whether header adoption improves over time; most cited studies are one-off snapshots without released tooling.

Effects: the consequences of the main problem. Leaving the problem unaddressed costs the region in two ways. First, organisations operating Mozambican web infrastructure (government portals, banks, universities) have no local, evidence-based benchmark against which to judge their own security posture; they can only compare themselves to global figures that may not reflect regional constraints such as shared hosting, legacy CMS platforms, and limited in-house security staff. Second, without a reproducible, open methodology, any single finding, including this study's own, cannot be verified or tracked over time, which is precisely the reproducibility gap identified above.

Connection to hypotheses. This analysis feeds directly into the research questions and hypotheses: H1 (majority of sites missing ≥2 headers) targets the scale of the adoption gap; H2 (finance/government outperforming other categories due to regulatory pressure) targets whether regulatory context closes the geographic gap locally; and H3 (CSP as the most-missing/misconfigured header due to configuration complexity) targets which specific header deserves the most attention from resource-constrained teams. One finding emerged only after the prototype was run: 61.8% of the Mozambican sample was entirely unreachable during scanning, against 0% of the global sample (see Prototype, Results). That result is itself direct evidence for the geographic and reproducibility gaps described above, because infrastructure fragility, not merely header misconfiguration, is part of what this study set out to document.

## Research Objectives

### General Objective

To design, build, and apply an open, reproducible tool that measures HTTP security header implementation across the sample of Mozambican and global websites defined for this study, in order to produce independently verifiable evidence of the region's web security posture.

### Specific Objectives

1. Measure the presence rate of each of the six key security headers across the sample. (SQ1)
2. Identify which header is most frequently missing or misconfigured. (SQ2)
3. Compare header implementation across website categories (government, financial, educational, commercial) and between Mozambican and global sites. (SQ3)
4. Compute a composite security header score (0–100) per site and report the sample average. (SQ4)
5. Release the scanning and analysis tool as open, documented, and re-runnable code to close the reproducibility gap identified in the problem analysis.

## Prototype

### Project / Plan

The prototype, "header-study", is a three-stage Python pipeline: scan → analyze → report. The sample holds 108 sites, 60 Mozambican (government, banks, universities, telecoms, commerce) and 40 global references, in an editable CSV.

- sites/sites.csv: sample definition (name, URL, category, region).
- scanner/scan.py: polite concurrent HTTPS GET per site (custom User-Agent, 10 s timeout, one retry); records the six headers.
- scanner/analyze.py: per-header presence/weak/missing rates, category and region comparisons, chi-square tests, 0–100 score.
- scanner/report.py: renders summary.md with H1–H3 verdicts and four charts, plus a report.html.

### Methodology

For each reachable site the tool checks not merely whether each header is present but whether it is correctly configured, flagging a CSP that permits unsafe-inline, an HSTS max-age below one year, or the obsolete ALLOW-FROM value. A header can be present yet poorly configured, which presence-only studies miss.

### Expected Results

- H1 (supported): the majority of sampled sites are missing at least two of the six headers (Buchanan et al., 2018).
- H2 (supported): finance and government sites, subject to regulatory pressure, outscore education and commerce.
- H3 (not supported): Permissions-Policy, not CSP, is the most missing/misconfigured header; CSP is the most misconfigured among headers present (18 weak).

### Results

The pipeline ran against the 108-site sample (66 reachable, 42 unreachable).

| Header | Present % | Correct % | Weak (n) | Missing (n) |
| CSP | 56.1 | 28.8 | 18 | 29 |
| HSTS | 66.7 | 57.6 | 6 | 22 |
| X-Frame-Options | 62.1 | 60.6 | 1 | 25 |
| X-Content-Type-Options | 60.6 | 53.0 | 5 | 26 |
| Referrer-Policy | 37.9 | 34.8 | 2 | 41 |
| Permissions-Policy | 22.7 | 22.7 | 0 | 51 |

RQ2: Permissions-Policy is the most missing/misconfigured header. RQ3: category differences are significant only for HSTS (χ² = 10.13, p = 0.0175); all other p > 0.05. RQ4: mean score 47.0/100 (global 52.7, Mozambique 38.2). All 42 unreachable sites were Mozambican (61.8% of the 68-site MZ sample; 0 of 40 global): 27 DNS failures, 9 TLS failures, 5 timeouts, 1 other. Reproducibility: scan 2026-09-18 (UTC), Maputo (AS36865); timestamps in raw_results.csv; re-running the pipeline refreshes the snapshot.

## References

Buchanan, W. J., Helme, S., & Woodward, A. (2018). Analysis of the adoption of security headers in HTTP. *IET Information Security, 12*(2), 118–126. https://doi.org/10.1049/iet-ifs.2016.0621

Calzavara, S., Roth, S., Rabitti, A., Backes, M., & Stock, B. (2020). A tale of two headers: A formal analysis of inconsistent click-jacking protection on the web. In *Proceedings of the 29th USENIX Security Symposium* (p. 683).

Helme, S. (2024). SecurityHeaders: quickly and easily assess the security of your HTTP response headers [Online scanning tool]. https://securityheaders.com

Lavrenovs, A., & Rubio Melón, F. J. (2018). HTTP security headers analysis of top one million websites. *CyCon 2018*. https://doi.org/10.23919/CYCON.2018.8405025
