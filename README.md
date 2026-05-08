# Vulnerability Management Pipeline Simulation

## Objective
Simulate an enterprise Vulnerability Management lifecycle for a fintech environment. This lab demonstrates how to ingest raw scanner output (e.g., Nessus/Qualys), filter out noise, and prioritize remediation based on asset criticality, Exploit Prediction Scoring System (EPSS), and CVSS scores rather than relying solely on raw CVSS values.

## Environment Setup
1. **Prerequisites**: Python 3.8+, `pandas` library.
2. **Setup**:
   - `pip install pandas`
3. **Execution**:
   - Review the raw vulnerability scan dump: `data/nessus_scan_results.csv`
   - Run the prioritization script: `python scripts/risk_prioritization.py data/nessus_scan_results.csv`
   - Read the generated `reports/executive_summary.md` detailing the remediation plan.

## Investigation Workflow
1. **The Problem**: A raw Nessus scan generated 500+ vulnerabilities for the fintech production web application environment. The infrastructure team cannot patch everything at once.
2. **The Solution**: Developed a Python script using Pandas to apply a custom Risk Prioritization Matrix. 
3. **Filtering Criteria**:
   - Exclude "Info" and "Low" severity findings from the immediate patch cycle.
   - Elevate findings on "Critical" assets (e.g., Payment Gateway).
   - Flag vulnerabilities with an EPSS score > 0.2 (High probability of exploitation in the wild) as P1/Emergency.

## Findings & Risk Analysis
- **Finding**: Log4Shell (CVE-2021-44228) was identified on the Payment Gateway server.
- **Risk Level**: CRITICAL. Despite the CVSS being 10, the true risk is amplified because it's an internet-facing, critical asset, and the EPSS score indicates active exploitation.
- **False Positive Validation**: A TLS 1.0 finding on an internal legacy database was downgraded to an accepted risk because the asset is heavily segmented and not internet-facing.

## Remediation Recommendations
- **Emergency (Within 24 Hours)**: Patch Apache Log4j on all Payment Gateway nodes.
- **High (Within 14 Days)**: Update OpenSSL on internal batch processing servers.
- **Risk Acceptance**: Document and accept the risk for internal-only TLS 1.0 due to legacy vendor constraints, heavily monitored by Suricata IDS.

## Interview Talking Points
- *“A CVSS of 9.8 doesn't mean much if the asset is an internal test server with no sensitive data. In this project, I demonstrated risk-based vulnerability management by prioritizing vulnerabilities using a combination of asset criticality, network exposure, and EPSS scores.”*
- *“I wrote a Python script to automate this matrix, turning a massive CSV dump of vulnerabilities into a targeted, actionable patch list for the infrastructure team.”*

## ATS-Friendly CV Bullet Points
- Designed and implemented a Risk-Based Vulnerability Management (RBVM) pipeline using Python and Pandas to analyze large-scale scanner outputs (Nessus/Qualys).
- Formulated a custom risk prioritization matrix incorporating CVSS v3, Exploit Prediction Scoring System (EPSS), and asset criticality to reduce remediation fatigue.
- Authored executive-level vulnerability summaries and remediation plans, balancing security requirements with operational uptime constraints in a fintech environment.
