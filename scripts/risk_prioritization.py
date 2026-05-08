import pandas as pd
import sys
import os

def prioritize_vulnerabilities(csv_file):
    """
    Ingests Nessus CSV and prioritizes patching based on Asset Criticality,
    Internet Exposure, CVSS, and EPSS score.
    """
    print("[*] Loading scan results...")
    try:
        df = pd.read_csv(csv_file)
    except ImportError:
        print("[!] Pandas is required. Please install via 'pip install pandas'")
        sys.exit(1)

    # Filtering logic
    # 1. Drop Low/Info Severity
    df = df[df['Severity'].isin(['Medium', 'High', 'Critical'])]

    def calculate_priority(row):
        # Emergency: High Criticality + Internet Facing + High EPSS
        if row['Asset_Criticality'] == 'High' and row['Internet_Facing'] == True and row['EPSS'] > 0.5:
            return 'P1 - EMERGENCY (24 Hours)'
        
        # High: High CVSS + High Criticality
        elif row['CVSS'] >= 8.0 and row['Asset_Criticality'] == 'High':
            return 'P2 - HIGH (7 Days)'
        
        # Medium: Medium CVSS + Internet Facing OR High EPSS
        elif (row['CVSS'] >= 5.0 and row['Internet_Facing'] == True) or row['EPSS'] > 0.5:
            return 'P3 - MEDIUM (14 Days)'
            
        else:
            return 'P4 - LOW (30 Days)'

    print("[*] Applying Risk Prioritization Matrix...")
    df['Remediation_Priority'] = df.apply(calculate_priority, axis=1)

    # Sort by priority
    df_sorted = df.sort_values(by='Remediation_Priority')

    # Output to new CSV
    output_file = os.path.join(os.path.dirname(csv_file), "prioritized_remediation_plan.csv")
    df_sorted.to_csv(output_file, index=False)
    
    print(f"[*] Prioritization complete. Kept {len(df_sorted)} actionable items.")
    print(f"[*] Saved to {output_file}")
    
    # Print Summary
    print("\n--- Summary by Priority ---")
    print(df_sorted['Remediation_Priority'].value_counts())

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python risk_prioritization.py <nessus_scan_results.csv>")
        sys.exit(1)
    
    prioritize_vulnerabilities(sys.argv[1])
