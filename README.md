# Invalid-Traffic-Rules-Check-in-Data-and-Analysis
This Python script automates fraud rule validation for campaign traffic data stored in an Excel file. It reads and cleans the dataset, standardizes inconsistent column names, and applies multiple logic-based checks to identify mismatches between fraud rule flags and actual conditions.
# CODE 

import pandas as pd
import re
from openpyxl import load_workbook
from openpyxl.utils.dataframe import dataframe_to_rows
from openpyxl.styles import PatternFill

# === File Paths ===
file_path = r"C:\Users\LP-353\Desktop\muskan\mfilterit\v6\17thjune'25 data_itc.xlsx"
output_file = r"C:\Users\LP-353\Desktop\muskan\mfilterit\v6\All_Fraud_Checks_Combined.xlsx"

# === Load and Clean Data ===
df = pd.read_excel(file_path, engine='openpyxl')
df.columns = df.columns.str.strip().str.lower().str.replace('\n', '').str.replace('\r', '')

# === Rename Columns ===
rename_map = {col: col for col in df.columns}
for col in df.columns:
    if 'rule_ip_repeat_check' in col:
        rename_map[col] = 'rule_ip_repeat_check'
    if 'cnf_inserted_date_time' in col:
        rename_map[col] = 'cnf_inserted_date_time'
    if 'fp_cf_real_ip' in col:
        rename_map[col] = 'fp_cf_real_ip'
    if 'cnf_ip_repeat_frequency' in col:
        rename_map[col] = 'cnf_ip_repeat_frequency'
    if 'rule_vpn_check' in col:
        rename_map[col] = 'rule_vpn_check'
    if 'fp_ip2l_proxy_type' in col:
        rename_map[col] = 'fp_ip2l_proxy_type'
    if 'fp_ip2l_isp' in col:
        rename_map[col] = 'fp_ip2l_isp'
    if 'fp_browser' in col:
        rename_map[col] = 'fp_browser'
    if 'rule_deprecated_browser_check' in col:
        rename_map[col] = 'rule_deprecated_browser_check'
    if 'fp_device_make' in col:
        rename_map[col] = 'fp_device_make'
    if 'fp_device_model' in col:
        rename_map[col] = 'fp_device_model'
    if 'fp_cf_country' in col:
        rename_map[col] = 'fp_cf_country'
    if 'cnf_traffic_sub_classification' in col:
        rename_map[col] = 'cnf_traffic_sub_classification'
    if 'fp_synthetic_id' in col:
        rename_map[col] = 'fp_synthetic_id'
    if 'cnf_synthetic_id_repeat_frequency' in col:
        rename_map[col] = 'cnf_synthetic_id_repeat_frequency'
    if 'rule_synthetic_id_repeat_check' in col:
        rename_map[col] = 'rule_synthetic_id_repeat_check'
    if 'fp_os' in col:
        rename_map[col] = 'fp_os'
    if 'rule_deprecated_os_check' in col:
        rename_map[col] = 'rule_deprecated_os_check'

df = df.rename(columns=rename_map)

# === RULE 1: IP Repeat ===
df['rule_ip_repeat_check'] = df['rule_ip_repeat_check'].astype(str).str.upper()
ip_incorrect_df = df[
    ((df['cnf_ip_repeat_frequency'] < 12) & (df['rule_ip_repeat_check'] == 'TRUE')) |
    ((df['cnf_ip_repeat_frequency'] >= 12) & (df['rule_ip_repeat_check'] == 'FALSE'))
]
ip_output_cols = [
    'cnf_inserted_date_time', 'fp_cf_real_ip', 'cnf_ip_repeat_frequency',
    'rule_ip_repeat_check', 'cnf_traffic_sub_classification'
]

# === RULE 2: VPN ===
df['rule_vpn_check'] = df['rule_vpn_check'].astype(str).str.upper()
df['fp_ip2l_proxy_type'] = df['fp_ip2l_proxy_type'].astype(str).str.upper().str.strip()
df['fp_ip2l_isp'] = df['fp_ip2l_isp'].astype(str).str.upper().str.strip()

proxy_whitelist = ['ICLOUD', 'ZSCALER', 'NETSKOPE']
isp_whitelist = [
    'NETSKOPE INC.', 'ZSCALER SOFTECH INDIA PRIVATE LIMITED - CHENNAI',
    'ZSCALER AUSTRALIA PTY LTD', 'ZSCALER INC.'
]

vpn_incorrect = df[
    ((df['fp_ip2l_proxy_type'].isin(['DCH', 'VPN'])) &
     (~df['fp_ip2l_proxy_type'].isin(proxy_whitelist)) &
     (~df['fp_ip2l_isp'].isin(isp_whitelist)) &
     (df['rule_vpn_check'] != 'TRUE')) |
    ((df['fp_ip2l_proxy_type'].isin(['', 'NAN', ' - '])) & (df['rule_vpn_check'] == 'TRUE')) |
    ((df['fp_ip2l_proxy_type'].isna()) & (df['rule_vpn_check'] == 'TRUE'))
]
vpn_output_cols = [
    'cnf_inserted_date_time', 'fp_cf_real_ip', 'fp_ip2l_proxy_type',
    'fp_ip2l_isp', 'rule_vpn_check', 'cnf_traffic_sub_classification'
]

# === RULE 3: GEO ===
df['fp_cf_country'] = df['fp_cf_country'].astype(str).str.upper().str.strip()
df['rule_geo_check'] = df['fp_cf_country'].apply(lambda x: False if x == 'IN' else True)
geo_incorrect = df[
    ((df['fp_cf_country'] == 'IN') & (df['rule_geo_check'] == True)) |
    ((df['fp_cf_country'] != 'IN') & (df['rule_geo_check'] == False)) |
    ((df['fp_cf_country'].isin(['', 'NAN'])) & (df['rule_geo_check'] == True))
]
geo_output_cols = [
    'cnf_inserted_date_time', 'fp_cf_real_ip', 'fp_cf_country',
    'rule_geo_check', 'cnf_traffic_sub_classification'
]

# === RULE 4: Deprecated Browser ===
def extract_browser_version(browser_str):
    if pd.isna(browser_str):
        return None
    match = re.search(r'(\d+)', str(browser_str))
    return int(match.group(1)) if match else None

df['browser_version'] = df['fp_browser'].apply(extract_browser_version)
df['fp_browser'] = df['fp_browser'].astype(str)
df['rule_deprecated_browser_check'] = df['rule_deprecated_browser_check'].astype(bool)

deprecated_versions = ['Chrome WebView~80', 'Mobile Chrome~80', 'Opera~80']
df['is_deprecated_browser_name'] = df['fp_browser'].str.contains('|'.join(deprecated_versions), case=False, na=False)

deprecated_browser_incorrect = df[
    ((df['browser_version'] < 80) & (df['rule_deprecated_browser_check'] == False)) |
    ((df['browser_version'] >= 80) & (df['rule_deprecated_browser_check'] == True)) |
    ((df['browser_version'].isna()) & (df['rule_deprecated_browser_check'] == True))
]
deprecated_browser_output_cols = [
    'fp_browser', 'browser_version', 'rule_deprecated_browser_check',
    'fp_device_make', 'fp_device_model', 'cnf_traffic_sub_classification'
]

# === RULE 5: Synthetic ID Repeat ===
df['rule_synthetic_id_repeat_check'] = df['rule_synthetic_id_repeat_check'].astype(str).str.upper()
synthetic_id_incorrect_df = df[
    ((df['cnf_synthetic_id_repeat_frequency'] >= 16) & (df['rule_synthetic_id_repeat_check'] == 'FALSE')) |
    ((df['cnf_synthetic_id_repeat_frequency'] < 16) & (df['rule_synthetic_id_repeat_check'] == 'TRUE'))
]
synthetic_id_output_cols = [
    'cnf_inserted_date_time', 'fp_synthetic_id', 'cnf_synthetic_id_repeat_frequency',
    'rule_synthetic_id_repeat_check', 'cnf_traffic_sub_classification'
]

# === RULE 6: Deprecated OS ===
def extract_os_version(os_str):
    if pd.isna(os_str):
        return None
    match = re.search(r'~(\d+)', str(os_str))  # Extract version after ~
    return float(match.group(1)) if match else None

df['fp_os'] = df['fp_os'].astype(str)
df['os_version'] = df['fp_os'].apply(extract_os_version)
df['rule_deprecated_os_check'] = df['rule_deprecated_os_check'].astype(str).str.upper()

# Final rule logic for deprecated OS
deprecated_os_incorrect = df[
    ((df['os_version'] < 7.0) & (df['rule_deprecated_os_check'] == 'FALSE')) |
    ((df['os_version'] >= 7.0) & (df['rule_deprecated_os_check'] == 'TRUE')) |
    ((df['os_version'].isna()) & (df['rule_deprecated_os_check'] == 'TRUE'))
]
deprecated_os_output_cols = [
    'fp_os', 'os_version', 'rule_deprecated_os_check',
    'fp_device_make', 'fp_device_model', 'cnf_traffic_sub_classification'
]

# === Export Only Non-Empty Sheets ===
with pd.ExcelWriter(output_file, engine='openpyxl') as writer:
    if not ip_incorrect_df.empty:
        ip_incorrect_df[ip_output_cols].to_excel(writer, sheet_name='IP_Repeat_Issues', index=False)
    if not vpn_incorrect.empty:
        vpn_incorrect[vpn_output_cols].to_excel(writer, sheet_name='VPN_Issues', index=False)
    if not geo_incorrect.empty:
        geo_incorrect[geo_output_cols].to_excel(writer, sheet_name='Geo_Issues', index=False)
    if not deprecated_browser_incorrect.empty:
        deprecated_browser_incorrect[deprecated_browser_output_cols].to_excel(writer, sheet_name='Deprecated_Browsers', index=False)
    if not synthetic_id_incorrect_df.empty:
        synthetic_id_incorrect_df[synthetic_id_output_cols].to_excel(writer, sheet_name='Potential_Fcap_Issues', index=False)
    if not deprecated_os_incorrect.empty:
        deprecated_os_incorrect[deprecated_os_output_cols].to_excel(writer, sheet_name='Deprecated_OS_Issues', index=False)

print("✅ Output generated for rules with incorrect data only.")
print(f"   • Saved to: {output_file}")
