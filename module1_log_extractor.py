# module1_log_extractor.py
# Module 1: Extract suspicious and forensic-relevant Windows Event IDs.
# Safe: Read-only parsing. Outputs CSV, JSON, and optional text summary.

import csv
import json
from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET
from pathlib import Path
import argparse
from datetime import datetime
import sys
from collections import Counter

# -------------------------------------
# Extended list of security-relevant Event IDs
# -------------------------------------
THREAT_EVENT_IDS = {
    # --- Log Tampering / System Manipulation ---
    104:  "Event log service stopped",
    1100: "Event logging service shutdown",
    1101: "Audit log backup",
    1102: "Security log cleared",
    4616: "System time changed",
    4719: "System audit policy modified",
    1104: "Event log full",

    # --- Process / Execution Activity ---
    4688: "Process created",
    4689: "Process terminated",
    4697: "Service installed",
    4698: "Scheduled task created",
    4699: "Scheduled task deleted",
    4700: "Scheduled task enabled",
    4701: "Scheduled task disabled",

    # --- Privilege & Logon Events ---
    4624: "Successful logon",
    4625: "Failed logon",
    4634: "Logoff",
    4647: "User initiated logoff",
    4648: "Logon with explicit credentials",
    4672: "Special privileges assigned",
    4670: "Permissions on object changed",
    4720: "User account created",
    4726: "User account deleted",
    4732: "User added to privileged group",
    4733: "User removed from privileged group",

    # --- System Service / Driver Changes ---
    7045: "New service installed (System log)",
    7034: "Service crashed unexpectedly",
    7036: "Service state changed",
    6005: "Event log service started",
    6006: "Event log service stopped",

    # --- Misc Forensic Indicators ---
    5140: "Network share accessed",
    5156: "Network connection allowed (Firewall)",
    5158: "Network connection blocked (Firewall)",
    4728: "Member added to admin group",
    4729: "Member removed from admin group",
}

# -------------------------------------
# Helper functions
# -------------------------------------

def _find_text(elem, path):
    node = elem.find(path)
    return node.text if node is not None else None

def parse_eventdata(elem):
    result = {}
    for data in elem.findall(".//EventData/Data"):
        name = data.get("Name")
        result[name or f"Unnamed_{len(result)+1}"] = data.text
    return result

def extract_fields_from_xml(xml_str):
    root = ET.fromstring(xml_str)

    eid = root.findtext(".//EventID")
    time_node = root.find(".//TimeCreated")
    provider_node = root.find(".//Provider")

    fields = {
        "EventID": int(eid) if eid and eid.isdigit() else eid,
        "TimeCreated": time_node.get("SystemTime") if time_node is not None else None,
        "Provider": provider_node.get("Name") if provider_node is not None else None,
        "Computer": root.findtext(".//Computer"),
        "UserID": root.find(".//Security").get("UserID") if root.find(".//Security") is not None else None,
        "EventRecordID": root.findtext(".//EventRecordID"),
        "Channel": root.findtext(".//Channel"),
        "EventData": parse_eventdata(root)
    }

    evd = fields["EventData"]
    fields["ProcessName"] = evd.get("NewProcessName") or evd.get("Image") or evd.get("ProcessName")
    fields["CommandLine"] = evd.get("CommandLine") or evd.get("ProcessCommandLine")
    fields["TargetObject"] = evd.get("ObjectName") or evd.get("TargetFilename") or evd.get("FileName")
    fields["OldTime"] = evd.get("OldTime") or evd.get("OldUtcTime")
    fields["NewTime"] = evd.get("NewTime") or evd.get("NewUtcTime")

    return fields

def parse_evtx(file_path, out_rows, filter_ids=None, max_records=None):
    path = Path(file_path)
    if not path.exists():
        print(f"❌ File not found: {file_path}")
        return 0
    count = 0
    try:
        with Evtx(str(path)) as log:
            for record in log.records():
                try:
                    xml = record.xml()
                    data = extract_fields_from_xml(xml)
                    eid = data.get("EventID")
                    if filter_ids and (eid not in filter_ids):
                        continue
                    out_rows.append(data)
                    count += 1
                    if max_records and count >= max_records:
                        break
                except Exception as e:
                    continue
        return count
    except PermissionError:
        print(f"⚠️ Permission denied: {file_path}")
        return 0
    except Exception as e:
        print(f"⚠️ Error parsing {file_path}: {e}")
        return 0

def write_outputs(rows, csv_path, json_path):
    if not rows:
        print("ℹ️ No data found.")
        return
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "EventID", "TimeCreated", "Provider", "Channel", "Computer",
            "UserID", "EventRecordID", "ProcessName", "CommandLine",
            "TargetObject", "OldTime", "NewTime", "EventData"
        ], extrasaction="ignore")
        writer.writeheader()
        for r in rows:
            r["EventData"] = json.dumps(r.get("EventData", {}), ensure_ascii=False)
            writer.writerow(r)
    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump(rows, jf, indent=2, ensure_ascii=False)
    print(f"✅ Saved {len(rows)} records to {csv_path} and {json_path}")

def write_pretty_report(rows, report_path):
    if not rows:
        print("ℹ️ No suspicious events found.")
        return
    counter = Counter([r["EventID"] for r in rows if r["EventID"]])
    lines = ["=== Suspicious Event Summary ===", ""]
    for eid, cnt in counter.most_common():
        desc = THREAT_EVENT_IDS.get(eid, "Unknown Event")
        lines.append(f"EventID {eid:<6} | {cnt:>3} occurrences | {desc}")
    lines.append("\n=== Recent Critical Events (last 10) ===")
    for r in rows[-10:]:
        lines.append(f"[{r.get('TimeCreated')}] {r.get('EventID')} - {THREAT_EVENT_IDS.get(r.get('EventID'),'Unknown')}")
    with open(report_path, "w", encoding="utf-8") as rf:
        rf.write("\n".join(lines))
    print(f"📝 Summary written to {report_path}")

def main():
    parser = argparse.ArgumentParser(description="Extract suspicious Windows Event IDs.")
    parser.add_argument("--logs", nargs="+", default=[
        r"C:\Windows\System32\winevt\Logs\Security.evtx",
        r"C:\Windows\System32\winevt\Logs\System.evtx"
    ])
    parser.add_argument("--out-csv", default="temp_module1.csv")
    parser.add_argument("--out-json", default="temp_module1.json")
    parser.add_argument("--pretty", action="store_true", help="Generate human-readable report.txt")
    parser.add_argument("--max", type=int, default=0)
    args = parser.parse_args()

    rows = []
    filter_ids = set(THREAT_EVENT_IDS.keys())
    for logf in args.logs:
        print(f"-> Parsing {logf}")
        count = parse_evtx(logf, rows, filter_ids, args.max if args.max > 0 else None)
        print(f"   Extracted {count} relevant records.")

    write_outputs(rows, args.out_csv, args.out_json)
    if args.pretty:
        write_pretty_report(rows, "report.txt")

if __name__ == "__main__":
    main()
