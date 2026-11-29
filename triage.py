"""
File triage and SHA-256 hash analysis (COMP H2702, Scenario C).

Hashes every file in a folder, compares the hashes to a reference CSV,
groups duplicates and saves a TXT, CSV and JSON report.

Usage:
    python triage.py                      (analyses the samples folder)
    python triage.py samples
    python triage.py samples -r samples/hashes_reference.csv -o reports

"""

import argparse
import csv
import hashlib
import json
import os
import sys
from datetime import datetime

HEX_DIGITS = set("0123456789abcdef")

# Files in the folder that are not samples to analyse
SKIP_CSV = ["hashes_reference.csv"]

# Max size difference (bytes) for flagging a possible modified copy.
# This is an arbitrary number I picked to fit the work in the brief
NEAR_SIZE_BYTES = 5

# status -> (priority label, sort order). Lower sort order is shown first.
# All files will be given error at the start, and then sorted into unknown or known from there
PRIORITY = {"ERROR": ("CHECK", 0), "UNKNOWN": ("REVIEW", 1), "KNOWN": ("LOW", 2)}


def load_reference(path):
    # Returns {hash: label} plus a list of problems found in the file.
    # A dict is used so each file's hash is a quick lookup.
    reference = {}
    problems = []

    try:
        # utf-8-sig strips the hidden BOM character Excel can add
        with open(path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)

            if not reader.fieldnames or "sha256" not in reader.fieldnames:
                problems.append("Reference file has no 'sha256' column.")
                return reference, problems

            line_no = 1  # header is line 1

            for row in reader:
                line_no += 1

                # .get() avoids a crash if a short row is missing a column
                value = (row.get("sha256") or "").strip().lower()

                # A valid SHA-256 is 64 hex characters
                valid = True

                if len(value) != 64:
                    valid = False

                for char in value:
                    if char not in HEX_DIGITS:
                        valid = False

                if not valid:
                    problems.append(f"Reference line {line_no}: invalid SHA-256, skipped.")
                    continue

                label = (row.get("label") or "").strip()

                if not label:
                    label = "Unlabelled"

                reference[value] = label

    # Only the errors we expect, so real bugs in the code are not hidden
    except (OSError, csv.Error, UnicodeDecodeError) as err:
        problems.append("Could not read reference file: " + str(err))

    return reference, problems


def sha256_of_file(path):
    h = hashlib.sha256()

    # Binary mode, read in chunks so large files don't need to fit in memory
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)

    return h.hexdigest()


def analyse_file(path, reference):

    # Status starts as ERROR and only changes once the file is read successfully
    result = {
        "filename": os.path.basename(path),
        "extension": os.path.splitext(path)[1].lower() or "(none)",
        "size_bytes": None,
        "last_modified": None,
        "sha256": None,
        "status": "ERROR",
        "label": "",
        "priority": "",
        "notes": []
    }

    try:
        info = os.stat(path)
        result["size_bytes"] = info.st_size
        result["last_modified"] = datetime.fromtimestamp(info.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
        result["sha256"] = sha256_of_file(path)

    # One unreadable file should not stop the rest of the run
    except OSError as err:
        result["notes"].append("Could not be read (" + str(err) + "). Result is incomplete.")
        result["priority"] = PRIORITY["ERROR"][0]
        return result

    file_hash = result["sha256"]

    if file_hash in reference:
        result["status"] = "KNOWN"
        result["label"] = reference[file_hash]
    else:
        result["status"] = "UNKNOWN"

    result["priority"] = PRIORITY[result["status"]][0]

    return result


def find_duplicates(results):
    # Group filenames by hash, then keep only groups with 2+ files
    groups = {}

    for r in results:
        file_hash = r["sha256"]

        # Unreadable files have no hash, so they are skipped
        if file_hash:
            if file_hash not in groups:
                groups[file_hash] = []

            groups[file_hash].append(r["filename"])

    duplicates = {}

    for file_hash in groups:
        if len(groups[file_hash]) > 1:
            duplicates[file_hash] = groups[file_hash]

    return duplicates


def add_notes(results, duplicates):

    known_files = []

    for r in results:
        if r["status"] == "KNOWN":
            known_files.append(r)

    for r in results:

        if r["status"] == "KNOWN":
            r["notes"].append(
                f"Identical to reference entry '{r['label']}'. "
                "This proves the content is the same, not that it is harmless."
            )

        elif r["status"] == "UNKNOWN":
            r["notes"].append(
                "Not in the reference list, so it is unknown. "
                "Unknown does not always mean malicious."
            )

            # A one-byte edit changes the hash completely but barely changes
            # the size, so a near-identical size to a KNOWN file is worth a look
            seen_hashes = []

            for k in known_files:
                size_difference = abs(k["size_bytes"] - r["size_bytes"])

                if k["extension"] == r["extension"] and size_difference <= NEAR_SIZE_BYTES:

                    # sample_a and sample_b share a hash, so only note it once
                    if k["sha256"] not in seen_hashes:
                        seen_hashes.append(k["sha256"])

                        r["notes"].append(
                            f"Very close in size to known file {k['filename']} but the "
                            "hash differs, which may mean a modified copy (a lead, not proof)."
                        )

        file_hash = r["sha256"]

        if file_hash in duplicates:
            others = []

            for name in duplicates[file_hash]:
                if name != r["filename"]:
                    others.append(name)

            if others:
                r["notes"].append("Identical content to: " + ", ".join(others) + ".")


def render_text(results, duplicates, problems):
    # Builds the report as one string so the console and TXT file match exactly

    known = 0
    unknown = 0
    errors = 0

    for r in results:
        if r["status"] == "KNOWN":
            known += 1
        elif r["status"] == "UNKNOWN":
            unknown += 1
        elif r["status"] == "ERROR":
            errors += 1

    lines = []

    lines.append("FILE TRIAGE REPORT")
    lines.append("=" * 60)
    lines.append(f"Files: {len(results)} (KNOWN: {known}, UNKNOWN: {unknown}, ERRORS: {errors})")
    lines.append("")

    lines.append("KEY FINDINGS")
    lines.append(f"- {unknown + errors} file(s) need attention")
    lines.append(f"- {len(duplicates)} duplicate group(s) found")

    if problems:
        lines.append(f"- {len(problems)} problem(s) with reference data")

    lines.append("")

    lines.append("FILE DETAILS (highest priority first)")

    for r in results:
        lines.append(f"{r['filename']} [{r['status']} | priority: {r['priority']}]")
        lines.append(f"    Extension: {r['extension']}")
        lines.append(f"    Size: {r['size_bytes']} bytes")
        lines.append(f"    Modified: {r['last_modified']}")
        lines.append(f"    SHA-256: {r['sha256']}")

        for note in r["notes"]:
            lines.append(f"    Note: {note}")

    lines.append("")

    lines.append("DUPLICATES (same hash)")

    if duplicates:
        for h, names in duplicates.items():
            lines.append(f"{', '.join(names)} ({h})")
    else:
        lines.append("No duplicates found.")

    if problems:
        lines.append("")
        lines.append("REFERENCE DATA PROBLEMS")

        for p in problems:
            lines.append("- " + p)

    lines.append("")
    lines.append("WHAT A HASH MATCH DOES AND DOES NOT PROVE")
    lines.append("- A match proves the file is byte-for-byte identical to a catalogued file.")
    lines.append("- It does NOT prove the file is safe; known malware also has hashes.")
    lines.append("- No match does NOT prove a file is malicious; it is just not catalogued.")
    lines.append("- Changing one byte gives a completely different hash, so modified")
    lines.append("  versions of known files are missed (false negatives).")
    lines.append("- A hash cannot show what a file does. It is supporting evidence only.")

    return "\n".join(lines)


def save_reports(results, duplicates, problems, text, out_dir):

    os.makedirs(out_dir, exist_ok=True)

    text_path = os.path.join(out_dir, "triage_report.txt")

    with open(text_path, "w", encoding="utf-8") as f:
        f.write(text + "\n")

    fields = ["filename", "extension", "size_bytes", "last_modified",
              "sha256", "status", "priority", "label", "notes"]

    csv_path = os.path.join(out_dir, "triage_report.csv")

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()

        for r in results:
            row = {
                "filename": r["filename"],
                "extension": r["extension"],
                "size_bytes": r["size_bytes"],
                "last_modified": r["last_modified"],
                "sha256": r["sha256"],
                "status": r["status"],
                "priority": r["priority"],
                "label": r["label"],
                # notes is a list, so join it into one CSV cell
                "notes": " | ".join(r["notes"])
            }

            writer.writerow(row)

    json_path = os.path.join(out_dir, "triage_report.json")

    with open(json_path, "w", encoding="utf-8") as f:
        report = {
            "files": results,
            "duplicates": duplicates,
            "reference_problems": problems
        }

        json.dump(report, f, indent=2)


def sort_priority(r):
    # Sort key: errors first, then unknown, then known; by filename within each
    return (PRIORITY[r["status"]][1], r["filename"])


def main():

    p = argparse.ArgumentParser(description="Safe file triage and SHA-256 hash comparison (Option C).")

    p.add_argument("folder", nargs="?", default="samples", help="folder to triage (default: samples)")
    p.add_argument("-r", "--reference", help="reference CSV (default: hashes_reference.csv in the folder)")
    p.add_argument("-o", "--output", default="reports", help="output folder for reports")

    args = p.parse_args()

    if not os.path.isdir(args.folder):
        sys.exit("[ERROR] '" + args.folder + "' is not a folder.")

    reference_path = args.reference

    # Default to the reference CSV inside the folder being scanned
    if not reference_path:
        reference_path = os.path.join(args.folder, "hashes_reference.csv")

    reference, problems = load_reference(reference_path)

    for msg in problems:
        print("[WARNING] " + msg)

    try:
        names = os.listdir(args.folder)
        names.sort()
    except OSError as err:
        sys.exit("[ERROR] Cannot read folder: " + str(err))

    # Real files only: skip sub-folders and the reference CSV
    paths = []

    for name in names:
        path = os.path.join(args.folder, name)

        if os.path.isfile(path) and name.lower() not in SKIP_CSV:
            paths.append(path)

    if not paths:
        sys.exit("[ERROR] No files found.")

    results = []

    for path in paths:
        result = analyse_file(path, reference)
        results.append(result)

    duplicates = find_duplicates(results)

    add_notes(results, duplicates)

    results.sort(key=sort_priority)

    text = render_text(results, duplicates, problems)

    print(text)

    try:
        save_reports(results, duplicates, problems, text, args.output)
        print("\nReports saved in '" + args.output + "'")
    except OSError as err:
        sys.exit("[ERROR] Could not save reports: " + str(err))


# Only run main() when the file is executed directly
if __name__ == "__main__":
    main()
