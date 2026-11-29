# File_Hash_Triage_Scripting_Project
Scripting for cybersecurity project, option C, File Hash Triage

## What it does
The code goes through every file in the samples folder, ignoring the reference CSV, and records the filename, extension, size, last-modified time and SHA-256 hash. It loads the CSV of known hashes and labels each file KNOWN, UNKNOWN or ERROR (files that can't be read are flagged as ERROR). It also finds duplicate files (identical hashes, even with different names) and flags any UNKNOWN file within 5 bytes in size of a KNOWN file with the same extension. This may signal a modified copy of a known file, but it is only a lead for review, not proof.

## Requirements
Built using Python 3.13 with the standard library only, no packages to install.

## Input files
- `samples/` folder containing the sample files
- `samples/hashes_reference.csv` (the reference hashes)

## How to run
Run these from the folder containing `triage.py`. The first two commands do the same thing, because the default folder is `samples`.

```
python triage.py
python triage.py samples
```

To choose the reference file and the output folder:

```
python triage.py samples -r samples/hashes_reference.csv -o reports
```

## Output
The results are printed to the console and saved in the `reports/` folder as `triage_report.txt`, `triage_report.csv` and `triage_report.json`. For each file the report shows its details, its SHA-256 hash, whether it is KNOWN, UNKNOWN or ERROR, and a priority (LOW, REVIEW or CHECK) saying what to do next, with a short note explaining why. Duplicate files are listed in their own section.
