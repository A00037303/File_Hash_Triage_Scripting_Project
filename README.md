# File_Hash_Triage_Scripting_Project
Scripting for cybersecurity project, option C, File Hash Triage

# What it does
The code goes through every file in the samples folder, ignoring the csv and records the name, size and a SHA-256 hash. Files that cant be read are flagged as ERROR. It loads the CSV of known hashes and labels each file KNOWN, UNKNOWN or ERROR. It also finds dupes and flags any UNKNOWN files that are very similar in size to a KNOWN file. Signaling possible manipulation of code.

# Requirements
Built using Python 3.13 with the standard library only, no packages to install.

# Input files
samples/ folder and hashes_reference.csv

## How to run
python triage.py
python triage.py samples
python triage.py samples -r samples/hashes_reference.csv -o reports


## Output
The CSV file labeled report shows important information like the SHA256 key and whether or not the key is known or not, and what to do, such as if its a low priority or a review is required.
