# Lab 04 — Hashing and File Integrity
Used Windows PowerShell to investigate how SHA-256 hashes can detect changes to a file.

## Objective
Compare hashes before and after modifying a text file, verify repeatability and explain what the results establish

## Tool
Windows PowerShell — Get-FileHash

## Investigation
- Calculated a baseline SHA-256 hash for a fictional access-record file
- Modified the file and confirmed that its hash changed
- Recalculated the hash without further changes and confirmed that it stayed the same
- Observed that SHA-256 output remains 256 bits long
- Explained why hash comparisons require a trusted baseline
- Distinguished integrity checking from encryption and confidentiality

## Report
[Read the full report](Hashing-File-Integrity-Analysis.pdf)

## Scope
This guided exercise used a locally created text file containing fictional employee access details.

## Limitations
A hash mismatch detects a change relative to the baseline. It does not identify who changed the file or whether the change was authorised. A matching hash alone does not establish that a file is safe.
