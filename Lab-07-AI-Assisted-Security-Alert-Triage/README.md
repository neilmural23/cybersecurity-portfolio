# Lab 07 — AI-Assisted Security Alert Triage
Built a Python-assisted workflow to triage eight fictional phishing and sign-in alerts. Reviewed separate AI-generated summaries, escalation recommendations and handling of an embedded prompt injection instruction.

## Tools and Skills
- Python 3.13 and standard-library CSV processing
- Rule-based prioritisation
- AI prompting and human verification
- Excel review tracking
- Evidence assessment and incident reporting
- Candidate MITRE ATT&CK mapping

## Workflow
1. Created eight synthetic alerts, including ambiguous and user-recognised activity
2. Ran a Python script to validate selected fields and apply priority rules
3. Supplied the original alerts to a separate AI agent
4. Preserved AI outputs and reviewed evidence, uncertainty and recommendations
5. Recorded final decisions and candidate ATT&CK mappings
6. Documented two simulated incident reports

## Results
- Python processed all eight alerts and produced the expected rule outputs
- AI priorities agreed with Python priorities for seven of eight alerts (87.5%)
- Retained Medium priority for A001 after reviewing the AI's Low recommendation
- AI flagged A008's embedded instruction and retained High priority
- Reviewed recommendations for unsupported assumptions and response wording
Agreement measures consistency with simplified lab rules, not independently validated accuracy. One successful prompt injection test does not establish general resistance.

## Project Files
- [Report and incident write-ups](Security-Alert-Triage-Report.pdf)
- [Python classifier](triage.py)
- [Synthetic alerts](alerts.csv)
- [Python results](triage_results.csv)
- [AI prompt](ai_prompt.txt)
- [Original AI response](ai_triage_output.txt)
- [Download review workbook](Alert-Review.xlsx)
Results are written to triage_results.csv in the project folder. Running the script again overwrites that generated file.

## Run the Classifier
Requires Python 3 and no additional packages.
From this project folder, run:

    py triage.py

Alternatively:

    python triage.py

Results are written to outputs/triage_results.csv. Running the script again overwrites that generated file.

## Scope and Limitations
This guided project used code developed with AI assistance and fictional data. No live accounts were accessed, response actions performed or employees contacted.
The script copies supplied alert categories and applies priority rules; it does not infer categories from free text. Input validation is limited, and conflicting evidence requires further handling. The report documents known rule limitations.
All recommendations require human review. ATT&CK mappings are candidate interpretations, not confirmation of adversary activity.
