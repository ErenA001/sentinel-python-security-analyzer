export const PRESENTATION_SLIDES = [
  { eyebrow: 'INTRODUCTION', title: 'From source code to security intelligence' },
  { eyebrow: '01 / ARCHITECTURE', title: 'One pipeline. Multiple security lenses.' },
  { eyebrow: '02 / LIVE WALKTHROUGH', title: 'Watch a real static scan happen.' },
  { eyebrow: '03 / EVIDENCE', title: 'Findings you can inspect and verify.' },
  { eyebrow: '04 / AI ASSISTANCE', title: 'Explain the risk. Keep the human in control.' },
  { eyebrow: '05 / TRUST BOUNDARIES', title: 'Useful signals. Honest limitations.' },
];

export const DEMO_STAGES = [
  { title: 'Validate input', detail: 'Accept the source and enforce request limits.' },
  { title: 'Parse with Python AST', detail: 'Build a syntax tree without importing or executing the file.' },
  { title: 'Run security checks', detail: 'Apply custom rules and the optional Bandit scanner.' },
  { title: 'Check types and normalize', detail: 'Keep mypy diagnostics separate and merge duplicate findings.' },
  { title: 'Save the result', detail: 'Persist findings and scan metadata in local SQLite.' },
];

// Deliberately unsafe teaching fixture. It contains no real credentials and is
// submitted only to the local analyzer endpoint; the source is never executed.
export const DEMO_SOURCE = `import hashlib
import pickle
import requests
import subprocess
import yaml

API_KEY = "SENTINEL_DEMO_ONLY_NOT_A_REAL_SECRET"
user_input = "demo-user"
result = eval(user_input)
subprocess.run("echo " + user_input, shell=True)
query = "SELECT * FROM users WHERE name = '%s'" % user_input
cursor.execute(query)
pickle.loads(serialized_data)
yaml.load(serialized_yaml, Loader=yaml.Loader)
hashlib.md5(user_input.encode()).hexdigest()
requests.get("https://example.invalid", verify=False)
`;

export const AI_SUMMARY_PROMPT = `Create an executive security summary of this Python security scan. Use these headings: EXECUTIVE SUMMARY, RISK OVERVIEW, TOP PRIORITIES, RECOMMENDED ACTION PLAN, and LIMITATIONS. Report the supplied severity counts accurately, prioritize critical and high findings, explain that static-analysis findings are indicators rather than proof of exploitability, and do not invent details that are not in the scan context.`;
