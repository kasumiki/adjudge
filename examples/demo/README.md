# Demo inputs

Real sample scanner output used by the README demo. Try it:

```bash
adjudge triage examples/demo/scan.jsonl examples/demo/semgrep.sarif -o report.md
```

`scan.jsonl` is nuclei JSONL (with a duplicate finding and a destructive SQLi);
`semgrep.sarif` is a SARIF code finding. Triage dedupes, classifies, and labels them;
an opt-in `adjudge verify <run-id> --scope <hosts>` then confirms the safe ones.
