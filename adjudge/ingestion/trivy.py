"""Adapter for Trivy JSON output (vulnerabilities, misconfigurations, secrets)."""

from __future__ import annotations

import json
from pathlib import Path

from adjudge.ingestion.base import ParsedFile
from adjudge.models import Finding, Provenance, Severity


class TrivyAdapter:
    tool_name = "trivy"

    def sniff(self, path: Path, head: str) -> bool:
        if "SchemaVersion" not in head and "ArtifactName" not in head:
            return False
        try:
            obj = json.loads(head)
        except json.JSONDecodeError:
            return '"SchemaVersion"' in head and '"Results"' in head
        return isinstance(obj, dict) and ("Results" in obj or "ArtifactName" in obj)

    def parse(self, path: Path, run_id: str) -> ParsedFile:
        result = ParsedFile(adapter=self.tool_name, path=str(path))
        try:
            doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (json.JSONDecodeError, ValueError):
            result.malformed += 1
            return result

        artifact = doc.get("ArtifactName") or ""
        for res in doc.get("Results", []):
            target = res.get("Target") or artifact
            for v in res.get("Vulnerabilities", []) or []:
                result.record_count += 1
                result.findings.append(self._vuln(v, target, run_id, path))
            for m in res.get("Misconfigurations", []) or []:
                result.record_count += 1
                result.findings.append(self._misconfig(m, target, run_id, path))
            for s in res.get("Secrets", []) or []:
                result.record_count += 1
                result.findings.append(self._secret(s, target, run_id, path))
        return result

    def _prov(self, path: Path, ref: str) -> list[Provenance]:
        return [Provenance(source_tool=self.tool_name, source_file=str(path), raw_ref=ref)]

    def _vuln(self, v, target, run_id, path) -> Finding:
        vid = v.get("VulnerabilityID", "unknown")
        cwe = (v.get("CweIDs") or [None])[0]
        fixed = v.get("FixedVersion")
        pkg = v.get("PkgName", "")
        return Finding(
            run_id=run_id,
            title=str(v.get("Title") or vid),
            severity=Severity.normalize(v.get("Severity")),
            vuln_class=str(cwe or vid),
            target=str(target),
            location=f"{pkg}@{v.get('InstalledVersion', '')}" if pkg else None,
            description=str(v.get("Description") or ""),
            evidence=f"{vid} in {pkg} {v.get('InstalledVersion', '')}",
            remediation=f"Upgrade {pkg} to {fixed}" if fixed else None,
            provenance=self._prov(path, vid),
        )

    def _misconfig(self, m, target, run_id, path) -> Finding:
        mid = m.get("ID", "misconfig")
        return Finding(
            run_id=run_id,
            title=str(m.get("Title") or mid),
            severity=Severity.normalize(m.get("Severity")),
            vuln_class=str(mid),
            target=str(target),
            description=str(m.get("Description") or ""),
            evidence=str(m.get("Message") or ""),
            remediation=str(m.get("Resolution") or "") or None,
            provenance=self._prov(path, mid),
        )

    def _secret(self, s, target, run_id, path) -> Finding:
        rule = s.get("RuleID", "secret")
        # Never propagate the raw secret into a finding; reference it by rule + location.
        return Finding(
            run_id=run_id,
            title=f"Exposed secret: {s.get('Title') or rule}",
            severity=Severity.normalize(s.get("Severity") or "high"),
            vuln_class="secret.exposed",
            target=str(target),
            location=f"line {s.get('StartLine')}" if s.get("StartLine") else None,
            description="A secret was detected in the artifact.",
            evidence=f"rule={rule} category={s.get('Category', '')}",
            provenance=self._prov(path, rule),
        )
