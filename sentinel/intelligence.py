"""Explainable offline rule-based assistant, not a language model."""
from collections import Counter

def explain(devices, findings, ports):
    lines = ['ARGUS AI — Local rule-based analysis', '', f'{len(devices)} cached device observations; {len(findings)} review indicators.']
    if not devices:
        lines.append('Run network discovery first. No observations is not evidence of safety.')
    for kind,count in Counter(row[0] for row in findings).most_common():
        lines.append(f'{kind}: {count}.')
        advice = next(row[4] for row in findings if row[0]==kind)
        lines.append('Recommended check: '+advice)
    if ports:
        accepted = [row[0]+' ('+row[1]+')' for row in ports if row[2]=='TCP connection accepted']
        lines.append('Latest service check: '+(', '.join(accepted) if accepted else 'No accepted connections confirmed'))
        lines.append('Verify whether these services are needed; port labels do not verify software or vulnerabilities.')
    lines.append('Cached entries can be stale. These rules do not establish compromise or safety.')
    return '\n'.join(lines)
