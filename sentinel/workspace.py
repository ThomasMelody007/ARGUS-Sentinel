"""Offline interactive intelligence workspace."""
from collections import Counter
from PySide6.QtWidgets import QWidget,QVBoxLayout,QHBoxLayout,QLabel,QPushButton,QPlainTextEdit,QComboBox,QLineEdit
from .intelligence import explain

class IntelligencePage(QWidget):
    def __init__(self, security, protocol):
        super().__init__()
        self.security = security
        self.protocol = protocol
        layout = QVBoxLayout(self)
        title = QLabel('ARGUS AI')
        title.setObjectName('heading')
        layout.addWidget(title)
        note = QLabel('Offline rule-based assistant • cached observations and local packet metadata • no cloud AI')
        note.setWordWrap(True)
        layout.addWidget(note)
        controls = QHBoxLayout()
        for label,query in [('Overview','overview'),('Review priorities','priorities'),('Traffic summary','traffic'),('Device review','device')]:
            button = QPushButton(label)
            button.clicked.connect(lambda checked=False,q=query:self.answer(q))
            controls.addWidget(button)
        layout.addLayout(controls)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output,1)
        self.query = QLineEdit()
        self.query.setPlaceholderText('Ask about devices, trust, services, traffic or priorities')
        self.query.returnPressed.connect(self.submit)
        row = QHBoxLayout()
        row.addWidget(self.query,1)
        ask = QPushButton('Ask ARGUS')
        ask.clicked.connect(self.submit)
        row.addWidget(ask)
        clear = QPushButton('Clear')
        clear.clicked.connect(self.output.clear)
        row.addWidget(clear)
        layout.addLayout(row)
        self.answer('overview')

    def submit(self):
        query = self.query.text().strip()
        if query:
            self.query.clear()
            self.answer(query)

    def answer(self,query):
        q = query.lower()
        devices = self.security.devices
        findings = self.security.findings
        if any(word in q for word in ('traffic','packet','protocol')):
            with self.protocol.lock:
                counts = self.protocol.counts.copy()
                size = self.protocol.total_bytes
                rows = list(self.protocol.rows)
            total = sum(counts.values())
            lines = [f'Capture session: {total:,} packets, {size:,} bytes.']
            if not total:
                lines.append('No captured packets. Start authorised capture in Protocol analysis.')
            for name,count in counts.most_common():
                lines.append(f'{name}: {count:,} ({100*count/max(total,1):.1f}%)')
            sources = Counter(row[2] for row in rows if row[2])
            lines.append('Most frequent source addresses in latest retained sample:')
            lines.extend(f'{ip}: {n} packets' for ip,n in sources.most_common(5))
            lines.append('Sample frequency is not a threat indicator or whole-network measurement.')
            response = '\n'.join(lines)
        elif any(word in q for word in ('priority','priorities','risk','warning')):
            order = {'Multiple MACs for IP':0,'IP/MAC association changed':1,'Multiple IPs for MAC':2,'Trust review':3,'Scope review':4}
            ranked = sorted(findings,key=lambda row:order.get(row[0],5))
            response = '\n'.join(f'{i+1}. {row[0]} — {row[1]}: {row[4]}' for i,row in enumerate(ranked[:30])) or 'No current review indicators.'
            response += '\nReview order is a heuristic, not a vulnerability or threat score.'
        elif any(word in q for word in ('device','trust')):
            response = f'{len(devices)} cached observations; {sum(d[9]=="Trusted" for d in devices)} manually trusted.\n'
            response += '\n'.join(f'{d[0]} — {d[6] or d[7] or "Unnamed"} — {d[9]}' for d in devices[:50])
            response += '\nUse Cybersecurity centre for individual profiles. Trust does not authenticate identity.'
        elif any(word in q for word in ('overview','summary','service','security','port')):
            response = explain(devices,findings,self.security.port_results)
        else:
            response = 'I support offline queries about overview, devices, trust, services, traffic and review priorities. I am not a general language model.'
        self.output.appendPlainText('YOU: '+query+'\nARGUS: '+response+'\n')
