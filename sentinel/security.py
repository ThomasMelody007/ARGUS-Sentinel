"""Observation-based security review; not a vulnerability scanner."""
from PySide6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QTableWidget, QTableWidgetItem, QHeaderView
from PySide6.QtGui import QColor

class SecurityPage(QWidget):
    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        title = QLabel('CYBERSECURITY CENTRE')
        title.setObjectName('heading')
        layout.addWidget(title)
        note = QLabel('Review cached network observations. Indicators are not proof of threats or vulnerabilities.')
        note.setWordWrap(True)
        layout.addWidget(note)
        metrics = QHBoxLayout()
        self.values = []
        for name in ('Cached devices','Trusted','Needs review','Outside subnets'):
            col = QVBoxLayout()
            label = QLabel(name)
            label.setObjectName('subtitle')
            col.addWidget(label)
            value = QLabel('0')
            value.setObjectName('metricValue')
            col.addWidget(value)
            metrics.addLayout(col,1)
            self.values.append(value)
        layout.addLayout(metrics)
        self.summary = QLabel('Run network discovery to populate observations.')
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)
        self.table = QTableWidget(0,5)
        self.table.setHorizontalHeaderLabels(['INDICATOR','IP','DEVICE','TRUST','RECOMMENDED REVIEW'])
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table,1)

    def update_devices(self, devices):
        trusted = sum(d[9]=='Trusted' for d in devices)
        outside = sum(d[4]=='Outside current subnets' for d in devices)
        for label, value in zip(self.values,(len(devices),trusted,len(devices)-trusted,outside)):
            label.setText(str(value))
        findings = []
        for d in devices:
            name = d[6] or d[7] or d[0]
            if d[9]!='Trusted':
                findings.append(('Trust review',d[0],name,d[9],'Verify identity in device inventory'))
            if d[4]=='Outside current subnets':
                findings.append(('Scope review',d[0],name,d[9],'Check whether cached entry is relevant'))
        self.summary.setText(f'{len(findings)} review indicators • manual trust is not authentication.')
        self.table.setRowCount(len(findings))
        for r,row in enumerate(findings):
            for c,value in enumerate(row):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                if c==0:
                    item.setForeground(QColor('#e8ac72'))
                self.table.setItem(r,c,item)
