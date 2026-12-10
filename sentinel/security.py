"""Observation-based security review; not a vulnerability scanner."""
import csv
from collections import defaultdict
from .indicators import review_observations
import socket
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QTableWidget, QTableWidgetItem, QHeaderView, QComboBox, QPushButton, QCheckBox, QFileDialog, QMessageBox
from PySide6.QtGui import QColor

PORTS = {22:'SSH', 80:'HTTP', 443:'HTTPS', 445:'SMB', 3389:'RDP', 8080:'HTTP alternate'}
def check_device(ip):
    results = []
    for port, service in PORTS.items():
        try:
            with socket.create_connection((ip, port), timeout=0.5):
                results.append((str(port), service, 'TCP connection accepted'))
        except OSError:
            results.append((str(port), service, 'Not confirmed open'))
    return results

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
        controls = QHBoxLayout()
        self.targets = QComboBox()
        controls.addWidget(self.targets,1)
        self.permission = QCheckBox('Authorised device')
        controls.addWidget(self.permission)
        self.scan = QPushButton('Check common TCP ports')
        self.scan.clicked.connect(self.start_check)
        controls.addWidget(self.scan)
        export = QPushButton('Export review CSV')
        export.clicked.connect(self.export)
        controls.addWidget(export)
        layout.addLayout(controls)
        self.result = QLabel('Select an authorised local device to check six common TCP ports.')
        self.result.setWordWrap(True)
        layout.addWidget(self.result)
        self.ports = QTableWidget(0,3)
        self.ports.setHorizontalHeaderLabels(['PORT','LIKELY SERVICE','OBSERVATION'])
        self.ports.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.ports.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.ports,1)
        self.executor = ThreadPoolExecutor(max_workers=1)
        self.future = None
        self.checked_ip = ''
        self.checked_at = ''
        self.port_results = []
        self.findings = []
        self.previous_devices = None
        self.previous_scope = None
        self.changes = []
        self.targets.currentIndexChanged.connect(lambda _: self.permission.setChecked(False))
        self.poll = QTimer(self)
        self.poll.timeout.connect(self.finish_check)

    def update_devices(self, devices):
        trusted = sum(d[9]=='Trusted' for d in devices)
        outside = sum(d[4]=='Outside current subnets' for d in devices)
        for label, value in zip(self.values,(len(devices),trusted,len(devices)-trusted,outside)):
            label.setText(str(value))
        previous = self.targets.currentText()
        self.targets.blockSignals(True)
        self.targets.clear()
        for d in devices:
            try:
                ip = ipaddress.IPv4Address(d[0])
                if d[4] != 'Outside current subnets' and any(ip in ipaddress.IPv4Network(net) for net in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
                    self.targets.addItem(str(ip))
            except ValueError:
                pass
        index = self.targets.findText(previous)
        if index >= 0:
            self.targets.setCurrentIndex(index)
        elif self.targets.currentText() != previous:
            self.permission.setChecked(False)
        self.targets.blockSignals(False)
        findings = []
        for d in devices:
            name = d[6] or d[7] or d[0]
            if d[9]!='Trusted':
                findings.append(('Trust review',d[0],name,d[9],'Verify identity in device inventory'))
            if d[4]=='Outside current subnets':
                findings.append(('Scope review',d[0],name,d[9],'Check whether cached entry is relevant'))
        scope = tuple(sorted({d[4] for d in devices if d[4] != 'Outside current subnets'}))
        current = [d for d in devices if d[4] != 'Outside current subnets']
        if self.previous_devices != current:
            self.changes = review_observations(current, self.previous_devices if scope == self.previous_scope else None)
            self.previous_devices = current
            self.previous_scope = scope
        findings.extend(self.changes)
        self.findings = findings
        self.summary.setText(f'{len(findings)} review indicators • manual trust is not authentication.')
        self.table.setRowCount(len(findings))
        for r,row in enumerate(findings):
            for c,value in enumerate(row):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                if c==0:
                    item.setForeground(QColor('#e8ac72'))
                self.table.setItem(r,c,item)

    def start_check(self):
        if self.future is not None or not self.permission.isChecked() or not self.targets.currentText():
            return
        self.checked_ip = self.targets.currentText()
        self.checked_at = datetime.now(timezone.utc).isoformat()
        self.permission.setChecked(False)
        self.scan.setEnabled(False)
        self.targets.setEnabled(False)
        self.port_results = []
        self.ports.setRowCount(0)
        self.result.setText('Checking '+self.checked_ip+' — TCP connections only.')
        self.future = self.executor.submit(check_device,self.checked_ip)
        self.poll.start(200)

    def finish_check(self):
        if self.future is None or not self.future.done():
            return
        self.poll.stop()
        try:
            self.port_results = self.future.result()
            self.ports.setRowCount(len(self.port_results))
            for r,row in enumerate(self.port_results):
                for c,value in enumerate(row):
                    self.ports.setItem(r,c,QTableWidgetItem(value))
            self.result.setText(self.checked_ip+' • '+self.checked_at+' • Open ports are not proof of vulnerabilities; service names are port-based hints.')
        except Exception as error:
            self.result.setText(str(error))
        finally:
            self.future = None
            self.scan.setEnabled(True)
            self.targets.setEnabled(True)

    def export(self):
        path,_ = QFileDialog.getSaveFileName(self,'Export security review','security-review.csv','CSV (*.csv)')
        if not path:
            return
        def safe(value):
            value = str(value)
            return "'"+value if value.startswith(('=','+','-','@','\t','\r')) else value
        try:
            with open(path,'w',newline='',encoding='utf-8') as file:
                writer = csv.writer(file)
                writer.writerow(['Indicator','IP','Device','Trust','Recommended review'])
                writer.writerows([[safe(v) for v in row] for row in self.findings])
                writer.writerow([])
                writer.writerow(['Checked IP','UTC','Port','Likely service','Observation'])
                writer.writerows([[self.checked_ip,self.checked_at,*row] for row in self.port_results])
        except OSError as error:
            QMessageBox.warning(self,'Export failed',str(error))
