"""Observation-based security review; not a vulnerability scanner."""
import csv
from .security_history import record, recent, latest_check
from .intelligence import explain
from collections import defaultdict
from .indicators import review_observations
import socket
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QTableWidget, QTableWidgetItem, QHeaderView, QComboBox, QPushButton, QCheckBox, QFileDialog, QMessageBox, QDialog, QGridLayout, QScrollArea, QPlainTextEdit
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
        self.profiles = QComboBox()
        profile_controls = QHBoxLayout()
        profile_controls.addWidget(self.profiles,1)
        profile = QPushButton('Inspect security profile')
        profile.clicked.connect(self.inspect_profile)
        profile_controls.addWidget(profile)
        layout.addLayout(profile_controls)
        extra = QHBoxLayout()
        for label, callback in [('Security history',self.show_history),('ARGUS AI',self.show_intelligence),('Export history CSV',self.export_history)]:
            button = QPushButton(label)
            button.clicked.connect(callback)
            extra.addWidget(button)
        layout.addLayout(extra)
        self.logged_findings = set()
        self.devices = []
        self.service_history = {}
        self.check_identity = None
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
        self.devices = list(devices)
        selected = self.profiles.currentData()
        self.profiles.clear()
        for d in self.devices:
            self.profiles.addItem(f'{d[6] or d[7] or d[0]} — {d[0]}', (d[0],d[1]))
        index = self.profiles.findData(selected)
        if index >= 0:
            self.profiles.setCurrentIndex(index)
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
        current_findings = set(findings)
        try:
            for row in sorted(current_findings-self.logged_findings):
                record('Review indicator',row[1],'',row)
            self.logged_findings = current_findings
        except Exception as error:
            self.result.setText('History write failed: '+str(error))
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
        matches = [d for d in self.devices if d[0] == self.checked_ip]
        self.check_identity = (matches[0][0],matches[0][1]) if len(matches) == 1 and matches[0][1] else None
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
            if self.check_identity is not None:
                if len(self.service_history) >= 500 and self.check_identity not in self.service_history:
                    self.service_history.pop(next(iter(self.service_history)))
                self.service_history[self.check_identity] = (self.checked_at, list(self.port_results))
                try:
                    record('Service check',*self.check_identity,self.port_results)
                except Exception as error:
                    QMessageBox.warning(self,'History write failed',str(error))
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

    def inspect_profile(self):
        key = self.profiles.currentData()
        device = next((d for d in self.devices if (d[0],d[1]) == key), None)
        if device is None:
            QMessageBox.information(self,'Security profile','Run network discovery and select a device first.')
            return
        d = device
        dialog = QDialog(self)
        dialog.setWindowTitle('Device security profile')
        dialog.resize(760,650)
        layout = QVBoxLayout(dialog)
        heading = QLabel(d[6] or d[7] or d[0])
        heading.setTextFormat(Qt.TextFormat.PlainText)
        heading.setObjectName('heading')
        layout.addWidget(heading)
        subtitle = QLabel('Security profile — '+d[0])
        subtitle.setObjectName('subtitle')
        layout.addWidget(subtitle)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        body = QWidget()
        content = QVBoxLayout(body)
        scroll.setWidget(body)
        layout.addWidget(scroll,1)
        grid = QGridLayout()
        pairs = [('IP address',d[0]),('MAC address',d[1]),('Manufacturer',d[7]),('Category',d[8]),('Subnet',d[4]),('Trust classification',d[9])]
        for i,(label,value) in enumerate(pairs):
            caption = QLabel(label)
            caption.setObjectName('subtitle')
            field = QLabel(value or 'Not recorded')
            field.setTextFormat(Qt.TextFormat.PlainText)
            field.setWordWrap(True)
            field.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            grid.addWidget(caption,i,0)
            grid.addWidget(field,i,1)
        content.addLayout(grid)
        content.addWidget(QLabel('REVIEW INDICATORS'))
        findings = [row for row in self.findings if d[0] in row[1].split(', ')]
        for row in findings:
            label = QLabel(row[0]+' — '+row[4])
            label.setTextFormat(Qt.TextFormat.PlainText)
            label.setWordWrap(True)
            label.setStyleSheet('color: #e8ac72; background: transparent;')
            content.addWidget(label)
        if not findings:
            content.addWidget(QLabel('No current review indicators. This does not establish safety.'))
        content.addWidget(QLabel('OBSERVED TCP SERVICES'))
        record = self.service_history.get((d[0],d[1]))
        if not record:
            try:
                record = latest_check(d[0],d[1])
            except Exception as error:
                content.addWidget(QLabel('History unavailable: '+str(error)))
        if record:
            checked_at, ports = record
            content.addWidget(QLabel('Last check (UTC): '+checked_at))
            table = QTableWidget(len(ports),3)
            table.setHorizontalHeaderLabels(['PORT','LIKELY SERVICE','OBSERVATION'])
            table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            table.verticalHeader().hide()
            table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
            table.setMinimumHeight(220)
            for r,row in enumerate(ports):
                for c,value in enumerate(row):
                    table.setItem(r,c,QTableWidgetItem(value))
            content.addWidget(table)
        else:
            content.addWidget(QLabel('No matching service check recorded.'))
        note = QLabel('Review device identity, disable unnecessary services and keep software updated. Cached identity and port-based service hints are not verified. Results may be stale.')
        note.setWordWrap(True)
        note.setObjectName('subtitle')
        content.addWidget(note)
        content.addStretch()
        close = QPushButton('Close')
        close.clicked.connect(dialog.accept)
        layout.addWidget(close)
        dialog.exec()

    def show_intelligence(self):
        dialog = QDialog(self)
        dialog.setWindowTitle('ARGUS AI — offline analysis')
        dialog.resize(720,520)
        layout = QVBoxLayout(dialog)
        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setPlainText(explain(self.devices,self.findings,self.port_results))
        layout.addWidget(text)
        close = QPushButton('Close')
        close.clicked.connect(dialog.accept)
        layout.addWidget(close)
        dialog.exec()

    def show_history(self):
        try:
            rows = recent()
        except Exception as error:
            QMessageBox.warning(self,'History unavailable',str(error))
            return
        dialog = QDialog(self)
        dialog.setWindowTitle('Security history — latest 500 records')
        dialog.resize(900,600)
        layout = QVBoxLayout(dialog)
        table = QTableWidget(len(rows),5)
        table.setHorizontalHeaderLabels(['UTC','TYPE','IP','MAC','DETAILS'])
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for r,row in enumerate(rows):
            for c,value in enumerate(row):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                table.setItem(r,c,item)
        layout.addWidget(table)
        close = QPushButton('Close')
        close.clicked.connect(dialog.accept)
        layout.addWidget(close)
        dialog.exec()

    def export_history(self):
        path,_ = QFileDialog.getSaveFileName(self,'Export recent security history','security-history.csv','CSV (*.csv)')
        if not path:
            return
        try:
            rows = recent()
            with open(path,'w',newline='',encoding='utf-8') as file:
                writer = csv.writer(file)
                writer.writerow(['UTC','Type','IP','MAC','Details'])
                writer.writerows([[("'"+v if v.startswith(('=','+','-','@')) else v) for v in row] for row in rows])
        except Exception as error:
            QMessageBox.warning(self,'Export failed',str(error))
