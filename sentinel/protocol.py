"""Opt-in local packet metadata analysis."""
import csv
from PySide6.QtGui import QColor, QPainter
from PySide6.QtCore import QRectF
from collections import Counter, deque
from threading import Lock
from datetime import datetime, timezone
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QComboBox, QPushButton, QCheckBox, QTableWidget, QTableWidgetItem, QHeaderView, QLineEdit, QFileDialog, QMessageBox

COLORS = {'TCP':'#6999c8','UDP':'#65ce91','ARP':'#e8ac72','ICMP':'#e879a8','ICMPv6':'#e879a8','IPv4':'#a78bfa','IPv6':'#a78bfa','Other':'#94a3b8'}
SERVICES = {('TCP','443'):'HTTPS',('TCP','80'):'HTTP',('TCP','22'):'SSH',('TCP','53'):'DNS',('UDP','53'):'DNS',('UDP','443'):'QUIC / HTTPS',('UDP','1900'):'SSDP',('UDP','5353'):'mDNS',('UDP','67'):'DHCP',('UDP','68'):'DHCP'}
def service(row):
    return SERVICES.get((row[1],row[5]), SERVICES.get((row[1],row[4]), '—'))

class Distribution(QWidget):
    def __init__(self):
        super().__init__()
        self.counts = {}
        self.setFixedHeight(24)
    def paintEvent(self, event):
        painter = QPainter(self)
        total = sum(self.counts.values())
        painter.fillRect(self.rect(), QColor('#23374c'))
        x = 0.0
        for proto, count in self.counts.items():
            width = self.width()*count/max(total,1)
            painter.fillRect(QRectF(x,0,width,self.height()), QColor(COLORS.get(proto,'#94a3b8')))
            x += width

class ProtocolPage(QWidget):
    def __init__(self):
        super().__init__()
        self.capture = None
        self.lock = Lock()
        self.rows = deque(maxlen=500)
        self.counts = Counter()
        self.total_bytes = 0
        layout = QVBoxLayout(self)
        title = QLabel('PROTOCOL ANALYSIS')
        title.setObjectName('heading')
        layout.addWidget(title)
        layout.addWidget(QLabel('Visible local interface traffic • no payload retention'))
        controls = QHBoxLayout()
        self.interfaces = QComboBox()
        controls.addWidget(self.interfaces, 1)
        refresh = QPushButton('Refresh interfaces')
        refresh.clicked.connect(self.refresh)
        controls.addWidget(refresh)
        self.button = QPushButton('Start capture')
        self.button.clicked.connect(self.toggle)
        controls.addWidget(self.button)
        layout.addLayout(controls)
        self.permission = QCheckBox('I have permission to capture traffic on this interface')
        self.permission.toggled.connect(lambda enabled: None if enabled else self.stop())
        layout.addWidget(self.permission)
        self.summary = QLabel('No packets recorded')
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)
        self.distribution = Distribution()
        layout.addWidget(self.distribution)
        filters = QHBoxLayout()
        self.filter = QComboBox()
        self.filter.addItems(['All protocols', *COLORS])
        filters.addWidget(self.filter)
        self.search = QLineEdit()
        self.search.setPlaceholderText('Search IP, port or service')
        filters.addWidget(self.search, 1)
        self.pause = QCheckBox('Pause display')
        filters.addWidget(self.pause)
        export = QPushButton('Export CSV')
        export.clicked.connect(self.export_csv)
        filters.addWidget(export)
        layout.addLayout(filters)
        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels(['UTC TIME','PROTOCOL','SOURCE','DESTINATION','SRC PORT','DST PORT','BYTES','LIKELY SERVICE'])
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.setAlternatingRowColors(True)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        for column in (2,3):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.Stretch)
        self.table.cellDoubleClicked.connect(self.inspect)
        self.filter.currentIndexChanged.connect(self.render)
        self.search.textChanged.connect(self.render)
        self.pause.toggled.connect(self.render)
        layout.addWidget(self.table, 1)
        self.status = QLabel('Stopped. Npcap required on Windows.')
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.render)
        self.refresh()

    def refresh(self):
        if self.capture is not None:
            return
        self.interfaces.clear()
        try:
            from scapy.all import conf
            for iface in conf.ifaces.values():
                recommended = iface == conf.iface
                self.interfaces.addItem(str(iface.description or iface.name) + (' (default route)' if recommended else ''), iface)
                if recommended:
                    self.interfaces.setCurrentIndex(self.interfaces.count()-1)
        except Exception as error:
            self.status.setText(str(error))

    def toggle(self):
        if self.capture is not None:
            self.stop()
            return
        if not self.permission.isChecked() or self.interfaces.currentData() is None:
            self.status.setText('Select an interface and confirm permission first.')
            return
        try:
            from scapy.all import AsyncSniffer, conf, IP, IPv6, TCP, UDP, ICMP, ARP
            if not conf.use_pcap:
                raise RuntimeError('Install Npcap and restart Sentinel.')
            self.pause.setChecked(False)
            with self.lock:
                self.rows.clear()
                self.counts.clear()
                self.total_bytes = 0
            def receive(packet):
                proto, src, dst, sport, dport = 'Other', '', '', '', ''
                if IP in packet:
                    proto, src, dst = 'IPv4', packet[IP].src, packet[IP].dst
                elif IPv6 in packet:
                    proto, src, dst = 'IPv6', packet[IPv6].src, packet[IPv6].dst
                elif ARP in packet:
                    proto, src, dst = 'ARP', packet[ARP].psrc, packet[ARP].pdst
                if TCP in packet:
                    proto, sport, dport = 'TCP', str(packet[TCP].sport), str(packet[TCP].dport)
                elif UDP in packet:
                    proto, sport, dport = 'UDP', str(packet[UDP].sport), str(packet[UDP].dport)
                elif ICMP in packet:
                    proto = 'ICMP'
                elif IPv6 in packet and packet[IPv6].nh == 58:
                    proto = 'ICMPv6'
                length = len(packet)
                with self.lock:
                    self.rows.append((datetime.now(timezone.utc).strftime('%H:%M:%S'), proto, src, dst, sport, dport, str(length)))
                    self.counts[proto] += 1
                    self.total_bytes += length
            self.capture = AsyncSniffer(iface=self.interfaces.currentData(), store=False, promisc=False, prn=receive)
            self.capture.start()
            self.interfaces.setEnabled(False)
            self.button.setText('Stop capture')
            self.timer.start(1000)
            self.status.setText('Starting capture')
        except Exception as error:
            self.stop()
            self.status.setText(str(error))

    def inspect(self, row, column):
        fields = []
        for c in range(self.table.columnCount()):
            item = self.table.item(row,c)
            fields.append(self.table.horizontalHeaderItem(c).text()+': '+(item.text() if item else ''))
        QMessageBox.information(self,'Packet metadata','\n'.join(fields)+'\n\nService is inferred from port numbers, not verified.')

    def export_csv(self):
        with self.lock:
            rows = list(self.rows)
        path, _ = QFileDialog.getSaveFileName(self,'Export latest 500 packets','packets.csv','CSV (*.csv)')
        if path:
            try:
                with open(path,'w',newline='',encoding='utf-8') as file:
                    writer = csv.writer(file)
                    writer.writerow(['utc_time','protocol','source','destination','src_port','dst_port','bytes','likely_service'])
                    writer.writerows([(*row,service(row)) for row in rows])
            except OSError as error:
                QMessageBox.warning(self,'Export failed',str(error))

    def render(self, *_):
        with self.lock:
            rows, counts, size = list(reversed(self.rows)), self.counts.copy(), self.total_bytes
        total = sum(counts.values())
        self.summary.setText(f'{total:,} packets • {size:,} bytes | ' + ' | '.join(f'{k}: {v} ({100*v/max(total,1):.1f}%)' for k,v in counts.most_common()))
        self.distribution.counts = counts
        self.distribution.update()
        if not self.pause.isChecked():
            selected = self.filter.currentText()
            query = self.search.text().strip().lower()
            rows = [(*row,service(row)) for row in rows if (selected == 'All protocols' or row[1] == selected) and query in ' '.join((*row,service(row))).lower()]
            self.table.setUpdatesEnabled(False)
            try:
                self.table.setRowCount(len(rows))
                for r, row in enumerate(rows):
                    for c, value in enumerate(row):
                        item = QTableWidgetItem(value)
                        item.setToolTip(value)
                        if c == 1:
                            item.setForeground(QColor(COLORS.get(value,'#94a3b8')))
                        self.table.setItem(r,c,item)
            finally:
                self.table.setUpdatesEnabled(True)
        if self.capture is not None:
            if not self.capture.running:
                error = getattr(self.capture, 'exception', None)
                self.stop()
                self.status.setText('Capture ended: ' + str(error or 'Check interface and permissions'))
            else:
                self.status.setText('Capturing • latest 500 metadata records • ' + ('display paused' if self.pause.isChecked() else 'live display'))

    def stop(self):
        self.timer.stop()
        capture = self.capture
        if capture is not None:
            try:
                if capture.running:
                    capture.stop(join=True)
            except Exception as error:
                self.status.setText('Stop failed: ' + str(error))
                self.timer.start(1000)
                return
        self.capture = None
        self.button.setText('Start capture')
        self.interfaces.setEnabled(True)
        self.status.setText('Stopped')
