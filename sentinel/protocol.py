"""Opt-in local packet metadata analysis."""
from collections import Counter, deque
from threading import Lock
from datetime import datetime, timezone
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QComboBox, QPushButton, QCheckBox, QTableWidget, QTableWidgetItem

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
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(['UTC TIME','PROTOCOL','SOURCE','DESTINATION','SRC PORT','DST PORT','BYTES'])
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.setAlternatingRowColors(True)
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
                self.interfaces.addItem(str(iface.description or iface.name), iface)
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

    def render(self):
        with self.lock:
            rows, counts, size = list(reversed(self.rows)), self.counts.copy(), self.total_bytes
        total = sum(counts.values())
        self.summary.setText(f'{total:,} packets • {size:,} bytes | ' + ' | '.join(f'{k}: {v} ({100*v/max(total,1):.1f}%)' for k,v in counts.most_common()))
        self.table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, value in enumerate(row):
                self.table.setItem(r,c,QTableWidgetItem(value))
        if self.capture is not None:
            if not self.capture.running:
                error = getattr(self.capture, 'exception', None)
                self.stop()
                self.status.setText('Capture ended: ' + str(error or 'Check interface and permissions'))
            else:
                self.status.setText('Capturing • latest 500 metadata records')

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
