"""Local interface counters only; no packet capture."""
import time
import csv
from datetime import datetime, timezone
from collections import deque
import psutil
from PySide6.QtCore import QTimer, Qt, QPointF
from PySide6.QtGui import QPainter, QColor, QPen, QPolygonF
from PySide6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QComboBox, QPushButton, QFileDialog, QMessageBox, QGridLayout

def rate(previous, current, elapsed):
    if elapsed <= 0 or current < previous:
        return 0.0
    return (current - previous) / elapsed

def size(value):
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
        if value < 1024 or unit == 'TiB':
            return f'{value:.1f} {unit}'
        value /= 1024

class TrafficGraph(QWidget):
    def __init__(self):
        super().__init__()
        self.samples = deque(maxlen=120)
        self.setMinimumHeight(220)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), QColor('#121e2b'))
        left, top = 75, 20
        width, height = max(1, self.width()-95), max(1, self.height()-50)
        peak = max(1024, max((max(s) for s in self.samples), default=0))
        for i in range(5):
            y = top + height*i/4
            painter.setPen(QPen(QColor('#273b50')))
            painter.drawLine(QPointF(left,y), QPointF(left+width,y))
            painter.setPen(QColor('#90a8c1'))
            painter.drawText(QPointF(5,y+4), size(peak*(1-i/4))+'/s')
        for index, color in enumerate(('#65ce91','#6999c8')):
            points = QPolygonF([QPointF(left+width*(119-len(self.samples)+1+j)/119, top+height*(1-s[index]/peak)) for j,s in enumerate(self.samples)])
            painter.setPen(QPen(QColor(color),2))
            if len(points)>1:
                painter.drawPolyline(points)
        painter.setPen(QColor('#90a8c1'))
        painter.drawText(QPointF(left,top+height+20),'Recent samples (up to 120)')

class TrafficPage(QWidget):
    def __init__(self):
        super().__init__()
        self.previous = None
        self.previous_time = None
        layout = QVBoxLayout(self)
        heading = QLabel('TRAFFIC INTELLIGENCE')
        heading.setObjectName('heading')
        layout.addWidget(heading)
        layout.addWidget(QLabel('Local computer interface traffic — not whole-network or per-device traffic.'))
        controls = QHBoxLayout()
        self.interface = QComboBox()
        controls.addWidget(self.interface,1)
        refresh = QPushButton('Refresh interfaces')
        refresh.clicked.connect(self.refresh_interfaces)
        controls.addWidget(refresh)
        self.toggle = QPushButton('Start traffic monitoring')
        self.toggle.clicked.connect(self.toggle_monitor)
        controls.addWidget(self.toggle)
        layout.addLayout(controls)
        metrics = QHBoxLayout()
        self.values = []
        for label in ('Download rate','Upload rate','Total received','Total sent'):
            column = QVBoxLayout()
            caption = QLabel(label)
            caption.setObjectName('subtitle')
            column.addWidget(caption)
            value = QLabel('—')
            value.setObjectName('metricValue')
            column.addWidget(value)
            self.values.append(value)
            metrics.addLayout(column,1)
        layout.addLayout(metrics)
        stats = QGridLayout()
        self.stats = []
        for i, title in enumerate(('Session received', 'Session sent', 'Average download', 'Average upload', 'Peak download', 'Peak upload', 'Packets received', 'Packets sent')):
            caption = QLabel(title)
            caption.setObjectName('subtitle')
            value = QLabel('—')
            stats.addWidget(caption, (i//4)*2, i%4)
            stats.addWidget(value, (i//4)*2+1, i%4)
            self.stats.append(value)
        layout.addLayout(stats)
        export = QPushButton('Export recent samples (CSV)')
        export.clicked.connect(self.export_csv)
        layout.addWidget(export)
        legend = QLabel('Download (green)   •   Upload (blue)')
        layout.addWidget(legend)
        self.graph = TrafficGraph()
        layout.addWidget(self.graph,1)
        self.status = QLabel('Stopped • top totals are OS counters; session statistics reset on start or interface refresh.')
        layout.addWidget(self.status)
        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self.sample)
        self.interface.currentIndexChanged.connect(self.reset)
        self.refresh_interfaces()

    def refresh_interfaces(self):
        selected = self.interface.currentText()
        self.interface.blockSignals(True)
        self.interface.clear()
        try:
            self.interface.addItems(sorted(psutil.net_io_counters(pernic=True)))
        except Exception as error:
            self.status.setText(str(error))
        index = self.interface.findText(selected)
        if index >= 0:
            self.interface.setCurrentIndex(index)
        self.interface.blockSignals(False)
        self.reset()

    def reset(self, *_):
        self.previous = None
        self.previous_time = None
        self.totals = [0, 0, 0, 0]
        self.peaks = [0.0, 0.0]
        self.elapsed = 0.0
        self.records = deque(maxlen=3600)
        for value in self.stats:
            value.setText('—')
        self.graph.samples.clear()
        self.graph.update()
        for value in self.values:
            value.setText('—')

    def toggle_monitor(self):
        if self.timer.isActive():
            self.timer.stop()
            self.toggle.setText('Start traffic monitoring')
            self.status.setText('Stopped')
        else:
            self.reset()
            self.toggle.setText('Stop traffic monitoring')
            self.timer.start()
            self.sample()

    def export_csv(self):
        if not self.records:
            QMessageBox.information(self, 'Export traffic', 'No samples recorded yet.')
            return
        path, _ = QFileDialog.getSaveFileName(self, 'Export traffic', 'traffic.csv', 'CSV files (*.csv)')
        if not path:
            return
        try:
            with open(path, 'w', newline='', encoding='utf-8') as file:
                writer = csv.writer(file)
                writer.writerow(['utc_time','interface','interval_seconds','received_bytes','sent_bytes','received_packets','sent_packets','download_bytes_per_second','upload_bytes_per_second'])
                writer.writerows(self.records)
        except OSError as error:
            QMessageBox.warning(self, 'Export failed', str(error))

    def sample(self):
        try:
            counter = psutil.net_io_counters(pernic=True).get(self.interface.currentText())
            if counter is None:
                self.previous = self.previous_time = None
                self.status.setText('Interface unavailable; refresh interfaces.')
                return
            now = time.monotonic()
            current = (counter.bytes_recv, counter.bytes_sent, counter.packets_recv, counter.packets_sent)
            if self.previous is not None:
                elapsed = now-self.previous_time
                if elapsed <= 0 or any(b < a for a,b in zip(self.previous,current)):
                    self.previous, self.previous_time = current, now
                    self.status.setText('Counter reset; interval skipped.')
                    return
                delta = [b-a for a,b in zip(self.previous,current)]
                rates = tuple(d/elapsed for d in delta[:2])
                self.elapsed += elapsed
                self.totals = [a+b for a,b in zip(self.totals,delta)]
                self.peaks = [max(a,b) for a,b in zip(self.peaks,rates)]
                self.records.append((datetime.now(timezone.utc).isoformat(), self.interface.currentText(), elapsed, *delta, *rates))
                stats = [size(v) for v in self.totals[:2]] + [size(v/self.elapsed)+'/s' for v in self.totals[:2]] + [size(v)+'/s' for v in self.peaks] + [f'{v:,}' for v in self.totals[2:]]
                for label, value in zip(self.stats, stats):
                    label.setText(value)
                self.graph.samples.append(rates)
                for label, value in zip(self.values[:2], rates):
                    label.setText(size(value)+'/s')
            self.previous, self.previous_time = current, now
            for label,value in zip(self.values[2:],current):
                label.setText(size(value))
            self.graph.update()
            self.status.setText('Monitoring • local traffic included; export retains latest 3,600 samples.')
        except Exception as error:
            self.previous = self.previous_time = None
            self.status.setText('Sampling failed: '+str(error))
