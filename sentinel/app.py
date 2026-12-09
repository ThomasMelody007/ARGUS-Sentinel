"""ARGUS Sentinel Windows desktop dashboard."""
from __future__ import annotations

import sys
from datetime import datetime

from PySide6.QtCore import QObject, QThread, Signal, Slot, Qt, QSettings, QTimer
from PySide6.QtWidgets import (
    QApplication, QLabel, QMainWindow, QPushButton, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QHBoxLayout, QWidget, QHeaderView,
    QMessageBox, QLineEdit, QProgressBar, QCheckBox, QInputDialog, QFileDialog, QSpinBox, QDialog, QSystemTrayIcon, QStyle,
)

from . import __version__
from .scanner import Device, discover
from .storage import save_devices, read_history, record_changes, recent_changes
from .network import interfaces, mac_type, local_interfaces, subnet_status, ip_sort_key, identity_hint


from .vendors import VendorRegistry, category_hint
from .vendor_update import update_registry


class VendorWorker(QObject):
    finished = Signal(object)

    @Slot()
    def run(self):
        try:
            self.finished.emit(update_registry())
        except Exception as error:
            self.finished.emit((0, 0, [str(error)]))


class IPItem(QTableWidgetItem):
    def __lt__(self, other):
        return ip_sort_key(self.text()) < ip_sort_key(other.text())


class ScannerWorker(QObject):
    finished = Signal(object)
    failed = Signal(str)

    @Slot()
    def run(self) -> None:
        try:
            devices = discover()
            save_devices(devices)
            self.finished.emit(devices)
        except Exception as error:
            self.failed.emit(str(error))


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"ARGUS Sentinel | v{__version__}")
        self.resize(1250, 700)
        self.thread: QThread | None = None
        self.worker: ScannerWorker | None = None
        self.closing = False
        self.settings = QSettings('ARGUS Intelligence', 'Sentinel')
        self.vendors = VendorRegistry()
        self.previous = None
        self.previous_scope = None
        self.alerted = set()
        self.tray = QSystemTrayIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon), self)
        self.tray.setToolTip('ARGUS Sentinel')
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.start_scan)

        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)
        heading = QLabel("ARGUS SENTINEL")
        heading.setObjectName("heading")
        subtitle = QLabel("Intelligence through observation.  •  Local network discovery")
        subtitle.setObjectName("subtitle")
        layout.addWidget(heading)
        layout.addWidget(subtitle)
        toolbar = QHBoxLayout()
        self.summary = QLabel("No scan performed")
        self.scan_button = QPushButton("Refresh devices")
        self.scan_button.clicked.connect(self.start_scan)
        toolbar.addWidget(self.summary)
        toolbar.addStretch()
        self.vendor_button = QPushButton('Import vendor CSV')
        self.vendor_button.clicked.connect(self.import_vendors)
        toolbar.addWidget(self.vendor_button)
        self.update_button = QPushButton('Update vendor database')
        self.update_button.clicked.connect(self.update_vendors)
        toolbar.addWidget(self.update_button)
        toolbar.addWidget(self.scan_button)
        layout.addLayout(toolbar)
        monitor = QHBoxLayout()
        self.monitor_button = QPushButton('Start monitoring')
        self.monitor_button.clicked.connect(self.toggle_monitor)
        self.interval = QSpinBox()
        self.interval.setRange(5, 300)
        self.interval.setValue(self.settings.value('monitor/interval', 30, type=int))
        self.interval.setSuffix(' s')
        self.interval.valueChanged.connect(self.change_interval)
        self.events = QLabel('Monitoring stopped')
        monitor.addWidget(self.monitor_button)
        monitor.addWidget(self.interval)
        monitor.addWidget(self.events, 1)
        history_button = QPushButton('Activity history')
        history_button.clicked.connect(self.show_history)
        monitor.addWidget(history_button)
        trust_button = QPushButton('Set device trust')
        trust_button.clicked.connect(self.set_trust)
        monitor.addWidget(trust_button)
        layout.addLayout(monitor)
        self.alerts = QCheckBox('Desktop alerts for new untrusted cache entries')
        self.alerts.setChecked(False)
        self.alerts.toggled.connect(self.toggle_alerts)
        layout.addWidget(self.alerts)
        self.alert_status = QLabel('Desktop alerts disabled')
        layout.addWidget(self.alert_status)
        self.network_label = QLabel(interfaces())
        self.network_label.setWordWrap(True)
        layout.addWidget(self.network_label)
        self.search = QLineEdit()
        self.search.setPlaceholderText('Filter by IP, MAC, vendor, name or subnet…')
        self.search.textChanged.connect(self.filter_rows)
        layout.addWidget(self.search)
        self.current_only = QCheckBox('Current subnets only')
        self.current_only.toggled.connect(lambda _: self.filter_rows(self.search.text()))
        layout.addWidget(self.current_only)

        self.table = QTableWidget(0, 10)
        self.table.setHorizontalHeaderLabels(["IP ADDRESS", "MAC ADDRESS", "DISCOVERY SOURCE", "MAC TYPE", "SUBNET", "IDENTITY HINT", "CUSTOM NAME", "REGISTERED VENDOR", "CATEGORY", "TRUST"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for col, width in enumerate((130, 150, 145, 150, 175, 190, 130, 180, 130, 110)):
            self.table.setColumnWidth(col, width)
        self.table.setColumnHidden(2, True)
        self.table.setColumnHidden(3, True)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.cellDoubleClicked.connect(self.device_details)
        layout.addWidget(self.table)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.hide()
        layout.addWidget(self.progress)
        self.status = QLabel("Windows ARP cache discovery • Does not probe or monitor traffic")
        self.status.setObjectName("subtitle")
        layout.addWidget(self.status)
        self.setCentralWidget(root)
        self.setStyleSheet("""
            QMainWindow, QWidget { background: #0d141f; color: #e5edf7; font: 11pt 'Segoe UI'; }
            QLabel#heading { font-size: 23pt; font-weight: 700; color: #e7f1ff; }
            QLabel#subtitle { color: #90a8c1; }
            QPushButton { background: #356fa5; border: 0; border-radius: 8px; padding: 11px 17px; font-weight: 600; }
            QPushButton:hover { background: #4487c1; }
            QPushButton:disabled { background: #334458; color: #9cafc2; }
            QTableWidget { background: #121e2b; alternate-background-color: #19293a; border: 1px solid #273b50; gridline-color: #273b50; }
            QHeaderView::section { background: #23374c; color: #dceafb; padding: 9px; border: 0; }
        """)
        self.table.setAlternatingRowColors(True)

    def change_interval(self, value):
        self.timer.setInterval(value * 1000)
        self.settings.setValue('monitor/interval', value)

    def toggle_alerts(self, enabled):
        if enabled and QSystemTrayIcon.isSystemTrayAvailable() and QSystemTrayIcon.supportsMessages():
            self.tray.show()
            self.alert_status.setText('Desktop alerts enabled; delivery depends on Windows settings')
        elif enabled:
            self.alert_status.setText('Desktop alerts unavailable; cache changes still shown in app')
        else:
            self.tray.hide()
            self.alert_status.setText('Desktop alerts disabled')

    def toggle_monitor(self):
        if self.timer.isActive():
            self.timer.stop()
            self.monitor_button.setText('Start monitoring')
            self.events.setText('Monitoring stopped')
        else:
            self.previous = None
            self.alerted.clear()
            self.timer.start(self.interval.value() * 1000)
            self.monitor_button.setText('Stop monitoring')
            self.events.setText('Monitoring cached observations')
            self.start_scan()

    def start_scan(self) -> None:
        if self.thread is not None or self.closing:
            return
        self.scan_button.setEnabled(False)
        self.vendor_button.setEnabled(False)
        self.update_button.setEnabled(False)
        self.progress.show()
        self.status.setText("Reading local Windows ARP cache…")
        self.thread = QThread(self)
        self.worker = ScannerWorker()
        self.worker.moveToThread(self.thread)
        self.thread.started.connect(self.worker.run)
        self.worker.finished.connect(self.scan_done)
        self.worker.failed.connect(self.scan_failed)
        self.worker.finished.connect(self.thread.quit)
        self.worker.failed.connect(self.thread.quit)
        self.thread.finished.connect(self.worker.deleteLater)
        self.thread.finished.connect(self.thread.deleteLater)
        self.thread.finished.connect(self.thread_done)
        self.thread.start()

    @Slot(object)
    def scan_done(self, devices: list[Device]) -> None:
        if self.closing:
            return
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(devices))
        entries = local_interfaces()
        if self.timer.isActive():
            current_keys = {(d.ip, d.mac) for d in devices if subnet_status(d.ip, entries) != 'Outside current subnets'}
            scope = tuple(sorted(str(iface.network) for _, iface in entries))
            if self.previous is not None and scope == self.previous_scope:
                try:
                    record_changes(current_keys - self.previous, self.previous - current_keys, '|'.join(scope))
                except Exception as error:
                    self.status.setText(str(error))
                candidates = {mac for ip, mac in current_keys - self.previous if self.settings.value('trust/' + mac, 'Unknown', type=str) != 'Trusted'} - self.alerted
                if self.alerts.isChecked() and candidates:
                    self.alerted.update(candidates)
                    message = f'{len(candidates)} untrusted MAC address(es) newly observed in cache. Review device inventory.'
                    self.alert_status.setText(message)
                    if self.tray.isVisible():
                        self.tray.showMessage('ARGUS Sentinel', message, QSystemTrayIcon.MessageIcon.Information, 5000)
                self.events.setText(f'Cache changes: {len(current_keys - self.previous)} appeared | {len(self.previous - current_keys)} absent')
            else:
                self.alerted.clear()
                self.events.setText(f'Baseline: {len(current_keys)} cached observations')
            self.previous = current_keys
            self.previous_scope = scope
        for row, device in enumerate(devices):
            for column, value in enumerate((device.ip, device.mac, device.source, mac_type(device.mac), subnet_status(device.ip, entries), identity_hint(device.mac), self.settings.value('names/' + device.mac, '', type=str), self.vendors.lookup(device.mac), category_hint(device.mac, subnet_status(device.ip, entries)), self.settings.value('trust/' + device.mac, 'Unknown', type=str))):
                item = IPItem(value) if column == 0 else QTableWidgetItem(value)
                item.setToolTip(value)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self.table.setItem(row, column, item)
        self.table.setSortingEnabled(True)
        self.filter_rows(self.search.text())
        self.network_label.setText(interfaces())
        current = sum(subnet_status(d.ip, entries) != "Outside current subnets" for d in devices)
        self.summary.setText(f"{len(devices)} cached | {current} current subnet | {len(devices)-current} outside")
        self.status.setText(f"Refreshed at {datetime.now().strftime('%H:%M:%S')} — results are not a complete network scan")

    @Slot()
    def update_vendors(self):
        if self.thread is not None or self.closing:
            return
        self.scan_button.setEnabled(False)
        self.vendor_button.setEnabled(False)
        self.update_button.setEnabled(False)
        self.progress.show()
        self.status.setText('Downloading official IEEE registries…')
        self.thread = QThread(self)
        self.worker = VendorWorker()
        self.worker.moveToThread(self.thread)
        self.thread.started.connect(self.worker.run)
        self.worker.finished.connect(self.vendor_done)
        self.worker.finished.connect(self.thread.quit)
        self.thread.finished.connect(self.worker.deleteLater)
        self.thread.finished.connect(self.thread.deleteLater)
        self.thread.finished.connect(self.thread_done)
        self.thread.start()

    @Slot(object)
    def vendor_done(self, result):
        count, completed, errors = result
        self.vendors = VendorRegistry()
        self.table.setSortingEnabled(False)
        for row in range(self.table.rowCount()):
            mac = self.table.item(row, 1).text()
            value = self.vendors.lookup(mac)
            self.table.item(row, 7).setText(value)
            self.table.item(row, 7).setToolTip(value)
        self.table.setSortingEnabled(True)
        self.filter_rows(self.search.text())
        self.status.setText(f'Vendor database: {len(self.vendors.entries)} prefixes; {completed}/3 registries updated')
        if errors and not self.closing:
            QMessageBox.warning(self, 'Vendor update incomplete', '\n'.join(errors))

    @Slot()
    def import_vendors(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Import IEEE registry CSV', '', 'CSV files (*.csv)')
        if not path:
            return
        try:
            count = self.vendors.import_csv(path)
        except (OSError, ValueError) as error:
            QMessageBox.warning(self, 'Vendor import failed', str(error))
            return
        QMessageBox.information(self, 'Vendor registry', f'{count} prefixes imported. Refresh to apply.')
        self.start_scan()

    def set_trust(self):
        row = self.table.currentRow()
        if row < 0:
            return
        mac = self.table.item(row, 1).text()
        value, ok = QInputDialog.getItem(self, 'Device trust', 'Manual label for this MAC (not authentication):', ['Unknown', 'Trusted', 'Review'], 0, False)
        if ok:
            self.settings.setValue('trust/' + mac, value)
            self.table.setSortingEnabled(False)
            for r in range(self.table.rowCount()):
                if self.table.item(r, 1).text() == mac:
                    self.table.item(r, 9).setText(value)
                    self.table.item(r, 9).setToolTip(value)
            self.table.setSortingEnabled(True)
            self.filter_rows(self.search.text())

    def show_history(self):
        dialog = QDialog(self)
        dialog.setWindowTitle('Cached observation activity — latest 500 events')
        dialog.resize(900, 450)
        layout = QVBoxLayout(dialog)
        layout.addWidget(QLabel('Cache changes are not proof of connectivity. Times are UTC.'))
        table = QTableWidget(0, 5)
        table.setHorizontalHeaderLabels(['UTC TIME', 'EVENT', 'IP', 'MAC', 'SUBNET SCOPE'])
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        try:
            rows = recent_changes()
        except Exception as error:
            QMessageBox.warning(self, 'History unavailable', str(error))
            return
        table.setRowCount(len(rows))
        for r, values in enumerate(rows):
            for c, value in enumerate(values):
                table.setItem(r, c, QTableWidgetItem(value))
        table.resizeColumnsToContents()
        layout.addWidget(table)
        dialog.exec()

    @Slot(int, int)
    def device_details(self, row, column):
        values = [self.table.item(row, c).text() for c in range(self.table.columnCount())]
        details = '\n'.join(self.table.horizontalHeaderItem(c).text() + ': ' + value for c, value in enumerate(values))
        history = read_history(values[0], values[1])
        if history:
            details += '\nFirst cached observation (UTC): ' + history[0] + '\nLast cached observation (UTC): ' + history[1]
        name, accepted = QInputDialog.getText(self, 'Device details / custom name', details + '\n\nLocal custom name:', text=values[6])
        if accepted:
            self.settings.setValue('names/' + values[1], name.strip())
            self.table.setSortingEnabled(False)
            for r in range(self.table.rowCount()):
                if self.table.item(r, 1).text() == values[1]:
                    self.table.item(r, 6).setText(name.strip())
                    self.table.item(r, 6).setToolTip(name.strip())
            self.table.setSortingEnabled(True)
            self.filter_rows(self.search.text())

    @Slot(str)
    def filter_rows(self, query: str) -> None:
        query = query.casefold().strip()
        for row in range(self.table.rowCount()):
            values = [self.table.item(row, col) for col in range(self.table.columnCount())]
            outside = values[4] is not None and values[4].text() == "Outside current subnets"
            matches = any(query in item.text().casefold() for item in values if item is not None)
            self.table.setRowHidden(row, not matches or (self.current_only.isChecked() and outside))

    @Slot(str)
    def scan_failed(self, message: str) -> None:
        if self.closing:
            return
        if not self.timer.isActive():
            QMessageBox.warning(self, "Discovery failed", message)
        else:
            self.events.setText('Refresh failed; previous baseline retained')
        self.status.setText("Discovery failed — check permissions and retry")

    @Slot()
    def thread_done(self) -> None:
        self.thread = None
        self.worker = None
        self.scan_button.setEnabled(True)
        self.vendor_button.setEnabled(True)
        self.update_button.setEnabled(True)
        self.progress.hide()
        if self.closing:
            self.close()

    def closeEvent(self, event) -> None:
        self.timer.stop()
        self.tray.hide()
        if self.thread is not None:
            self.closing = True
            self.status.setText("Waiting for discovery to finish before closing…")
            event.ignore()
            return
        super().closeEvent(event)


def main() -> int:
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    window.start_scan()
    return app.exec()
