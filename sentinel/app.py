"""ARGUS Sentinel Windows desktop dashboard."""
from __future__ import annotations

import sys
from datetime import datetime

from PySide6.QtCore import QObject, QThread, Signal, Slot, Qt, QSettings, QTimer
from PySide6.QtWidgets import (
    QApplication, QLabel, QMainWindow, QPushButton, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QHBoxLayout, QWidget, QHeaderView,
    QMessageBox, QLineEdit, QProgressBar, QCheckBox, QInputDialog, QFileDialog, QSpinBox, QDialog, QSystemTrayIcon, QStyle, QStackedWidget, QListWidget, QFrame,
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
        shell = QWidget()
        outer = QHBoxLayout(shell)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        sidebar = QWidget()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(205)
        nav = QVBoxLayout(sidebar)
        nav.setContentsMargins(12, 20, 12, 16)
        nav.setSpacing(18)
        brand = QLabel("ARGUS\nINTELLIGENCE")
        brand.setObjectName("brand")
        nav.addWidget(brand)
        self.navigation = QListWidget()
        self.navigation.setObjectName('navigation')
        self.navigation.setSpacing(3)
        self.navigation.addItems(["Dashboard", "Device inventory", "Activity centre", "Network overview", "Settings"])
        nav.addWidget(self.navigation, 1)
        nav.addWidget(QLabel("SENTINEL  /  v" + __version__))
        outer.addWidget(sidebar)
        self.pages = QStackedWidget()
        outer.addWidget(self.pages, 1)
        dashboard = QWidget()
        dash = QVBoxLayout(dashboard)
        dash.setContentsMargins(24, 24, 24, 24)
        dash.setSpacing(18)
        dash.addWidget(heading)
        dash.addWidget(subtitle)
        cards = QHBoxLayout()
        cards.setSpacing(24)
        self.metrics = []
        for label in ("Cached entries", "Current subnet", "Outside subnet", "Trusted entries"):
            frame = QFrame()
            frame.setObjectName("metric")
            card = QVBoxLayout(frame)
            card.setContentsMargins(0, 12, 0, 12)
            caption = QLabel(label)
            caption.setObjectName('subtitle')
            card.addWidget(caption)
            value = QLabel("—")
            value.setObjectName("metricValue")
            card.addWidget(value)
            self.metrics.append(value)
            cards.addWidget(frame)
        dash.addLayout(cards)
        separator = QFrame()
        separator.setObjectName('separator')
        separator.setFixedHeight(1)
        dash.addWidget(separator)
        dash.addWidget(self.summary)
        dash.addWidget(self.events)
        dash.addWidget(self.alert_status)
        dash.addStretch()
        self.pages.addWidget(dashboard)
        inventory = QWidget()
        inv = QVBoxLayout(inventory)
        inv.addWidget(QLabel("DEVICE INVENTORY"))
        inv.setContentsMargins(24, 20, 24, 20)
        inv.setSpacing(12)
        filters = QHBoxLayout()
        filters.addWidget(self.search, 1)
        filters.addWidget(self.current_only)
        filters.addWidget(trust_button)
        inv.addLayout(filters)
        inv.addWidget(self.table, 1)
        self.table.setColumnHidden(5, True)
        self.table.setColumnHidden(8, True)
        self.pages.addWidget(inventory)
        activity = QWidget()
        act = QVBoxLayout(activity)
        act.addWidget(QLabel("ACTIVITY CENTRE  •  Latest 500 cached events (UTC)"))
        self.activity_table = QTableWidget(0, 5)
        self.activity_table.setHorizontalHeaderLabels(["UTC TIME", "EVENT", "IP", "MAC", "SUBNET"])
        self.activity_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        act.addWidget(history_button)
        act.addWidget(self.activity_table, 1)
        self.pages.addWidget(activity)
        network = QWidget()
        net = QVBoxLayout(network)
        net.addWidget(QLabel("NETWORK OVERVIEW"))
        net.addWidget(self.network_label)
        net.addWidget(QLabel("Observed subnet groups — not physical topology"))
        self.network_groups = QListWidget()
        net.addWidget(self.network_groups, 1)
        self.pages.addWidget(network)
        settings = QWidget()
        settings_layout = QVBoxLayout(settings)
        settings_layout.addWidget(QLabel("SETTINGS"))
        settings_layout.addWidget(self.vendor_button)
        settings_layout.addWidget(self.update_button)
        settings_layout.addWidget(self.alerts)
        for button in (self.vendor_button, self.update_button):
            button.setMaximumWidth(260)
        settings_layout.addStretch()
        self.pages.addWidget(settings)
        # Shared controls remain available regardless of the selected page.
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(16, 16, 16, 12)
        controls = QHBoxLayout()
        self.scan_button.setObjectName('primary')
        controls.addWidget(self.scan_button)
        controls.addWidget(self.monitor_button)
        controls.addWidget(self.interval)
        controls.addStretch()
        content_layout.addLayout(controls)
        content_layout.addWidget(self.pages, 1)
        content_layout.addWidget(self.progress)
        content_layout.addWidget(self.status)
        outer.removeWidget(self.pages)
        outer.addWidget(content, 1)
        self.navigation.currentRowChanged.connect(self.pages.setCurrentIndex)
        self.navigation.currentRowChanged.connect(lambda index: self.refresh_activity() if index == 2 else None)
        self.navigation.setCurrentRow(0)
        self.setCentralWidget(shell)
        root.deleteLater()
        self.setStyleSheet("""
            QMainWindow, QWidget { background: #14171c; color: #e0e5ec; font: 10pt 'Segoe UI'; }
            QWidget#sidebar { background: #101318; border-right: 1px solid #282e37; }
            QLabel { background: transparent; }
            QLabel#brand { font-size: 15pt; font-weight: 650; padding: 8px; color: #f1f4f8; }
            QLabel#heading { font-size: 25pt; font-weight: 600; color: #f1f4f8; }
            QLabel#subtitle { color: #929eae; }
            QFrame#metric { background: transparent; border: none; }
            QLabel#metricValue { font-size: 29pt; font-weight: 500; color: #f1f4f8; }
            QFrame#separator { background: #303640; border: none; }
            QListWidget { background: transparent; border: none; outline: none; }
            QListWidget::item { padding: 9px 12px; border-radius: 5px; }
            QListWidget::item:hover { background: #20262f; }
            QListWidget::item:selected { background: #252f3e; color: #a9ccff; }
            QPushButton { background: #222832; border: 1px solid #343d49; border-radius: 5px; padding: 7px 13px; font-weight: 500; }
            QPushButton:hover { background: #303a48; }
            QPushButton#primary { background: #345b88; border-color: #345b88; color: #ffffff; }
            QPushButton#primary:hover { background: #426e9e; }
            QPushButton:disabled { background: #1b2028; color: #697583; }
            QLineEdit, QSpinBox { background: #1b2028; border: 1px solid #343d49; border-radius: 5px; padding: 6px 9px; selection-background-color: #345b88; }
            QLineEdit:focus, QSpinBox:focus { border-color: #779ac4; }
            QTableWidget { background: #171b21; alternate-background-color: #1b2027; border: none; selection-background-color: #293b51; selection-color: #ffffff; }
            QHeaderView::section { background: #20252d; color: #a8b3c2; padding: 8px; border: none; border-bottom: 1px solid #343d49; font-size: 9pt; }
            QScrollBar:vertical { background: #14171c; width: 10px; }
            QScrollBar::handle:vertical { background: #3a4553; min-height: 24px; border-radius: 4px; }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
            QProgressBar { border: none; background: #222832; max-height: 4px; }
            QProgressBar::chunk { background: #779ac4; }
        """)
        for table in (self.table, self.activity_table):
            table.setAlternatingRowColors(True)
            table.setShowGrid(False)
            table.verticalHeader().hide()
            table.verticalHeader().setDefaultSectionSize(34)

    def refresh_activity(self):
        try:
            rows = recent_changes()
        except Exception as error:
            self.status.setText("Activity unavailable: " + str(error))
            return
        self.activity_table.setRowCount(len(rows))
        for row, values in enumerate(rows):
            for col, value in enumerate(values):
                self.activity_table.setItem(row, col, QTableWidgetItem(value))
        self.activity_table.resizeColumnsToContents()

    def refresh_metrics(self):
        rows = self.table.rowCount()
        current = sum(self.table.item(r, 4).text() != "Outside current subnets" for r in range(rows))
        trusted = sum(self.table.item(r, 9).text() == "Trusted" for r in range(rows))
        for label, value in zip(self.metrics, (rows, current, rows-current, trusted)):
            label.setText(str(value))
        self.network_groups.clear()
        groups = {}
        for r in range(rows):
            group = self.table.item(r, 4).text()
            groups[group] = groups.get(group, 0) + 1
        for group, count in sorted(groups.items()):
            self.network_groups.addItem(f"{group} — {count} cached entries")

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
        self.refresh_metrics()
        if self.pages.currentIndex() == 2:
            self.refresh_activity()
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
            self.refresh_metrics()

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
