"""Inspect existing authorised capture files without transmitting packets."""
from PySide6.QtWidgets import QWidget,QVBoxLayout,QLabel,QPushButton,QFileDialog,QTableWidget,QTableWidgetItem,QHeaderView,QMessageBox,QPlainTextEdit,QLineEdit
from PySide6.QtCore import Qt

class CaptureReview(QWidget):
    def __init__(self):
        super().__init__()
        layout=QVBoxLayout(self)
        title=QLabel('CAPTURE FILE REVIEW')
        title.setObjectName('heading')
        layout.addWidget(title)
        self.status=QLabel('Open an authorised PCAP or PCAPNG file. First 500 packets retained in memory for inspection and export.')
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        button=QPushButton('Open capture file')
        button.clicked.connect(self.load)
        layout.addWidget(button)
        self.search=QLineEdit()
        self.search.setPlaceholderText('Filter packet headers or layers')
        self.search.textChanged.connect(self.filter)
        layout.addWidget(self.search)
        self.packets=[]
        self.source_path=None
        export=QPushButton('Export filtered capture as PCAP')
        export.clicked.connect(self.export_pcap)
        layout.addWidget(export)
        self.table=QTableWidget(0,4)
        self.table.setHorizontalHeaderLabels(['NUMBER','LENGTH','LAYERS','SUMMARY'])
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table,1)
        self.table.cellDoubleClicked.connect(self.inspect)
    def load(self):
        path,_=QFileDialog.getOpenFileName(self,'Open authorised capture','','Capture files (*.pcap *.pcapng *.cap)')
        if not path:
            return
        try:
            from scapy.all import PcapReader,IP,IPv6,TCP,UDP
            from itertools import islice
            rows=[]
            packets=[]
            with PcapReader(path) as reader:
                for i,p in enumerate(islice(reader,500),1):
                    packets.append(p)
                    ip=p.getlayer(IP) or p.getlayer(IPv6)
                    transport=p.getlayer(TCP) or p.getlayer(UDP)
                    summary=f'{ip.src} → {ip.dst}' if ip is not None else 'Non-IP packet'
                    if transport is not None:
                        summary+=f' | {transport.sport} → {transport.dport}'
                    rows.append((str(i),str(len(p)), ' / '.join(layer.__name__ for layer in p.layers()),summary))
            self.packets=packets
            self.source_path=path
            self.table.setRowCount(len(rows))
            for r,row in enumerate(rows):
                for c,v in enumerate(row):
                    item=QTableWidgetItem(v)
                    item.setToolTip(v)
                    self.table.setItem(r,c,item)
            self.filter(self.search.text())
            self.status.setText(f'{len(rows)} packet headers reviewed; limited to first 500. Double-click to inspect header fields. Export includes original payloads.')
        except Exception as error:
            QMessageBox.warning(self,'Capture review failed',str(error))

    def filter(self,query):
        for r in range(self.table.rowCount()):
            self.table.setRowHidden(r,not any(query.lower() in self.table.item(r,c).text().lower() for c in range(4)))

    def inspect(self,row,column):
        if row>=len(self.packets):
            return
        from scapy.all import IP,IPv6,TCP,UDP,Ether,ARP,ICMP
        packet=self.packets[row]
        lines=[]
        for cls in (Ether,IP,IPv6,TCP,UDP,ARP,ICMP):
            layer=packet.getlayer(cls)
            if layer is None:
                continue
            lines.append(cls.__name__)
            for field in layer.fields_desc:
                if field.name in ('options','load','padding'):
                    continue
                value=layer.getfieldval(field.name)
                lines.append(f'  {field.name}: {str(value)[:200]}')
        dialog=QMessageBox(self)
        dialog.setTextFormat(Qt.TextFormat.PlainText)
        dialog.setWindowTitle('Packet header details')
        dialog.setText('\n'.join(lines) or 'No supported header fields')
        dialog.exec()

    def export_pcap(self):
        from pathlib import Path
        selected=[p for i,p in enumerate(self.packets) if not self.table.isRowHidden(i)]
        if not selected:
            QMessageBox.information(self,'Export','No visible packets to export.')
            return
        if QMessageBox.question(self,'Sensitive capture','Export original packets including payloads? Only share captures you are authorised to disclose.') != QMessageBox.StandardButton.Yes:
            return
        path,_=QFileDialog.getSaveFileName(self,'Export filtered packets','filtered.pcap','PCAP (*.pcap)')
        if not path:
            return
        if not path.lower().endswith('.pcap'):
            path+='.pcap'
        if self.source_path and Path(path).resolve()==Path(self.source_path).resolve():
            QMessageBox.warning(self,'Export','Choose a different path from the original capture.')
            return
        try:
            from scapy.all import wrpcap
            if len({type(p) for p in selected})>1:
                raise ValueError('Mixed link-layer captures cannot safely be exported as a single PCAP.')
            wrpcap(path,selected)
            self.status.setText(f'Exported {len(selected)} filtered packets.')
        except Exception as error:
            QMessageBox.warning(self,'Export failed',str(error))
