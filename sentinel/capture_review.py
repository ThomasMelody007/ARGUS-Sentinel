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
        self.status=QLabel('Open an authorised PCAP or PCAPNG file. First 500 packets only; no payload display.')
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        button=QPushButton('Open capture file')
        button.clicked.connect(self.load)
        layout.addWidget(button)
        self.search=QLineEdit()
        self.search.setPlaceholderText('Filter packet headers or layers')
        self.search.textChanged.connect(self.filter)
        layout.addWidget(self.search)
        self.table=QTableWidget(0,4)
        self.table.setHorizontalHeaderLabels(['NUMBER','LENGTH','LAYERS','SUMMARY'])
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table,1)
    def load(self):
        path,_=QFileDialog.getOpenFileName(self,'Open authorised capture','','Capture files (*.pcap *.pcapng *.cap)')
        if not path:
            return
        try:
            from scapy.all import PcapReader,IP,IPv6,TCP,UDP
            from itertools import islice
            rows=[]
            with PcapReader(path) as reader:
                for i,p in enumerate(islice(reader,500),1):
                    ip=p.getlayer(IP) or p.getlayer(IPv6)
                    transport=p.getlayer(TCP) or p.getlayer(UDP)
                    summary=f'{ip.src} → {ip.dst}' if ip is not None else 'Non-IP packet'
                    if transport is not None:
                        summary+=f' | {transport.sport} → {transport.dport}'
                    rows.append((str(i),str(len(p)), ' / '.join(layer.__name__ for layer in p.layers()),summary))
            self.table.setRowCount(len(rows))
            for r,row in enumerate(rows):
                for c,v in enumerate(row):
                    item=QTableWidgetItem(v)
                    item.setToolTip(v)
                    self.table.setItem(r,c,item)
            self.filter(self.search.text())
            self.status.setText(f'{len(rows)} packet headers reviewed; limited to first 500. No payload displayed.')
        except Exception as error:
            QMessageBox.warning(self,'Capture review failed',str(error))

    def filter(self,query):
        for r in range(self.table.rowCount()):
            self.table.setRowHidden(r,not any(query.lower() in self.table.item(r,c).text().lower() for c in range(4)))
