"""Import authorised Nmap XML reports without running remote scans."""
import xml.etree.ElementTree as ET
from pathlib import Path
from PySide6.QtWidgets import QWidget,QVBoxLayout,QLabel,QPushButton,QFileDialog,QTableWidget,QTableWidgetItem,QHeaderView,QMessageBox
def parse_report(path):
    data=Path(path).read_bytes()
    if len(data)>20_000_000 or b'<!ENTITY' in data.upper():
        raise ValueError('Unsupported or oversized XML report')
    root=ET.fromstring(data)
    if root.tag!='nmaprun':
        raise ValueError('Not an Nmap XML report')
    rows=[]
    for host in root.findall('host'):
        addresses=', '.join(a.get('addr','') for a in host.findall('address'))
        names=', '.join(a.get('name','') for a in host.findall('hostnames/hostname'))
        status=host.find('status')
        state=status.get('state','') if status is not None else ''
        ports=host.findall('ports/port')
        for port in ports or [None]:
            service=port.find('service') if port is not None else None
            ps=port.find('state') if port is not None else None
            rows.append((addresses,names,state,port.get('portid','') if port is not None else '',port.get('protocol','') if port is not None else '',ps.get('state','') if ps is not None else '', ' '.join(service.get(k,'') for k in ('name','product','version')).strip() if service is not None else ''))
    return rows[:10000]
class NmapReview(QWidget):
    def __init__(self):
        super().__init__()
        layout=QVBoxLayout(self)
        layout.addWidget(QLabel('NMAP REPORT INTELLIGENCE'))
        self.status=QLabel('Import XML from an authorised Nmap assessment. Historical results are not live status.')
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        button=QPushButton('Import Nmap XML')
        button.clicked.connect(self.load)
        layout.addWidget(button)
        self.table=QTableWidget(0,7)
        self.table.setHorizontalHeaderLabels(['ADDRESSES','HOSTNAMES','HOST STATE','PORT','PROTOCOL','PORT STATE','SERVICE'])
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table)
    def load(self):
        path,_=QFileDialog.getOpenFileName(self,'Import Nmap report','','XML (*.xml)')
        if not path:return
        try:
            rows=parse_report(path)
            self.table.setRowCount(len(rows))
            for r,row in enumerate(rows):
                for c,v in enumerate(row):
                    item=QTableWidgetItem(v)
                    item.setToolTip(v)
                    self.table.setItem(r,c,item)
            self.status.setText(f'{len(rows)} imported host/service records (maximum 10,000).')
        except Exception as e:
            QMessageBox.warning(self,'Import failed',str(e))
