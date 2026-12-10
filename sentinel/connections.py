"""Local endpoint inventory; no remote probing or payload access."""
import psutil
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QWidget,QVBoxLayout,QLabel,QPushButton,QTableWidget,QTableWidgetItem,QHeaderView,QLineEdit

class ConnectionsPage(QWidget):
    def __init__(self):
        super().__init__()
        layout=QVBoxLayout(self)
        title=QLabel('LOCAL CONNECTIONS')
        title.setObjectName('heading')
        layout.addWidget(title)
        self.status=QLabel('Refresh to inspect connections on this computer.')
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.search=QLineEdit()
        self.search.setPlaceholderText('Filter process, endpoint or status')
        self.search.textChanged.connect(self.filter)
        layout.addWidget(self.search)
        button=QPushButton('Refresh local connections')
        button.clicked.connect(self.refresh)
        layout.addWidget(button)
        self.table=QTableWidget(0,5)
        self.table.setHorizontalHeaderLabels(['PROCESS','PID','LOCAL','REMOTE','STATUS'])
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table,1)
    def refresh(self):
        try:
            connections=psutil.net_connections(kind='inet')
        except (OSError,psutil.Error) as error:
            self.status.setText(str(error))
            return
        names={}
        self.table.setRowCount(len(connections))
        for r,c in enumerate(connections):
            if c.pid not in names:
                try:
                    names[c.pid]=psutil.Process(c.pid).name() if c.pid is not None else 'Unknown'
                except (psutil.Error,OSError):
                    names[c.pid]='Unavailable'
            def endpoint(a):
                return f'[{a.ip}]:{a.port}' if a else '—'
            for i,v in enumerate((names[c.pid],str(c.pid or '—'),endpoint(c.laddr),endpoint(c.raddr),c.status)):
                self.table.setItem(r,i,QTableWidgetItem(v))
        self.status.setText(f'{len(connections)} local socket observations across {len(names)} PID groups; {sum(c.status=="ESTABLISHED" for c in connections)} established.  Permissions may limit visibility. Socket counts are not per-app bandwidth.')
        self.filter(self.search.text())
    def filter(self,query):
        for r in range(self.table.rowCount()):
            self.table.setRowHidden(r,not any(query.lower() in self.table.item(r,c).text().lower() for c in range(5)))
