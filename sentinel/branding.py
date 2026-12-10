"""Runtime vector branding and credits."""
from PySide6.QtCore import Qt, QRectF
from PySide6.QtGui import QPixmap,QPainter,QColor,QPen,QIcon,QPainterPath
from PySide6.QtWidgets import QWidget,QVBoxLayout,QLabel

def emblem(size=256):
    pix = QPixmap(size,size)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.scale(size/256,size/256)
    painter.setBrush(QColor('#0d141f'))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawRoundedRect(QRectF(8,8,240,240),42,42)
    painter.setPen(QPen(QColor('#9ebbd6'),10))
    path = QPainterPath()
    path.moveTo(35,128)
    path.quadTo(128,24,221,128)
    path.quadTo(128,232,35,128)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawPath(path)
    painter.drawEllipse(QRectF(97,97,62,62))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor('#9ebbd6'))
    painter.drawEllipse(QRectF(118,118,20,20))
    painter.end()
    return pix

def about_page(version):
    page = QWidget()
    layout = QVBoxLayout(page)
    logo = QLabel()
    logo.setPixmap(emblem(96))
    layout.addWidget(logo,alignment=Qt.AlignmentFlag.AlignHCenter)
    for value,style in [('ARGUS SENTINEL','heading'),('Intelligence through observation.','subtitle'),('Version '+version+' • Windows Desktop','subtitle'),('Developed by ARGUS Intelligence','heading'),('Founder & Developer: Thomas Melody','subtitle'),('Python • PySide6 • Scapy • psutil • SQLite','subtitle'),('Local rule-based intelligence; authorised network observation only.','subtitle'),('© 2026 ARGUS Intelligence','subtitle')]:
        label = QLabel(value)
        label.setObjectName(style)
        label.setWordWrap(True)
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(label)
    links = QLabel('<a href="https://github.com/ThomasMelody007/ARGUS-Sentinel">Repository</a> &nbsp; | &nbsp; <a href="https://github.com/ThomasMelody007/ARGUS-Sentinel/blob/main/CHANGELOG.md">Changelog</a>')
    links.setOpenExternalLinks(True)
    links.setAlignment(Qt.AlignmentFlag.AlignCenter)
    layout.addWidget(links)
    layout.addStretch()
    return page
