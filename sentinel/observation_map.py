"""Interactive observation map; grouping does not imply physical links."""
import ipaddress
import math
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QBrush, QPen, QPainter
from PySide6.QtWidgets import QGraphicsView, QGraphicsScene, QGraphicsRectItem

class ObservationMap(QGraphicsView):
    def __init__(self):
        super().__init__()
        self.setScene(QGraphicsScene(self))
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setBackgroundBrush(QBrush(QColor('#0d141f')))
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.scene().selectionChanged.connect(self.selection_changed)
        self.on_device = None
        self.signature = None
        self.spider = False
        self.rows = []
        self.entries = []

    def selection_changed(self):
        items = self.scene().selectedItems()
        if items and self.on_device:
            self.on_device(items[0].data(0))

    def zoom(self, factor):
        if 0.2 <= self.transform().m11() * factor <= 4:
            self.scale(factor, factor)

    def wheelEvent(self, event):
        if event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            self.zoom(1.15 if event.angleDelta().y() > 0 else 1 / 1.15)
            event.accept()
        else:
            super().wheelEvent(event)

    def fit_map(self):
        if not self.scene().itemsBoundingRect().isEmpty():
            self.fitInView(self.scene().itemsBoundingRect().adjusted(-20,-20,20,20), Qt.AspectRatioMode.KeepAspectRatio)

    def set_spider(self, enabled):
        self.spider = enabled
        self.signature = None
        self.update_devices(self.rows, self.entries)

    def update_devices(self, rows, entries):
        self.rows = list(rows)
        self.entries = list(entries)
        rows, entries = self.rows, self.entries
        groups = {}
        for row in rows:
            address = ipaddress.IPv4Address(row[0])
            networks = sorted({str(iface.network) for _, iface in entries if address in iface.network})
            group = ' / '.join(networks) or 'Outside current subnets'
            groups.setdefault(group, []).append(row)
        signature = tuple((g, tuple(sorted(rs))) for g, rs in sorted(groups.items()))
        if signature == self.signature:
            return
        first = self.signature is None
        self.signature = signature
        scene = self.scene()
        scene.clear()
        y = 12
        for group, devices in sorted(groups.items()):
            heading = scene.addText(f'{group}  |  {len(devices)} cached entries')
            heading.setDefaultTextColor(QColor('#90a8c1'))
            heading.setPos(12, y)
            y += 38
            radius = max(160, len(devices) * 245 / (2 * math.pi))
            cx, cy = radius + 120, y + radius + 55
            if self.spider:
                hub = scene.addEllipse(cx-55, cy-55, 110, 110, QPen(QColor('#6999c8')), QBrush(QColor('#23374c')))
                title = scene.addSimpleText('Subnet group' if group != 'Outside current subnets' else 'Outside group')
                title.setBrush(QBrush(QColor('#e5edf7')))
                title.setPos(cx-title.boundingRect().width()/2, cy-title.boundingRect().height()/2)
                title.setZValue(1)
            for i, row in enumerate(sorted(devices, key=lambda r: (int(ipaddress.IPv4Address(r[0])), r[1]))):
                x = 12 + (i % 4) * 210
                top = y + (i // 4) * 94
                if self.spider:
                    angle = 2 * math.pi * i / len(devices) - math.pi / 2
                    nx, ny = cx + radius * math.cos(angle), cy + radius * math.sin(angle)
                    x, top = nx - 98, ny - 40
                    edge = scene.addLine(cx, cy, nx, ny, QPen(QColor('#48627e')))
                    edge.setZValue(-1)
                color = {'Trusted':'#65ce91','Review':'#e8ac72'}.get(row[9], '#90a8c1')
                node = QGraphicsRectItem(0,0,196,80)
                node.setPos(x,top)
                node.setBrush(QBrush(QColor('#19293a')))
                node.setPen(QPen(QColor(color)))
                node.setFlag(QGraphicsRectItem.GraphicsItemFlag.ItemIsSelectable)
                node.setData(0, row)
                node.setToolTip(' | '.join(row))
                scene.addItem(node)
                for line, text in enumerate((row[0], (row[6] or row[7] or 'Unknown')[:24], row[9])):
                    label = scene.addSimpleText(text)
                    label.setParentItem(node)
                    label.setPos(10, 6 + line * 23)
                    label.setBrush(QBrush(QColor(color if line == 2 else '#e5edf7')))
                    label.setAcceptedMouseButtons(Qt.MouseButton.NoButton)
            y += (2 * radius + 130) if self.spider else ((len(devices)+3)//4)*94 + 20
        if not groups:
            text = scene.addText('No cached devices yet. Refresh devices to populate the map.')
            text.setDefaultTextColor(QColor('#90a8c1'))
        scene.setSceneRect(scene.itemsBoundingRect().adjusted(-20,-20,20,20))
        if first:
            self.fit_map()
            if self.transform().m11() < 0.2:
                self.resetTransform()
                self.scale(0.2, 0.2)
            elif self.transform().m11() > 4:
                self.resetTransform()
                self.scale(4, 4)
