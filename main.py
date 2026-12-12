import sys, sqlite3, subprocess, platform, time, ipaddress, csv, socket
from datetime import datetime
from pathlib import Path
from PySide6.QtCore import Qt, QThread, Signal, QTimer
from PySide6.QtWidgets import (QApplication,QMainWindow,QWidget,QVBoxLayout,QHBoxLayout,QLabel,QPushButton,QLineEdit,QTableWidget,QTableWidgetItem,QMessageBox,QFileDialog,QStackedWidget,QHeaderView,QInputDialog)
from PySide6.QtGui import QColor,QPainter,QPen
from PySide6.QtPrintSupport import QPrinter
from PySide6.QtGui import QTextDocument
from html import escape
DB=Path(__file__).with_name('netguard.sqlite3')

def connect():
    c=sqlite3.connect(DB)
    c.executescript('CREATE TABLE IF NOT EXISTS devices(host TEXT PRIMARY KEY,label TEXT); CREATE TABLE IF NOT EXISTS checks(id INTEGER PRIMARY KEY,host TEXT,stamp TEXT,ok INTEGER,elapsed REAL); CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY,host TEXT,stamp TEXT,message TEXT);')
    return c

def probe(host):
    start=time.monotonic()
    try:
        args=['ping','-n','1','-w','1000',host] if platform.system()=='Windows' else ['ping','-c','1','-W','1',host]
        r=subprocess.run(args,capture_output=True,timeout=3,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        # Windows may return success for destination unreachable; require TTL in reply.
        ok=r.returncode==0 and (platform.system()!='Windows' or b'ttl=' in r.stdout.lower())
    except (OSError,subprocess.TimeoutExpired): ok=False
    return int(ok),round((time.monotonic()-start)*1000,1)

class Worker(QThread):
    result=Signal(str,int,float)
    def __init__(self,hosts): super().__init__(); self.hosts=hosts
    def run(self):
        for h in self.hosts:
            if self.isInterruptionRequested(): break
            ok,ms=probe(h); self.result.emit(h,ok,ms)

class Graph(QWidget):
    def __init__(self): super().__init__(); self.values=[]; self.setMinimumHeight(180)
    def paintEvent(self,event):
        p=QPainter(self); p.setRenderHint(QPainter.Antialiasing); w=self.width(); h=self.height(); p.setPen(QColor('#64748b'))
        p.drawText(12,20,'Durée des sondes réussies (ms) • 30 dernières mesures')
        if not self.values: p.drawText(12,65,'Aucune mesure disponible'); return
        m=max(1,max(self.values)); p.setPen(QPen(QColor('#26364e'),1))
        for i in range(4):
            y=40+i*(h-65)/3; p.drawLine(45,int(y),w-15,int(y)); p.drawText(3,int(y),str(round(m*(1-i/3))))
        p.setPen(QPen(QColor('#38bdf8'),3)); pts=[(45+i*(w-65)/max(1,len(self.values)-1),h-25-v/m*(h-65)) for i,v in enumerate(self.values)]
        for a,b in zip(pts,pts[1:]): p.drawLine(int(a[0]),int(a[1]),int(b[0]),int(b[1]))
        for x,y in pts: p.drawEllipse(int(x)-3,int(y)-3,6,6)

class Window(QMainWindow):
    def __init__(self):
        super().__init__(); self.db=connect(); self.worker=None; self.setWindowTitle('NetGuard DZ | Network Operations'); self.resize(1120,740)
        root=QWidget(); self.setCentralWidget(root); layout=QHBoxLayout(root); layout.setContentsMargins(0,0,0,0)
        side=QWidget(); side.setObjectName('sidebar'); side.setFixedWidth(220); s=QVBoxLayout(side); s.setContentsMargins(20,28,20,20); brand=QLabel('NETGUARD  /  DZ'); brand.setObjectName('brand'); s.addWidget(brand); s.addWidget(QLabel('NETWORK OPERATIONS'))
        self.pages=QStackedWidget(); layout.addWidget(side); layout.addWidget(self.pages,1)
        for i,name in enumerate(['Vue générale','Équipements','Incidents','Historique']):
            b=QPushButton(name); b.clicked.connect(lambda _,n=i:self.pages.setCurrentIndex(n)); s.addWidget(b)
        s.addStretch(); s.addWidget(QLabel('Supervision locale\nRéseaux autorisés uniquement'))
        self.home=self.page('Centre de supervision','Disponibilité et activité de vos équipements'); cards=QHBoxLayout(); self.metrics=[]
        for title in ['ÉQUIPEMENTS','JOIGNABLES','NON JOIGNABLES','NON TESTÉS']:
            box=QWidget(); box.setObjectName('metric'); l=QVBoxLayout(box); l.addWidget(QLabel(title)); v=QLabel('0'); v.setObjectName('number'); l.addWidget(v); cards.addWidget(box); self.metrics.append(v)
        self.home.addLayout(cards); self.graph=Graph(); self.home.addWidget(self.graph); self.status=QLabel('Prêt • Ajoutez vos équipements pour commencer.'); self.home.addWidget(self.status); self.home.addStretch()
        self.devices=self.page('Inventaire réseau','Ajoutez les adresses IP de vos équipements autorisés.'); row=QHBoxLayout(); self.host=QLineEdit(); self.host.setPlaceholderText('Adresse IP (ex. 192.168.1.1)'); self.name=QLineEdit(); self.name.setPlaceholderText('Nom de l’équipement'); row.addWidget(self.host); row.addWidget(self.name); self.button(row,'Ajouter',self.add); self.devices.addLayout(row)
        row=QHBoxLayout(); self.button(row,'Tester maintenant',self.scan); self.button(row,'Surveillance 30 s',self.toggle); self.button(row,'Retirer la sélection',self.remove); self.devices.addLayout(row); self.table=self.make_table(['Équipement','Adresse IP','État','Durée (ms)','Dernier test']); self.devices.addWidget(self.table)
        self.inc=self.page('Journal des incidents','Changements de disponibilité détectés par ICMP.'); self.alerts=self.make_table(['Date','Adresse IP','Événement']); self.inc.addWidget(self.alerts)
        self.hist=self.page('Historique des mesures','Consultez et exportez les résultats enregistrés.'); row=QHBoxLayout(); self.button(row,'Exporter CSV',self.export_csv); self.button(row,'Rapport PDF',self.export_pdf); self.hist.addLayout(row); self.history=self.make_table(['Date','Adresse IP','État','Durée (ms)']); self.hist.addWidget(self.history)
        self.timer=QTimer(self); self.timer.timeout.connect(self.scan); self.refresh()
    def page(self,title,subtitle):
        w=QWidget(); l=QVBoxLayout(w); l.setContentsMargins(28,28,28,28); l.setSpacing(18); a=QLabel(title); a.setObjectName('heading'); l.addWidget(a); l.addWidget(QLabel(subtitle)); self.pages.addWidget(w); return l
    def button(self,row,label,fn):
        b=QPushButton(label); b.clicked.connect(fn); row.addWidget(b)
    def make_table(self,headers):
        t=QTableWidget(0,len(headers)); t.setHorizontalHeaderLabels(headers); t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch); t.setSelectionBehavior(QTableWidget.SelectRows); t.setEditTriggers(QTableWidget.NoEditTriggers); t.setAlternatingRowColors(True); return t
    def fill(self,t,rows):
        t.setRowCount(len(rows))
        for i,row in enumerate(rows):
            for j,v in enumerate(row):
                item=QTableWidgetItem(str(v)); t.setItem(i,j,item)
                if v in ('Joignable','Rétabli'): item.setForeground(QColor('#34d399'))
                if v in ('Non joignable','Perte de réponse'): item.setForeground(QColor('#fb7185'))
    def add(self):
        try: h=str(ipaddress.ip_address(self.host.text().strip()))
        except ValueError: QMessageBox.warning(self,'Adresse invalide','Saisissez une adresse IPv4 ou IPv6 valide.'); return
        if not self.name.text().strip(): QMessageBox.warning(self,'Nom requis','Indiquez le nom de l’équipement.'); return
        if self.db.execute('SELECT 1 FROM devices WHERE host=?',(h,)).fetchone(): QMessageBox.information(self,'Inventaire','Adresse déjà enregistrée.'); return
        self.db.execute('INSERT INTO devices VALUES (?,?)',(h,self.name.text().strip())); self.db.commit(); self.host.clear(); self.name.clear(); self.refresh()
    def remove(self):
        r=self.table.currentRow()
        if r<0: return
        h=self.table.item(r,1).text(); self.db.execute('DELETE FROM devices WHERE host=?',(h,)); self.db.commit(); self.refresh()
    def scan(self):
        if self.worker and self.worker.isRunning(): return
        hosts=[r[0] for r in self.db.execute('SELECT host FROM devices')]
        if not hosts: self.status.setText('Aucun équipement à tester.'); return
        self.status.setText('Sondes ICMP en cours…'); self.worker=Worker(hosts); self.worker.result.connect(self.record); self.worker.finished.connect(lambda:self.status.setText('Dernier cycle terminé • '+datetime.now().strftime('%H:%M:%S'))); self.worker.start()
    def toggle(self):
        if self.timer.isActive(): self.timer.stop(); self.status.setText('Surveillance automatique arrêtée.'); QMessageBox.information(self,'Surveillance','Arrêtée.')
        else: self.timer.start(30000); self.scan(); QMessageBox.information(self,'Surveillance','Active : cycle toutes les 30 secondes si le précédent est terminé.')
    def record(self,h,ok,ms):
        prev=self.db.execute('SELECT ok FROM checks WHERE host=? ORDER BY id DESC LIMIT 1',(h,)).fetchone(); stamp=datetime.now().isoformat(sep=' ',timespec='seconds'); self.db.execute('INSERT INTO checks(host,stamp,ok,elapsed) VALUES(?,?,?,?)',(h,stamp,ok,ms))
        if (not ok and (prev is None or prev[0])) or (ok and prev and not prev[0]): self.db.execute('INSERT INTO alerts(host,stamp,message) VALUES(?,?,?)',(h,stamp,'Rétabli' if ok else 'Perte de réponse'))
        self.db.commit(); self.refresh()
    def refresh(self):
        rows=[]; counts=[0,0,0]
        for h,label in self.db.execute('SELECT host,label FROM devices ORDER BY label'):
            r=self.db.execute('SELECT ok,elapsed,stamp FROM checks WHERE host=? ORDER BY id DESC LIMIT 1',(h,)).fetchone(); counts[2 if r is None else 0 if r[0] else 1]+=1; rows.append((label,h,'Non testé' if not r else 'Joignable' if r[0] else 'Non joignable',r[1] if r and r[0] else '—',r[2] if r else '—'))
        self.fill(self.table,rows)
        for label,value in zip(self.metrics,[len(rows),*counts]): label.setText(str(value))
        self.fill(self.alerts,self.db.execute('SELECT stamp,host,message FROM alerts ORDER BY id DESC LIMIT 500').fetchall()); self.fill(self.history,self.history_rows(500)); self.graph.values=[r[0] for r in self.db.execute('SELECT elapsed FROM checks WHERE ok=1 ORDER BY id DESC LIMIT 30')][::-1]; self.graph.update()
    def history_rows(self,limit=1000000): return self.db.execute("SELECT stamp,host,CASE ok WHEN 1 THEN 'Joignable' ELSE 'Non joignable' END,CASE ok WHEN 1 THEN elapsed ELSE '—' END FROM checks ORDER BY id DESC LIMIT ?",(limit,)).fetchall()
    def export_csv(self):
        path,_=QFileDialog.getSaveFileName(self,'Exporter','netguard.csv','CSV (*.csv)');
        if path:
            try:
                with open(path,'w',encoding='utf-8-sig',newline='') as f: w=csv.writer(f,delimiter=';'); w.writerow(['Date','IP','État','Durée ms']); w.writerows(self.history_rows())
            except OSError as e: QMessageBox.warning(self,'Export',str(e))
    def export_pdf(self):
        path,_=QFileDialog.getSaveFileName(self,'Rapport','netguard.pdf','PDF (*.pdf)');
        if path:
            printer=QPrinter(); printer.setOutputFormat(QPrinter.PdfFormat); printer.setOutputFileName(path); doc=QTextDocument(); rows=''.join('<tr>'+''.join('<td>'+escape(str(v))+'</td>' for v in r)+'</tr>' for r in self.history_rows(500)); doc.setHtml('<h1>NetGuard DZ — Rapport de supervision</h1><p>500 dernières mesures maximum. Durée de la sonde, pas RTT.</p><table border="1" cellspacing="0" cellpadding="5"><tr><th>Date</th><th>IP</th><th>État</th><th>Durée ms</th></tr>'+rows+'</table>'); doc.print_(printer)
    def closeEvent(self,event):
        self.timer.stop()
        if self.worker and self.worker.isRunning(): self.worker.requestInterruption(); self.worker.wait()
        self.db.close(); event.accept()

if __name__=='__main__':
    app=QApplication(sys.argv); app.setStyle('Fusion'); app.setStyleSheet('''QWidget{background:#101b2d;color:#e2e8f0;font-family:Segoe UI;font-size:14px} QWidget#sidebar{background:#0a1322} QLabel#brand{color:#38bdf8;font-size:19px;font-weight:bold} QLabel#heading{font-size:30px;font-weight:bold} QWidget#metric{background:#1b2a40;border:1px solid #30435d;border-radius:12px} QLabel#number{font-size:34px;color:#38bdf8;font-weight:bold} QPushButton{background:#203651;border:1px solid #38516e;border-radius:7px;padding:12px;text-align:center} QPushButton:hover{background:#175985} QLineEdit{background:#18273d;border:1px solid #38516e;border-radius:7px;padding:12px} QTableWidget{background:#142238;alternate-background-color:#1b2b42;gridline-color:#293a50;border:0} QHeaderView::section{background:#24364f;color:#e2e8f0;padding:10px;border:0} QTableWidget::item{padding:6px}'''); window=Window(); window.show(); sys.exit(app.exec())
