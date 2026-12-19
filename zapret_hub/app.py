"""Native desktop interface. All networking stays in the privileged service."""
import json
import math
import base64
import os
import stat
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from PySide6.QtCore import QThread, Signal, QTimer, Qt, QRectF, QSaveFile, QIODevice, QSettings
from PySide6.QtGui import QIcon, QPixmap, QColor, QPainter, QPen, QFont, QRadialGradient
from PySide6.QtWidgets import (QApplication,QMainWindow,QWidget,QHBoxLayout,QVBoxLayout,QLabel,QPushButton,
 QListWidget,QListWidgetItem,QStackedWidget,QTableWidget,QTableWidgetItem,QHeaderView,QLineEdit,QComboBox,QCheckBox,
 QTextEdit,QMessageBox,QSystemTrayIcon,QMenu,QAbstractItemView,QProgressBar,QFrame,QFileDialog,QInputDialog)
from .core import catalog, strategies
from .app_inventory import installed_apps
from .service import SOCKET
from .netdiag import diagnose_network
from .weather import WEATHER_MODES, WeatherLayer

STYLE='''
QWidget {background:#191020;color:#f2eafb;font-family:"Adwaita Sans";font-size:14px;}
QWidget#sidebar {background:#21162b;border-radius:20px;}
QLabel {background:transparent;} QLabel#brand {font-size:26px;font-weight:800;color:#d9bdff;}
QLabel#heading {font-size:32px;font-weight:700;} QLabel#subtitle {color:#b6a4c4;}
QLabel#status {font-size:22px;font-weight:600;} QLabel#railTitle {font-size:18px;font-weight:600;}
QLabel#note {background:#32203e;color:#dac4ed;border-radius:10px;padding:12px;}
QLabel#error {background:#40252f;color:#ffd9df;border-radius:10px;padding:12px;}
QLabel#widgetTitle {font-size:20px;font-weight:700;color:#d9bdff;}
QLabel#widgetStatus {font-weight:600;}
QListWidget {background:transparent;border:0;outline:0;}
QListWidget::item {padding:15px 12px;border-radius:10px;margin:3px 0;}
QListWidget::item:selected {background:#493060;color:#f6eeff;}
QListWidget::item:hover {background:#33223f;}
QListWidget#favoriteServices::item {padding:6px 8px;border-radius:8px;margin:1px 0;}
QPushButton {background:#30203d;border:1px solid #513767;border-radius:11px;padding:11px 16px;font-weight:600;}
QPushButton:hover {background:#48305d;border-color:#a779f4;}
QPushButton:focus {border:2px solid #dfbfff;}
QPushButton:disabled {background:#241a2d;color:#81708f;border-color:#35283e;}
QPushButton#primary {background:#a779f4;border-color:#a779f4;color:#1e102d;}
QPushButton#primary:hover {background:#bf9cf9;}
QPushButton#mode {background:transparent;border:0;color:#b6a4c4;}
QPushButton#mode:checked {background:#543574;color:#fff4ff;}
QFrame#rail {background:#21162b;border-radius:18px;}
QFrame#segment {background:#261832;border-radius:14px;}
QLineEdit,QComboBox,QTextEdit {background:#261832;border:1px solid #513767;border-radius:9px;padding:10px;selection-background-color:#704b97;}
QLineEdit:focus,QComboBox:focus {border-color:#c49bff;}
QComboBox::drop-down {border:0;width:24px;} QComboBox QAbstractItemView {background:#30203d;selection-background-color:#543574;}
QTableWidget {background:#21162b;border:0;gridline-color:#382646;selection-background-color:#493060;}
QTableWidget::item {padding:8px;} QHeaderView::section {background:#261832;color:#b6a4c4;border:0;padding:12px;text-align:left;}
QCheckBox {padding:5px;background:transparent;} QCheckBox::indicator {width:18px;height:18px;}
QTableWidget::indicator {width:16px;height:16px;border:1px solid #a98ab8;border-radius:4px;background:#261832;}
QTableWidget::indicator:checked {background:#a779f4;border-color:#c49bff;}
QProgressBar {background:#352443;border:0;border-radius:4px;height:8px;text-align:center;}
QProgressBar::chunk {background:#a779f4;border-radius:4px;}
QScrollBar:vertical {background:#21162b;width:8px;} QScrollBar::handle:vertical {background:#604577;border-radius:4px;min-height:24px;}
QToolTip {background:#493060;color:white;border:1px solid #a779f4;padding:8px;}
'''


def rpc(request):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(7200);s.connect(SOCKET);s.sendall(json.dumps(request).encode()+b'\n')
        reply=json.loads(s.makefile('rb').readline(8_000_000))
    if not reply['ok']:raise RuntimeError(reply['error'])
    return reply['data']


def local_diagnose():
    """Read-only fallback so the setup wizard can run if the Hub service is down."""
    def command(args):
        try:
            result=subprocess.run(args,capture_output=True,text=True,timeout=5)
            return result.returncode,(result.stdout or result.stderr).strip()
        except (OSError,subprocess.TimeoutExpired) as error:return 1,str(error)
    def file_status(path,nonempty=False):
        try:
            info=path.stat()
            return path.is_file() and (not nonempty or info.st_size>0)
        except OSError:return False
    hub=command(['systemctl','is-active','zapret-hub.service'])
    active=command(['systemctl','is-active','zapret.service'])
    enabled=command(['systemctl','is-enabled','zapret.service'])
    loaded=command(['systemctl','show','--property=LoadState','--value','zapret.service'])
    config=Path('/opt/zapret/config');hostlist=Path('/opt/zapret/ipset/zapret-hosts-user.txt')
    checks=[
        {'id':'hub','label':'Служба Zhub запущена','ok':hub[1]=='active','detail':hub[1] or 'Systemd не вернул состояние службы.'},
        {'id':'zapret_unit','label':'Служба Zapret установлена','ok':loaded[0]==0 and loaded[1]=='loaded','detail':loaded[1] or 'Systemd не нашёл zapret.service.'},
        {'id':'zapret_enabled','label':'Автозапуск Zapret включён','ok':enabled[1] in {'enabled','static','indirect','generated','transient'},'detail':enabled[1] or 'Systemd не вернул состояние автозапуска.'},
        {'id':'zapret_active','label':'Zapret сейчас работает','ok':active[1]=='active','detail':active[1] or 'Служба Zapret не запущена.'},
        {'id':'config','label':'Конфигурация найдена','ok':file_status(config,True),'detail':'Файл конфигурации найден.' if file_status(config,True) else 'Нет /opt/zapret/config или файл пуст.'},
        {'id':'hostlist','label':'Список сервисов найден','ok':file_status(hostlist),'detail':'Список доменов найден.' if file_status(hostlist) else 'Нет пользовательского hostlist-файла.'},
    ]
    return {'api_version':0,'checks':checks,'ok':all(item['ok'] for item in checks)}


class Task(QThread):
    done=Signal(object);failed=Signal(str)
    def __init__(self,fn):super().__init__();self.fn=fn
    def run(self):
        try:self.done.emit(self.fn())
        except Exception as e:self.failed.emit(str(e))


class PowerDial(QPushButton):
    def __init__(self):
        super().__init__();self.active=False;self.setFixedSize(300,300)
        self._pulse_started=0.0;self._animation_started=time.monotonic()
        self._animation_timer=QTimer(self);self._animation_timer.setInterval(33);self._animation_timer.timeout.connect(self.update);self._animation_timer.start()
        self.setCursor(Qt.PointingHandCursor);self.setAccessibleName('Включить соединение')
    def paintEvent(self,event):
        p=QPainter(self);p.setRenderHint(QPainter.Antialiasing)
        elapsed=time.monotonic()-self._animation_started
        pulse=elapsed%2.8
        p.setPen(QPen(QColor('#392547'),1));p.setBrush(Qt.NoBrush);p.drawEllipse(QRectF(8,8,284,284));p.drawEllipse(QRectF(25,25,250,250))
        if self._pulse_started:
            pulse_elapsed=elapsed-(self._pulse_started-self._animation_started)
            if 0<=pulse_elapsed<2.4:
                for offset in (0.0,.48,.96):
                    phase=(pulse_elapsed-offset)/1.45
                    if 0<=phase<=1:
                        radius=102+45*phase;alpha=int(180*(1-phase))
                        p.setPen(QPen(QColor(216,180,254,alpha),3 if phase<.5 else 2));p.drawEllipse(QRectF(150-radius,150-radius,radius*2,radius*2))
        # A slow orbital trace travels continuously around the outside ring.
        orbit=QRectF(25,25,250,250);start_angle=int((-elapsed*34)%360*16)
        glow=QColor(192,132,252,115 if self.active else 78)
        p.setPen(QPen(QColor(glow.red(),glow.green(),glow.blue(),36),9));p.drawArc(orbit,start_angle,84*16)
        p.setPen(QPen(QColor(232,206,255,205 if self.active else 145),3));p.drawArc(orbit,start_angle,84*16)
        theta=(elapsed*34)%360
        dot_x=150+125*math.cos(math.radians(theta));dot_y=150-125*math.sin(math.radians(theta))
        p.setPen(Qt.NoPen);p.setBrush(QColor(192,132,252,65));p.drawEllipse(QRectF(dot_x-9,dot_y-9,18,18))
        p.setBrush(QColor('#f5d0fe'));p.drawEllipse(QRectF(dot_x-3.5,dot_y-3.5,7,7))
        # The inner halo gently breathes even while idle; connected mode glows brighter.
        breathe=(1+math.sin(elapsed*2.2))/2
        halo=QRadialGradient(150,150,107)
        halo.setColorAt(0,QColor(168,85,247,42+int(breathe*24)+(38 if self.active else 0)))
        halo.setColorAt(.72,QColor(124,58,237,17+int(breathe*15)+(24 if self.active else 0)))
        halo.setColorAt(1,QColor(124,58,237,0))
        p.setPen(Qt.NoPen);p.setBrush(halo);p.drawEllipse(QRectF(43,43,214,214))
        p.setPen(QPen(QColor('#c084fc' if self.active else '#765292'),3));p.setBrush(Qt.NoBrush);p.drawEllipse(QRectF(44,44,212,212))
        p.setPen(Qt.NoPen);p.setBrush(QColor('#c084fc' if self.underMouse() else '#9333ea') if self.isEnabled() else QColor('#59446e'));p.drawEllipse(QRectF(52,52,196,196))
        # Subtle moving sheen across the button face.
        sheen_x=55+190*((elapsed%3.6)/3.6)
        sheen=QRadialGradient(sheen_x,68,105)
        sheen.setColorAt(0,QColor(245,208,254,28 if self.active else 20));sheen.setColorAt(1,QColor(245,208,254,0))
        p.setBrush(sheen);p.drawEllipse(QRectF(52,52,196,196))
        pen=QPen(QColor('#210d3a'),7);pen.setCapStyle(Qt.RoundCap);p.setPen(pen);p.setBrush(Qt.NoBrush)
        p.drawArc(QRectF(113,108,74,74),130*16,280*16);p.drawLine(150,101,150,144)
        p.setFont(QFont('Adwaita Sans',11,QFont.DemiBold));p.drawText(QRectF(70,200,160,25),Qt.AlignCenter,'Отключить' if self.active else 'Подключить')
        if self.hasFocus():p.setPen(QPen(QColor('#f2eafb'),2));p.drawEllipse(QRectF(3,3,294,294))
    def set_active(self,active):
        changed=self.active!=bool(active);self.active=bool(active)
        self.setAccessibleName('Отключить соединение' if active else 'Включить соединение')
        if changed:self._pulse_started=time.monotonic()
        self.update()


class Window(QMainWindow):
    def __init__(self):
        super().__init__();self.setWindowTitle('zhub');self.resize(1280,860);self.setMinimumSize(1080,760)
        self.tasks=[];self.state={};self.polling=False;self.inflight=False;self.mode='zapret';self.loaded=False;self.apps=installed_apps();self.app_rows=[]
        self.network_check_running=False;self.backup_running=False
        self.favorites=set();self.preferences_dirty=False;self.preferences_initialized=False;self.notification_snapshot=None
        root=QWidget();self.setCentralWidget(root);layout=QHBoxLayout(root);layout.setContentsMargins(20,20,20,20);layout.setSpacing(28)
        sidebar=QWidget();sidebar.setObjectName('sidebar');sidebar.setProperty('weatherSurface',True);sidebar.setProperty('weatherRadius',20);sidebar.setFixedWidth(194);side=QVBoxLayout(sidebar);side.setContentsMargins(16,26,16,20)
        brand=QLabel('zhub');brand.setObjectName('brand');side.addWidget(brand)
        desc=QLabel('Твоя сеть. Твои правила.');desc.setObjectName('subtitle');desc.setWordWrap(True);side.addWidget(desc);side.addSpacing(28)
        self.nav=QListWidget();self.nav.addItems(['Подключение','Сервисы','Стратегии','VPN-серверы','Приложения','История','Настройки']);side.addWidget(self.nav)
        self.detailed_mode=QCheckBox('Подробный режим');self.detailed_mode.setAccessibleName('Подробный режим интерфейса');side.addWidget(self.detailed_mode)
        self.save_prefs_button=self.button(side,'Сохранить выбор',self.save_preferences);self.save_prefs_button.setToolTip('Сохранить подробный режим и избранные стратегии')
        self.connection=QLabel('Соединяемся со службой');self.connection.setObjectName('subtitle');self.connection.setWordWrap(True);side.addWidget(self.connection)
        layout.addWidget(sidebar);self.stack=QStackedWidget();layout.addWidget(self.stack,1);self.nav.currentRowChanged.connect(self.navigate)
        self.detailed_mode.toggled.connect(self.view_mode_changed)
        page=self.page('Подключение','Zapret для доступа к сервисам. VPN для выбранных приложений.')
        self.banner=QLabel();self.banner.setObjectName('note');self.banner.setProperty('weatherSurface',True);self.banner.setProperty('weatherRadius',10);self.banner.setWordWrap(True);page.addWidget(self.banner)
        home_actions=QHBoxLayout();self.diagnose_button=self.button(home_actions,'Мастер проверки установки',self.check_installation);self.undo_button=self.button(home_actions,'Вернуть прошлую стратегию',lambda:self.call('undo_strategy'));self.network_button=self.button(home_actions,'Сеть и DNS',self.check_network);page.addLayout(home_actions)
        body=QHBoxLayout();body.setSpacing(26);center=QVBoxLayout();body.addLayout(center,3)
        segment=QFrame();segment.setObjectName('segment');segment.setProperty('weatherSurface',True);segment.setProperty('weatherRadius',14);modes=QHBoxLayout(segment);self.mode_buttons={}
        for key,title in [('zapret','Zapret'),('vpn','VPN')]:
            b=QPushButton(title);b.setObjectName('mode');b.setCheckable(True);b.clicked.connect(lambda _,k=key:self.select_mode(k));self.mode_buttons[key]=b;modes.addWidget(b)
        center.addWidget(segment);center.addStretch()
        self.status_label=QLabel('Нет подключения');self.status_label.setObjectName('status');self.status_label.setAlignment(Qt.AlignCenter);center.addWidget(self.status_label)
        row=QHBoxLayout();row.addStretch();self.power=PowerDial();self.power.clicked.connect(self.power_clicked);row.addWidget(self.power);row.addStretch();center.addLayout(row)
        self.power_hint=QLabel();self.power_hint.setObjectName('subtitle');self.power_hint.setAlignment(Qt.AlignCenter);self.power_hint.setWordWrap(True);center.addWidget(self.power_hint)
        self.server_box=QWidget();self.server_box.setProperty('weatherSurface',True);v=QVBoxLayout(self.server_box);v.addWidget(QLabel('Сервер VPN'));self.home_servers=QComboBox();self.home_servers.setMinimumHeight(44);v.addWidget(self.home_servers)
        self.button(v,'Добавить сервер',lambda:self.nav.setCurrentRow(3));center.addWidget(self.server_box)
        center.addStretch()
        rail=QFrame();rail.setObjectName('rail');rail.setProperty('weatherSurface',True);rail.setProperty('weatherRadius',18);rail.setFixedWidth(270);r=QVBoxLayout(rail);r.setContentsMargins(22,25,22,25);r.setSpacing(12)
        title=QLabel('Автопроверка');title.setObjectName('railTitle');r.addWidget(title)
        self.auto_status=QLabel();self.auto_status.setWordWrap(True);r.addWidget(self.auto_status)
        self.next_check=QLabel();self.next_check.setObjectName('subtitle');self.next_check.setWordWrap(True);r.addWidget(self.next_check)
        self.progress=QProgressBar();self.progress.setTextVisible(False);r.addWidget(self.progress)
        self.scan_label=QLabel();self.scan_label.setWordWrap(True);r.addWidget(self.scan_label)
        self.check_button=self.button(r,'Проверить сейчас',lambda:self.call('check'),True)
        self.scan_button=self.button(r,'Выбрать лучшую',lambda:self.call('failover',force=True))
        self.cancel_button=self.button(r,'Отменить подбор',lambda:self.call('cancel'));r.addStretch()
        t=QLabel('Текущая стратегия');t.setObjectName('subtitle');r.addWidget(t);self.current_strategy=QLabel();self.current_strategy.setWordWrap(True);r.addWidget(self.current_strategy)
        self.last_check=QLabel();self.last_check.setObjectName('subtitle');self.last_check.setWordWrap(True);r.addWidget(self.last_check)
        favorite_title=QLabel('Избранные сервисы');favorite_title.setObjectName('railTitle');r.addWidget(favorite_title)
        self.favorite_services_list=QListWidget();self.favorite_services_list.setObjectName('favoriteServices');self.favorite_services_list.setProperty('weatherSurface',True);self.favorite_services_list.setAccessibleName('Список избранных сервисов');self.favorite_services_list.setMaximumHeight(104);r.addWidget(self.favorite_services_list)
        self.favorite_services_list.itemSelectionChanged.connect(self.update_favorite_service_button)
        self.favorite_service_check_button=self.button(r,'Проверить сервис',self.check_selected_favorite_service)
        body.addWidget(rail);page.addLayout(body,1)
        page=self.page('Сервисы','Проверяем каждый адрес. Доступность важнее скорости.')
        self.auto=QCheckBox('Проверять сервисы каждый час');self.auto.setAccessibleName('Автоматическая проверка сервисов');page.addWidget(self.auto)
        self.auto_strategy=QCheckBox('При сбое автоматически выбирать лучшую стратегию');self.auto_strategy.setAccessibleName('Автоматический выбор стратегии');page.addWidget(self.auto_strategy)
        auto_note=QLabel('Если автовыбор выключен то Zhub будет только проверять сервисы. Стратегию можно запустить вручную на вкладке «Стратегии».')
        auto_note.setObjectName('subtitle');auto_note.setWordWrap(True);page.addWidget(auto_note)
        service_filters=QHBoxLayout()
        self.services_search=QLineEdit();self.services_search.setClearButtonEnabled(True);self.services_search.setPlaceholderText('Найти сервис');self.services_search.setAccessibleName('Поиск сервиса');self.services_search.textChanged.connect(self.filter_services);service_filters.addWidget(self.services_search,2)
        self.service_filter=QComboBox();self.service_filter.addItems(['Все сервисы','Есть сбои','Не проверены']);self.service_filter.setAccessibleName('Фильтр состояния сервисов');self.service_filter.currentIndexChanged.connect(self.filter_services);service_filters.addWidget(self.service_filter,1)
        page.addLayout(service_filters)
        self.service_summary=QLabel();self.service_summary.setObjectName('subtitle');self.service_summary.setAccessibleName('Сводка доступности сервисов');page.addWidget(self.service_summary)
        self.services=self.table(['Проверять','Избранное','Сервис','Адреса','Результат']);self.services.setProperty('weatherSurface',True);page.addWidget(self.services)
        self.services.itemChanged.connect(self.update_favorite_services)
        self.notify_failures=QCheckBox('Показывать уведомления о сбоях и восстановлении');page.addWidget(self.notify_failures)
        self.retry_failed_button=self.button(page,'Перепроверить только сбои',lambda:self.call('check_failed'))
        self.save_monitor_button=self.button(page,'Сохранить настройки проверок',self.save_services,True)
        page=self.page('Стратегии','Сначала доступность всех адресов. Затем меньшая задержка.')
        self.strategy_search=QLineEdit();self.strategy_search.setClearButtonEnabled(True);self.strategy_search.setPlaceholderText('Найти стратегию');self.strategy_search.setAccessibleName('Поиск стратегии');self.strategy_search.textChanged.connect(self.filter_strategies);page.addWidget(self.strategy_search)
        preset_filters=QHBoxLayout();self.favorite_filter=QComboBox();self.favorite_filter.addItems(['Все стратегии','Избранные']);self.favorite_filter.currentIndexChanged.connect(self.filter_strategies);preset_filters.addWidget(self.favorite_filter)
        self.favorite_button=self.button(preset_filters,'Добавить в избранное',self.toggle_favorite);page.addLayout(preset_filters)
        self.presets=self.table(['Стратегия','Доступно','Медиана','Результат']);self.presets.setProperty('weatherSurface',True);page.addWidget(self.presets)
        self.presets.itemSelectionChanged.connect(self.update_favorite_button)
        row=QHBoxLayout();self.button(row,'Проверить выбранную',self.select_strategy);self.button(row,'Проверить все',lambda:self.call('failover',force=True),True);page.addLayout(row)
        page=self.page('VPN-серверы','Одна ссылка на сервер или подписку. Всё сохраняется на компьютере.')
        self.link=QLineEdit();self.link.setEchoMode(QLineEdit.PasswordEchoOnEdit);self.link.setPlaceholderText('Вставь https://подписку или vless:// / vmess:// / trojan:// / ss://')
        row=QHBoxLayout();row.addWidget(self.link,1);self.button(row,'Добавить',self.add_link,True);page.addLayout(row)
        self.vpns=self.table(['Сервер','Протокол','Состояние','Пинг']);self.vpns.setProperty('weatherSurface',True);page.addWidget(self.vpns)
        self.vpns.itemSelectionChanged.connect(self.update_ping_button)
        ping_note=QLabel('Пинг отправляет один ICMP-запрос через обычную сеть. Некоторые VPN-серверы блокируют ICMP и не отвечают даже когда подключение работает.')
        ping_note.setObjectName('subtitle');ping_note.setWordWrap(True);page.addWidget(ping_note)
        row=QHBoxLayout();self.button(row,'Подключить выбранный',self.connect_vpn,True);self.ping_vpn_button=self.button(row,'Пинг выбранного',self.ping_vpn);self.button(row,'Удалить',self.delete_vpn);page.addLayout(row)
        backup_row=QHBoxLayout();self.export_backup_button=self.button(backup_row,'Экспортировать настройки',self.export_backup);self.import_backup_button=self.button(backup_row,'Восстановить из копии',self.import_backup);page.addLayout(backup_row)
        page=self.page('Приложения','Выбери установленные приложения и реши какие пойдут через VPN.')
        row=QHBoxLayout();row.addWidget(QLabel('Остальные приложения'));self.default_route=QComboBox();self.default_route.addItems(['Через VPN','Напрямую']);row.addWidget(self.default_route);page.addLayout(row)
        self.search=QLineEdit();self.search.setPlaceholderText('Найти приложение');self.search.textChanged.connect(self.filter_apps);page.addWidget(self.search)
        self.apps_table=self.table(['Приложение','Маршрут']);self.apps_table.setProperty('weatherSurface',True);self.apps_table.setIconSize(__import__('PySide6.QtCore',fromlist=['QSize']).QSize(24,24));page.addWidget(self.apps_table)
        note=QLabel('Правила действуют при VPN в Hub. Новые соединения получат новый маршрут.\nОбщий DNS идёт через VPN. Для sandbox и общих launchers отдельный процесс может быть недоступен.');note.setObjectName('subtitle');note.setWordWrap(True);page.addWidget(note)
        row=QHBoxLayout();self.button(row,'Обновить список',self.reload_apps);self.button(row,'Сохранить маршруты',self.save_rules,True);page.addLayout(row)
        page=self.page('История','Проверки сервисов и переключения стратегий.')
        self.history=self.table(['Время','Событие','До','После']);self.history.setProperty('weatherSurface',True);self.history.setWordWrap(True);self.history.setMinimumHeight(280);page.addWidget(self.history)
        self.history_detail=QLabel('Выбери запись чтобы увидеть сравнение результата.');self.history_detail.setObjectName('note');self.history_detail.setProperty('weatherSurface',True);self.history_detail.setProperty('weatherRadius',10);self.history_detail.setWordWrap(True);page.addWidget(self.history_detail)
        self.history.cellClicked.connect(self.show_history_comparison)
        self.button(page,'Скопировать безопасную диагностику',self.copy_diagnostics)
        page=self.page('Настройки','Выбирай погодный эффект для интерфейса.')
        page.addWidget(QLabel('Погодный эффект'))
        weather_hint=QLabel('Снег сохраняет волнистый рельеф даже в плотных сугробах. Проведи курсором по снегу чтобы он разлетелся и растаял.')
        weather_hint.setObjectName('subtitle');weather_hint.setWordWrap(True);page.addWidget(weather_hint)
        self.weather_mode=QComboBox();self.weather_mode.setAccessibleName('Погодный эффект в интерфейсе')
        for mode,title in [('off','Выключено'),('snow','Снег'),('rain','Дождь')]:self.weather_mode.addItem(title,mode)
        page.addWidget(self.weather_mode);page.addStretch()
        self.weather_settings=QSettings('Zhub','Zhub')
        saved_weather=self.weather_settings.value('weather/mode','off')
        if saved_weather not in WEATHER_MODES:saved_weather='off'
        self.weather_mode.setCurrentIndex(max(0,self.weather_mode.findData(saved_weather)))
        self.weather_layer=WeatherLayer(root);self.weather_layer.setGeometry(root.rect());self.weather_layer.set_mode(saved_weather)
        self.stack.currentChanged.connect(lambda _index:self.weather_layer.refresh_surfaces())
        self.weather_mode.currentIndexChanged.connect(self.change_weather_mode)
        self.nav.setCurrentRow(0);self.select_mode('zapret');self.populate_apps([])
        icon_path=Path(__file__).resolve().parent.parent/'assets'/'zhub.svg'
        self.setWindowIcon(QIcon(str(icon_path)) if icon_path.exists() else QIcon())
        self.tray=QSystemTrayIcon(self.windowIcon(),self);menu=QMenu();menu.addAction('Открыть',self.showNormal);self.tray_power=menu.addAction('Включить Zapret',self.toggle_zapret);self.tray_vpn=menu.addAction('Включить VPN',self.tray_connect_vpn);self.tray_vpn.setToolTip('Подключить выбранный профиль VPN')
        self.tray_check=menu.addAction('Проверить сервисы',lambda:self.call('check'))
        self.tray_retry=menu.addAction('Перепроверить сбои',lambda:self.call('check_failed'))
        self.tray_scan=menu.addAction('Выбрать лучшую стратегию',lambda:self.call('failover',force=True))
        self.tray_undo=menu.addAction('Вернуть прошлую стратегию',lambda:self.call('undo_strategy'))
        menu.addAction('Проверить установку',self.check_installation);menu.addSeparator();menu.addAction('Выход из интерфейса',self.quit_ui)
        self.tray.setContextMenu(menu);self.tray.activated.connect(lambda _:self.showNormal());self.tray.setToolTip('zhub');self.tray.show()
        self.timer=QTimer(self);self.timer.timeout.connect(self.refresh);self.timer.start(5000);self.refresh()

    def change_weather_mode(self,_index):
        mode=self.weather_mode.currentData()
        if mode not in WEATHER_MODES:return
        self.weather_layer.set_mode(mode)
        self.weather_settings.setValue('weather/mode',mode)

    def page(self,title,subtitle):
        w=QWidget();v=QVBoxLayout(w);v.setContentsMargins(0,8,0,0);v.setSpacing(16)
        for text,kind in [(title,'heading'),(subtitle,'subtitle')]:
            label=QLabel(text);label.setObjectName(kind);label.setWordWrap(True);v.addWidget(label)
        self.stack.addWidget(w);return v
    def button(self,layout,text,fn,primary=False):
        b=QPushButton(text);b.clicked.connect(fn)
        if primary:b.setObjectName('primary')
        layout.addWidget(b);return b
    def navigate(self,row):
        self.stack.setCurrentIndex(row)
    def apply_view_mode(self):
        simple=not self.detailed_mode.isChecked()
        for row in (2,4):self.nav.item(row).setHidden(simple)
        if simple and self.nav.currentRow() in (2,4):self.nav.setCurrentRow(0)
    def view_mode_changed(self,_checked):
        self.preferences_dirty=True;self.apply_view_mode()
    def save_preferences(self):
        if self.state.get('api_version',0)<3:
            self.error('Нужно обновить системную службу. Запусти update.sh из папки Zapret Hub.');return
        self.call('preferences',favorites=sorted(self.favorites),simple_mode=not self.detailed_mode.isChecked())
    def toggle_favorite(self):
        try:strategy=self.selected(self.presets)
        except ValueError as e:self.error(str(e));return
        if strategy in self.favorites:self.favorites.remove(strategy)
        else:self.favorites.add(strategy)
        self.preferences_dirty=True;self.update_favorite_button();self.filter_strategies()
    def update_favorite_button(self):
        if not hasattr(self,'favorite_button'):return
        try:strategy=self.selected(self.presets)
        except (ValueError,AttributeError):strategy=None
        self.favorite_button.setText('Убрать из избранного' if strategy in self.favorites else 'Добавить в избранное')
    def update_favorite_services(self,changed=None):
        if not hasattr(self,'favorite_services_list') or not hasattr(self,'services'):return
        if changed is not None and changed.column()==1 and changed.checkState()==Qt.Checked:
            monitor=self.services.item(changed.row(),0)
            if monitor and monitor.checkState()!=Qt.Checked:monitor.setCheckState(Qt.Checked)
        elif changed is not None and changed.column()==0 and changed.checkState()!=Qt.Checked:
            favorite=self.services.item(changed.row(),1)
            if favorite and favorite.checkState()==Qt.Checked:favorite.setCheckState(Qt.Unchecked)
        selected=self.favorite_services_list.currentItem()
        selected_id=selected.data(Qt.UserRole) if selected else None
        rows=[];table_ready=self.services.rowCount()>0 and self.services.item(0,1) is not None
        for row in range(self.services.rowCount()):
            favorite=self.services.item(row,1);name=self.services.item(row,2)
            if favorite and name and favorite.checkState()==Qt.Checked:
                rows.append((name.data(Qt.UserRole),name.text()))
        if not table_ready:
            catalog={item['id']:item['name'] for item in self.state.get('catalog',[])}
            rows=[(service_id,catalog.get(service_id,service_id)) for service_id in self.state.get('favorite_services',[])]
        results=self.state.get('results',{});self.favorite_services_list.blockSignals(True);self.favorite_services_list.clear()
        for service_id,name in rows:
            points=results.get(service_id,[])
            status='Не проверено' if not points else f"{sum(bool(point.get('ok')) for point in points)} / {len(points)} доступны"
            item=QListWidgetItem(f'{name} · {status}')
            item.setData(Qt.UserRole,service_id);self.favorite_services_list.addItem(item)
        if not rows:
            item=QListWidgetItem('Добавь сервис в избранное на странице «Сервисы»')
            item.setData(Qt.UserRole,None);self.favorite_services_list.addItem(item)
        restore=next((i for i in range(self.favorite_services_list.count()) if self.favorite_services_list.item(i).data(Qt.UserRole)==selected_id),0)
        self.favorite_services_list.setCurrentRow(restore);self.favorite_services_list.blockSignals(False)
        self.update_favorite_service_button()
    def update_favorite_service_button(self):
        if not hasattr(self,'favorite_service_check_button'):return
        item=self.favorite_services_list.currentItem();service_id=item.data(Qt.UserRole) if item else None
        self.favorite_service_check_button.setEnabled(bool(service_id) and not self.inflight and not self.state.get('busy'))
    def check_selected_favorite_service(self):
        item=self.favorite_services_list.currentItem();service_id=item.data(Qt.UserRole) if item else None
        if service_id:self.call('check',services=[service_id])
    def notify_transitions(self,state):
        active=bool(state.get('zapret_active'))
        catalog={item['id']:item['name'] for item in state.get('catalog',[])}
        results=state.get('results',{})
        monitored=set(state.get('services',[]))
        failed={service_id for service_id in monitored if results.get(service_id) and not all(point.get('ok',False) for point in results[service_id])}
        manual_check_at=state.get('last_manual_check_at',0)
        previous=self.notification_snapshot
        if previous is None:
            self.notification_snapshot=(active,failed,manual_check_at)
            return
        previous_active,previous_failed,previous_manual_check_at=previous
        if state.get('busy') in {'check','check_failed'}:
            # Keep the previous completion marker until the Hub releases its lock.
            # Some status replies are built before the check's finally block runs.
            self.notification_snapshot=(active,failed,previous_manual_check_at)
            return
        self.notification_snapshot=(active,failed,manual_check_at)
        if not state.get('notifications',True):return
        if manual_check_at and manual_check_at != previous_manual_check_at:
            points=[point for service_id in monitored for point in results.get(service_id,[])]
            passing=sum(bool(point.get('ok',False)) for point in points)
            video=next((point for point in results.get('youtube',[]) if point.get('url')=='YouTube video CDN'),None)
            summary=f'Проверка завершена. Сервисы {passing}/{len(points)} доступны.' if points else 'Проверка завершена. Результатов нет.'
            if video is not None:
                summary+=' '+('Видеопоток YouTube доступен.' if video.get('ok') else 'Видеопоток YouTube не отвечает.')
            warning=passing<len(points) or bool(video is not None and not video.get('ok'))
            icon=QSystemTrayIcon.MessageIcon.Warning if warning else QSystemTrayIcon.MessageIcon.Information
            self.tray.showMessage('Zhub',summary,icon,8000)
            return
        previous_active,previous_failed=previous[:2];events=[]
        if previous_active and not active and state.get('mode')=='zapret':events.append('Zapret остановился.')
        elif not previous_active and active and state.get('mode')=='zapret':events.append('Zapret снова работает.')
        new_failures=failed-previous_failed
        recovered=(previous_failed-failed)&monitored
        if new_failures:events.append('Найдены сбои: '+', '.join(catalog.get(service_id,service_id) for service_id in sorted(new_failures))+'.')
        if recovered:events.append('Снова доступны: '+', '.join(catalog.get(service_id,service_id) for service_id in sorted(recovered))+'.')
        if events:
            warning=bool(new_failures or (previous_active and not active and state.get('mode')=='zapret'))
            icon=QSystemTrayIcon.MessageIcon.Warning if warning else QSystemTrayIcon.MessageIcon.Information
            self.tray.showMessage('Zhub', '\n'.join(events), icon, 8000)
    def check_installation(self):
        def diagnose():
            if self.state.get('api_version',0)<3:return local_diagnose()
            try:return rpc({'op':'diagnose'})
            except Exception:return local_diagnose()
        self.task(diagnose,self.show_diagnostics)
    def show_diagnostics(self,report):
        lines=[]
        for check in report.get('checks',[]):
            marker='[OK]' if check.get('ok') else '[!]'
            lines.append(f"{marker}  {check.get('label','Проверка')} — {check.get('detail','')}")
        box=QMessageBox(self);box.setWindowTitle('Мастер проверки установки')
        box.setText('Все основные компоненты готовы.' if report.get('ok') else 'Нашлись пункты которые требуют внимания.')
        box.setInformativeText('\n'.join(lines) or 'Служба не вернула список проверок.')
        box.setStandardButtons(QMessageBox.StandardButton.Ok);box.exec()
        self.banner.setText('Проверка завершена. Все компоненты работают.' if report.get('ok') else 'Проверка завершена. Открой диагностику и исправь пункты со знаком !')
    @staticmethod
    def format_comparison_side(side):
        if not side:return 'Нет данных'
        latency=f" · {side['median_ms']:.0f} мс" if side.get('median_ms') is not None else ''
        return f"{side.get('strategy','—')} · {side.get('passed',0)}/{side.get('total',0)} адресов{latency}"
    def show_history_comparison(self,row,_column=0):
        item=self.history.item(row,0)
        entry=item.data(Qt.UserRole) if item else None
        comparison=(entry or {}).get('comparison') or {}
        if not comparison:
            self.history_detail.setText((entry or {}).get('message','Для этой записи сравнение не сохранено.'))
            return
        before=self.format_comparison_side(comparison.get('before'));after=self.format_comparison_side(comparison.get('after'))
        self.history_detail.setText(f'До  {before}\nПосле  {after}')
    def table(self,headers):
        t=QTableWidget(0,len(headers));t.setHorizontalHeaderLabels(headers);t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch);t.verticalHeader().hide();t.verticalHeader().setDefaultSectionSize(54)
        t.setSelectionBehavior(QAbstractItemView.SelectRows);t.setSelectionMode(QAbstractItemView.SingleSelection);t.setEditTriggers(QAbstractItemView.NoEditTriggers);t.setShowGrid(False);return t
    def task(self,fn,success,error=None):
        t=Task(fn);self.tasks.append(t);t.done.connect(success);t.failed.connect(error or self.error)
        t.finished.connect(lambda:self.tasks.remove(t));t.finished.connect(t.deleteLater);t.start()
    def error(self,message):QMessageBox.warning(self,'Не выполнено',message)
    def call(self,op,**args):
        if self.inflight and op!='cancel':self.error('Дождись завершения текущей операции или отмени подбор.');return
        if op in {'failover','rules'} and self.state.get('api_version',0)<2:self.error('Нужно обновить системную службу: запусти update.sh из папки Zapret Hub.');return
        if op in {'preferences','check_failed','undo_strategy'} and self.state.get('api_version',0)<3:self.error('Нужно обновить системную службу: запусти update.sh из папки Zapret Hub.');return
        if op=='check' and args.get('services') and self.state.get('api_version',0)<4:self.error('Для проверки одного сервиса обнови системную службу через update.sh.');return
        if op=='import' and self.state and self.state.get('api_version',0)<6:self.error('Обнови системную службу до API 6 через update.sh чтобы импортировать Hysteria2 и большие подписки.');return
        if op=='ping_vpn' and self.state.get('api_version',0)<7:self.error('Обнови системную службу до API 7 через update.sh чтобы проверять VPN-серверы.');return
        if op=='settings' and self.state.get('api_version',0)<7:self.error('Обнови системную службу до API 7 через update.sh чтобы сохранять раздельные настройки автопроверки и выбора стратегии.');return
        if op in {'backup_export','backup_import'} and self.state.get('api_version',0)<5:self.error('Нужно обновить системную службу через update.sh.');return
        if op!='cancel':self.inflight=True
        self.banner.setText('Выполняется операция…');self.update_controls()
        def done(s):
            if op!='cancel':self.inflight=False
            # The service builds the reply before its finally block releases the
            # lock. Receiving the reply means the operation has now completed.
            import_summary=s.pop('import_summary',None) if op=='import' and isinstance(s,dict) else None
            if isinstance(s,dict):s['busy']=''
            if op=='preferences':self.preferences_dirty=False
            self.render(s)
            if op=='rules':self.populate_apps(s.get('rules',[]))
            if op=='import':self.link.clear()
            if op=='ping_vpn':
                result=s.get('vpn_pings',{}).get(args.get('id'),{})
                if result.get('ok'):
                    latency='<1 мс' if result.get('under_1ms') else (f"{result['ms']:g} мс" if result.get('ms') is not None else 'ответ получен')
                    self.banner.setText('Пинг VPN-сервера: '+latency)
                else:self.banner.setText('VPN-сервер не ответил на ICMP-пинг. Он может блокировать такие запросы.')
            if import_summary is not None:
                accepted=int(import_summary.get('accepted',0));skipped=int(import_summary.get('skipped',0))
                message=f'Добавлено VPN-профилей: {accepted}.'
                if skipped:message+=f' Пропущено: {skipped} профиля с неподдерживаемыми или небезопасными параметрами.'
                self.banner.setText(message)
                if skipped:QMessageBox.warning(self,'Импорт VPN-подписки',message)
                else:QMessageBox.information(self,'Импорт VPN-подписки',message)
        def failed(message):
            if op!='cancel':self.inflight=False
            self.update_controls();self.error(message)
            self.refresh()
        self.task(lambda:rpc({'op':op,**args}),done,failed)
    def refresh(self):
        if self.polling:return
        self.polling=True
        def good(s):self.polling=False;self.render(s)
        def bad(e):
            self.polling=False;self.connection.setText('Служба недоступна');self.banner.setText('Не удалось связаться со службой. Проверь установку и состояние zapret-hub.')
            if not self.state:self.render({'catalog':[{k:v for k,v in c.items() if k!='domains'}|{'domain_count':len(c['domains'])} for c in catalog()], 'strategies':strategies(),'profiles':[],'rules':[],'services':[c['id'] for c in catalog() if c['monitor']]})
            self.power.setEnabled(False)
        self.task(lambda:rpc({'op':'status'}),good,bad)
    def select_mode(self,key):
        self.mode=key
        for k,b in self.mode_buttons.items():b.setChecked(k==key)
        self.server_box.setVisible(key=='vpn')
        self.favorite_services_list.setVisible(key=='zapret')
        if hasattr(self,'weather_layer'):self.weather_layer.refresh_surfaces()
        self.update_controls()
    def update_controls(self):
        if not hasattr(self,'power'):return
        active=self.state.get('mode')=='vpn' if self.mode=='vpn' else self.state.get('zapret_active',False)
        self.power.set_active(active);self.power.setEnabled(bool(self.state.get('installed')) and not self.inflight and not self.state.get('busy'))
        if hasattr(self,'status_label'):self.status_label.setText(('VPN подключён' if self.mode=='vpn' else 'Zapret включён') if active else ('Подключить VPN' if self.mode=='vpn' else 'Включить Zapret'))
        self.power_hint.setText('Выбранный сервер и правила приложений' if self.mode=='vpn' else 'Доступ к сервисам без VPN')
        if hasattr(self,'network_button'):self.network_button.setEnabled(not self.network_check_running and not self.inflight and not self.state.get('busy'))
        if hasattr(self,'export_backup_button'):
            can_backup=self.state.get('api_version',0)>=5 and not self.backup_running and not self.inflight and not self.state.get('busy')
            self.export_backup_button.setEnabled(can_backup);self.import_backup_button.setEnabled(can_backup)
        if hasattr(self,'tray_power'):
            self.tray_power.setText('Отключить Zapret' if self.state.get('zapret_active') else 'Включить Zapret');self.tray_power.setEnabled(self.power.isEnabled())
            self.tray_vpn.setText('VPN подключён' if self.state.get('mode')=='vpn' else 'Включить VPN')
            self.tray_vpn.setEnabled(bool(self.state.get('installed')) and self.state.get('mode')!='vpn' and not self.inflight and not self.state.get('busy'))
            self.tray_check.setEnabled(bool(self.state.get('installed')) and not self.inflight and not self.state.get('busy'))
            self.tray_retry.setEnabled(bool(self.state.get('installed')) and self.state.get('api_version',0)>=3 and not self.inflight and not self.state.get('busy'))
            can_scan=self.state.get('api_version',0)>=2 and self.state.get('mode')=='zapret' and self.state.get('zapret_active') and not self.inflight and not self.state.get('busy')
            self.tray_scan.setEnabled(can_scan);self.scan_button.setEnabled(can_scan)
            self.tray_undo.setEnabled(self.state.get('api_version',0)>=3 and self.state.get('undo_available',False) and self.state.get('zapret_active') and not self.inflight and not self.state.get('busy'))
            self.tray.setToolTip('zhub · '+('Zapret работает' if self.state.get('zapret_active') else 'Zapret выключен'))
        if hasattr(self,'undo_button'):
            self.undo_button.setEnabled(self.state.get('api_version',0)>=3 and self.state.get('undo_available',False) and self.state.get('zapret_active') and not self.inflight and not self.state.get('busy'))
        if hasattr(self,'save_prefs_button'):
            self.save_prefs_button.setEnabled(not self.inflight and not self.state.get('busy'))
            self.detailed_mode.setEnabled(not self.inflight and not self.state.get('busy'))
            self.favorite_button.setEnabled(not self.inflight and not self.state.get('busy'))
        if hasattr(self,'retry_failed_button'):
            has_failed=any(points and not all(p.get('ok',False) for p in points) for points in self.state.get('results',{}).values())
            self.retry_failed_button.setEnabled(self.state.get('api_version',0)>=3 and has_failed and not self.inflight and not self.state.get('busy'))
        if hasattr(self,'favorite_service_check_button'):
            self.update_favorite_service_button()
        if hasattr(self,'save_monitor_button'):
            self.save_monitor_button.setEnabled(self.state.get('api_version',0)>=7 and not self.inflight and not self.state.get('busy'))
            if self.state.get('api_version',0)<7:self.save_monitor_button.setToolTip('Обнови системную службу через update.sh чтобы сохранять настройки автопроверки и выбора стратегии.')
        if hasattr(self,'ping_vpn_button'):
            self.update_ping_button()
    def update_ping_button(self):
        if not hasattr(self,'ping_vpn_button'):return
        selected=self.vpns.currentRow()>=0 and self.vpns.currentRow()<self.vpns.rowCount()
        ready=self.state.get('api_version',0)>=7 and selected and not self.inflight and not self.state.get('busy')
        self.ping_vpn_button.setEnabled(bool(ready))
    def toggle_zapret(self):self.call('mode',mode='off' if self.state.get('zapret_active') else 'zapret')
    def tray_connect_vpn(self):
        if self.state.get('mode') == 'vpn':return
        self.select_mode('vpn')
        profile_id=self.home_servers.currentData()
        if profile_id:self.call('vpn',id=profile_id)
        else:
            self.showNormal();self.nav.setCurrentRow(3)
            self.banner.setText('Добавь VPN-сервер чтобы подключиться из трея.')
    def check_network(self):
        self.network_check_running=True;self.network_button.setEnabled(False)
        def failed(message):self.network_check_running=False;self.network_button.setEnabled(True);self.error(message)
        self.task(lambda:diagnose_network(self.state.get('mode','off')),self.show_network_report,failed)
    @staticmethod
    def route_summary(route):
        if not route.get('ok'):return 'Маршрут не найден. '+route.get('detail','')
        pieces=[route.get('device','неизвестный интерфейс')]
        if route.get('gateway'):pieces.append('шлюз '+str(route['gateway']))
        if route.get('source'):pieces.append('адрес '+str(route['source']))
        if route.get('table') and route['table'] not in {'main',254}:pieces.append('таблица '+str(route['table']))
        return ' · '.join(pieces)
    def show_network_report(self,report):
        self.network_check_running=False;self.network_button.setEnabled(True)
        mode={'zapret':'Zapret','vpn':'VPN Hub','off':'выключено'}.get(report.get('mode'),'неизвестно')
        lines=['Режим '+mode,'','Маршруты в интернете',
               'IPv4 1.1.1.1 · '+self.route_summary(report.get('internet_route',{})),
               'IPv6 Cloudflare · '+self.route_summary(report.get('ipv6_route',{})), '', 'Системные DNS']
        for item in report.get('dns_servers',[]):lines.append(item['address']+' · '+self.route_summary(item.get('route',{})))
        if not report.get('dns_servers'):lines.append('DNS-серверы в /etc/resolv.conf не найдены.')
        lines.extend(['','',report.get('note','')])
        QMessageBox.information(self,'Проверка сети и DNS','\n'.join(lines))
    def backup_password(self,confirm=False):
        password,ok=QInputDialog.getText(self,'Пароль резервной копии','Введи пароль длиной не меньше 12 символов',QLineEdit.Password)
        if not ok:return None
        if len(password)<12:self.error('Пароль должен содержать не меньше 12 символов.');return None
        if confirm:
            repeated,ok=QInputDialog.getText(self,'Подтверждение пароля','Введи пароль ещё раз',QLineEdit.Password)
            if not ok:return None
            if password!=repeated:self.error('Пароли не совпали.');return None
        return password
    def export_backup(self):
        if self.state.get('api_version',0)<5:self.error('Обнови системную службу через update.sh.');return
        path,_=QFileDialog.getSaveFileName(self,'Сохранить зашифрованную копию',str(Path.home()/'zhub-backup.zhub'),'Зашифрованная копия Zhub (*.zhub)')
        if not path:return
        password=self.backup_password(confirm=True)
        if password is None:return
        self.backup_running=True;self.export_backup_button.setEnabled(False);self.import_backup_button.setEnabled(False)
        def saved(result):
            self.backup_running=False;self.export_backup_button.setEnabled(True);self.import_backup_button.setEnabled(True)
            try:blob=base64.b64decode(result['encrypted'],validate=True)
            except Exception:self.error('Служба вернула некорректный файл резервной копии.');return
            from .backup import MAX_BACKUP_SIZE
            if len(blob)>MAX_BACKUP_SIZE:self.error('Резервная копия превышает допустимый размер.');return
            target=QSaveFile(path);target.setDirectWriteFallback(False)
            if not target.open(QIODevice.WriteOnly):self.error('Не удалось создать файл резервной копии.');return
            if target.write(blob)!=len(blob):target.cancelWriting();self.error('Не удалось записать резервную копию целиком.');return
            if not target.commit():self.error('Не удалось сохранить резервную копию.');return
            try:os.chmod(path,0o600)
            except OSError:self.error('Копия сохранена. Не удалось установить закрытые права доступа.');return
            self.banner.setText('Зашифрованная резервная копия сохранена. Пароль не потеряй.')
        def failed(message):self.backup_running=False;self.export_backup_button.setEnabled(True);self.import_backup_button.setEnabled(True);self.error(message)
        self.task(lambda:rpc({'op':'backup_export','passphrase':password}),saved,failed)
    def import_backup(self):
        if self.state.get('api_version',0)<5:self.error('Обнови системную службу через update.sh.');return
        if self.state.get('mode')=='vpn':self.error('Сначала отключи VPN в Hub.');return
        path,_=QFileDialog.getOpenFileName(self,'Выбрать резервную копию',str(Path.home()),'Зашифрованная копия Zhub (*.zhub)')
        if not path:return
        fd=None
        try:
            from .backup import MAX_BACKUP_SIZE
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):raise ValueError('Выбери обычный файл резервной копии.')
            if info.st_size>MAX_BACKUP_SIZE:raise ValueError('Файл резервной копии слишком большой.')
            with os.fdopen(os.dup(fd),'rb') as stream:blob=stream.read(MAX_BACKUP_SIZE+1)
            if len(blob)>MAX_BACKUP_SIZE:raise ValueError('Файл резервной копии слишком большой.')
        except (OSError,ValueError) as error:self.error(str(error));return
        finally:
            if fd is not None:os.close(fd)
        password=self.backup_password()
        if password is None:return
        answer=QMessageBox.question(self,'Восстановить настройки','Будут заменены сохранённые настройки, маршруты приложений и VPN-профили. Если изменится мониторинг, служба Zapret перезапустится.',QMessageBox.Yes|QMessageBox.No,QMessageBox.No)
        if answer!=QMessageBox.Yes:return
        encoded=base64.b64encode(blob).decode('ascii');self.backup_running=True;self.import_backup_button.setEnabled(False);self.export_backup_button.setEnabled(False)
        def restored(state):
            self.backup_running=False;state['busy']='';self.import_backup_button.setEnabled(True);self.export_backup_button.setEnabled(True);self.loaded=False;self.preferences_dirty=False
            self.render(state);self.banner.setText('Настройки и VPN-профили восстановлены. VPN оставлен отключённым.')
        def failed(message):self.backup_running=False;self.import_backup_button.setEnabled(True);self.export_backup_button.setEnabled(True);self.error(message)
        self.task(lambda:rpc({'op':'backup_import','encrypted':encoded,'passphrase':password}),restored,failed)
    def copy_diagnostics(self):
        state=self.state
        report={
            'app':'zhub','api_version':state.get('api_version'),'mode':state.get('mode'),
            'zapret_active':state.get('zapret_active'),'external_vpn':state.get('external_vpn'),
            'strategy':self.current_strategy.text(),'checked_at':state.get('checked_at'),
            'services':state.get('results',{}),'scan':state.get('scan',{}),
        }
        QApplication.clipboard().setText(json.dumps(report,ensure_ascii=False,indent=2))
        self.banner.setText('Безопасная диагностика скопирована. VPN-ссылки и ключи не включены.')
    def power_clicked(self):
        if self.mode=='zapret':self.toggle_zapret()
        elif self.state.get('mode')=='vpn':self.call('mode',mode='off')
        elif self.home_servers.currentData():self.call('vpn',id=self.home_servers.currentData())
        else:self.nav.setCurrentRow(3)
    def fill(self,table,rows,ids=None):
        selected=table.item(table.currentRow(),0).data(Qt.UserRole) if table.currentRow()>=0 and table.item(table.currentRow(),0) else None
        table.setRowCount(len(rows))
        for i,row in enumerate(rows):
            for j,text in enumerate(row):table.setItem(i,j,QTableWidgetItem(str(text)))
            if ids:
                table.item(i,0).setData(Qt.UserRole,ids[i])
                if ids[i]==selected:table.selectRow(i)
    def render(self,s):
        self.state=s;self.connection.setText('Служба подключена' if s.get('installed') else 'Режим просмотра')
        if not self.loaded:self.select_mode('vpn' if s.get('mode')=='vpn' else 'zapret')
        if s.get('api_version',0)<6:message='Нужно обновить системную службу до API 6. Интерфейс уже обновлён.'
        elif s.get('api_version',0)<7:message='Обнови системную службу до API 7 чтобы раздельно управлять автопроверкой и проверять пинг VPN-серверов.'
        elif s.get('busy'):message=s['busy']
        elif s.get('external_vpn'):message='Обнаружен внешний VPN. Zhub не управляет им.'
        elif s.get('mode')=='zapret' and not s.get('zapret_active'):message='Служба Zapret остановлена. Нажми кнопку для запуска и проверь журнал при повторной ошибке.'
        elif s.get('mode')=='zapret' and any(point.get('url')=='YouTube video CDN' and not point.get('ok') for point in s.get('results',{}).get('youtube',[])):
            message='Видеопоток YouTube не отвечает. Нажми «Выбрать лучшую» чтобы проверить другие стратегии.'
        elif s.get('mode')=='off':message='Zapret выключен. Нажми кнопку чтобы включить.'
        else:message='Всё готово к подключению.'
        self.banner.setText(message)
        if not self.preferences_dirty:
            self.favorites=set(s.get('favorites',[]))
            self.detailed_mode.blockSignals(True);self.detailed_mode.setChecked(not s.get('simple_mode',True));self.detailed_mode.blockSignals(False)
            self.apply_view_mode();self.preferences_initialized=True
        self.update_controls()
        selected=self.home_servers.currentData();self.home_servers.blockSignals(True);self.home_servers.clear()
        for profile in s['profiles']:self.home_servers.addItem(profile['name'],profile['id'])
        if not s['profiles']:self.home_servers.addItem('Сначала добавь ссылку',None)
        self.home_servers.setCurrentIndex(max(0,self.home_servers.findData(selected or s.get('active_profile'))));self.home_servers.blockSignals(False)
        scan=s.get('scan',{});scanning=scan.get('running',False)
        if not s.get('auto',False):auto_status='Автопроверка выключена'
        elif s.get('auto_strategy',True):auto_status='Ежечасная проверка и автоматический подбор при сбое включены'
        else:auto_status='Ежечасная проверка включена. Автовыбор стратегии выключен'
        self.auto_status.setText(auto_status)
        self.next_check.setText(('Следующая проверка\n'+time.strftime('%H:%M',time.localtime(s['next_check'])) if s.get('next_check') else 'Расписание появится после установки') if s.get('auto',False) else 'Расписание отключено')
        self.progress.setRange(0,max(1,scan.get('total',1)));self.progress.setValue(scan.get('done',0));self.progress.setVisible(scanning)
        self.scan_label.setText(f"{scan.get('done',0)} из {scan.get('total',0)}\\n{scan.get('current','')}".replace('\\n','\n') if scanning else ('Автовыбор выключен. Для ручного подбора открой вкладку «Стратегии».' if not s.get('auto_strategy',True) else 'При сбое сравним все стратегии и подтвердим лучший результат.'))
        self.cancel_button.setVisible(scanning);self.scan_button.setEnabled(s.get('api_version',0)>=2 and not self.inflight and not s.get('busy') and s.get('mode')=='zapret' and s.get('zapret_active'))
        self.check_button.setEnabled(bool(s.get('installed')) and not self.inflight and not s.get('busy'))
        self.current_strategy.setText(next((x['name'] for x in s['strategies'] if x['id']==s.get('strategy')),'Не определена'))
        self.last_check.setText('Последняя проверка\n'+time.strftime('%d.%m %H:%M',time.localtime(s['checked_at'])) if s.get('checked_at') else 'Ещё не проверяли')
        if not self.loaded:
            self.auto.setChecked(s.get('auto',True));self.auto_strategy.setChecked(s.get('auto_strategy',True));self.notify_failures.setChecked(s.get('notifications',True));self.services.setRowCount(len(s['catalog']))
            for i,c in enumerate(s['catalog']):
                item=QTableWidgetItem();item.setFlags(Qt.ItemIsEnabled|Qt.ItemIsUserCheckable);item.setCheckState(Qt.Checked if c['id'] in s['services'] else Qt.Unchecked);self.services.setItem(i,0,item)
                favorite=QTableWidgetItem();favorite.setFlags(Qt.ItemIsEnabled|Qt.ItemIsUserCheckable);favorite.setCheckState(Qt.Checked if c['id'] in s.get('favorite_services',[]) else Qt.Unchecked);self.services.setItem(i,1,favorite)
                name_item=QTableWidgetItem(c['name']);name_item.setData(Qt.UserRole,c['id']);self.services.setItem(i,2,name_item);self.services.setItem(i,3,QTableWidgetItem(str(len(c['checks']))))
            self.populate_apps(s.get('rules',[]));self.default_route.setCurrentIndex(0 if s.get('default_route','vpn')=='vpn' else 1);self.loaded=bool(s.get('installed'))
        for i,c in enumerate(s['catalog']):
            points=s.get('results',{}).get(c['id'],[])
            text='Не проверено' if not points else f"{sum(p['ok'] for p in points)} / {len(points)} доступны"
            self.services.setItem(i,4,QTableWidgetItem(text));self.services.item(i,4).setToolTip('\n'.join(f"{p.get('url','Адрес')}: HTTP {p.get('code','—')}" for p in points))
        self.filter_services()
        ratings=s.get('ratings',{});rows=[]
        for item in s['strategies']:
            r=ratings.get(item['id'],{});rows.append((item['name'],f"{r.get('passed','—')} / {r.get('total','—')}",f"{r['ms']:.0f} мс" if r.get('ms') is not None else '—','Активна' if item['id']==s.get('strategy') else ('Ошибка проверки' if r.get('error') else ('Проверена' if r.get('time') else 'Не проверена'))))
        self.fill(self.presets,rows,[x['id'] for x in s['strategies']])
        self.filter_strategies()
        self.update_favorite_button()
        pings=s.get('vpn_pings',{})
        vpn_rows=[]
        for profile in s['profiles']:
            result=pings.get(profile['id'])
            ping_text=('<1 мс' if result and result.get('ok') and result.get('under_1ms') else (f"{result['ms']:g} мс" if result and result.get('ok') and result.get('ms') is not None else ('Ответ есть' if result and result.get('ok') else ('Нет ответа' if result else 'Не проверен'))))
            vpn_rows.append((profile['name'],profile['kind'],'Подключён' if s.get('mode')=='vpn' and profile['id']==s.get('active_profile') else 'Готов',ping_text))
        self.fill(self.vpns,vpn_rows,[x['id'] for x in s['profiles']])
        for row,profile in enumerate(s['profiles']):
            result=pings.get(profile['id'])
            self.vpns.item(row,3).setToolTip(result.get('detail','') if result else 'Нажми «Пинг выбранного» чтобы проверить ICMP-ответ.')
        history=s.get('history',[]);self.history.setRowCount(len(history))
        for i,entry in enumerate(history):
            comparison=entry.get('comparison',{});before=comparison.get('before',{});after=comparison.get('after',{})
            values=[time.strftime('%d.%m %H:%M',time.localtime(entry.get('time',0))),entry.get('message',''),self.format_comparison_side(before) if before else '—',self.format_comparison_side(after) if after else '—']
            for column,value in enumerate(values):
                item=QTableWidgetItem(str(value))
                if column==0:item.setData(Qt.UserRole,entry)
                self.history.setItem(i,column,item)
        self.history_detail.setText('Выбери запись чтобы увидеть сравнение результата.')
        self.update_favorite_services();self.notify_transitions(s)
    def populate_apps(self,rules):
        mapping={r['process']:r['route'] for r in rules};self.app_rows=list(self.apps)
        known={target for x in self.apps for target in x.get('targets',[x['process']])}
        for process in mapping:
            if process not in known:self.app_rows.append({'name':Path(process).name+' (сохранённое правило)','process':process,'icon':'application-x-executable','reason':''})
        self.apps_table.setRowCount(len(self.app_rows))
        for i,a in enumerate(self.app_rows):
            item=QTableWidgetItem(a['name']);icon=QIcon(a['icon']) if a['icon'].startswith('/') else QIcon.fromTheme(a['icon']);item.setIcon(icon);item.setToolTip(a['reason'] or a['process']);self.apps_table.setItem(i,0,item)
            combo=QComboBox();combo.addItems(['Как остальные','Через VPN','Напрямую']);combo.setCurrentIndex({'vpn':1,'direct':2}.get(mapping.get(a['process']),0));combo.setEnabled(bool(a['process']));combo.setToolTip(a['reason']);
            if not a['process']:combo.clear();combo.addItem('Не определён процесс')
            self.apps_table.setCellWidget(i,1,combo)
        self.filter_apps(self.search.text())
    def filter_apps(self,text):
        for i,a in enumerate(self.app_rows):self.apps_table.setRowHidden(i,text.casefold() not in a['name'].casefold())
    def filter_services(self,*_):
        query=self.services_search.text().casefold();status_filter=self.service_filter.currentIndex()
        available=failed=untested=visible=0
        catalog=self.state.get('catalog',[]);results=self.state.get('results',{})
        for row in range(self.services.rowCount()):
            name_item=self.services.item(row,2)
            if not name_item:continue
            service_id=name_item.data(Qt.UserRole);points=results.get(service_id,[])
            status='untested' if not points else ('available' if all(p.get('ok',False) for p in points) else 'failed')
            if status=='available':available+=1
            elif status=='failed':failed+=1
            else:untested+=1
            matches_query=query in name_item.text().casefold()
            matches_status=status_filter==0 or (status_filter==1 and status=='failed') or (status_filter==2 and status=='untested')
            hidden=not (matches_query and matches_status)
            self.services.setRowHidden(row,hidden)
            if not hidden:visible+=1
        self.service_summary.setText(f'Показано {visible} из {len(catalog)} · Доступно {available} · Сбои {failed} · Не проверены {untested}')
    def filter_strategies(self,*_):
        if not hasattr(self,'presets'):return
        query=self.strategy_search.text().casefold()
        for row in range(self.presets.rowCount()):
            item=self.presets.item(row,0)
            strategy_id=item.data(Qt.UserRole) if item else None
            matches_query=bool(item) and query in item.text().casefold()
            matches_favorite=self.favorite_filter.currentIndex()==0 or strategy_id in self.favorites
            self.presets.setRowHidden(row,not (matches_query and matches_favorite))
    def reload_apps(self):
        rules=self.collect_rules();self.apps=installed_apps();self.populate_apps(rules)
    def collect_rules(self):
        routes={}
        for i,a in enumerate(self.app_rows):
            index=self.apps_table.cellWidget(i,1).currentIndex()
            if not a['process'] or not index:continue
            route='vpn' if index==1 else 'direct'
            for target in a.get('targets',[a['process']]):
                previous=routes.get(target)
                if previous and previous!=route:
                    raise ValueError(f'Приложения делят процесс {Path(target).name}, но для них выбраны разные маршруты. Выбери одинаковый маршрут.')
                routes[target]=route
        for process in routes:
            if not process.startswith('/') and '/' in process:
                raise ValueError(f'Имя процесса не должно содержать путь: {process}')
        return [{'process':process,'route':route} for process,route in sorted(routes.items())]
    def save_rules(self):
        try:self.call('rules',rules=self.collect_rules(),default_route='vpn' if self.default_route.currentIndex()==0 else 'direct')
        except ValueError as e:self.error(str(e))
    def save_services(self):
        if self.state.get('api_version',0)<7:self.error('Нужно обновить системную службу до API 7 через update.sh чтобы сохранить новые настройки.');return
        monitored=[c['id'] for i,c in enumerate(self.state['catalog']) if self.services.item(i,0).checkState()==Qt.Checked]
        favorite=[c['id'] for i,c in enumerate(self.state['catalog']) if self.services.item(i,1).checkState()==Qt.Checked]
        if not monitored:self.error('Оставь выбранным хотя бы один сервис.');return
        self.call('settings',auto=self.auto.isChecked(),auto_strategy=self.auto_strategy.isChecked(),services=monitored,favorite_services=favorite,notifications=self.notify_failures.isChecked())
    def selected(self,table):
        if table.currentRow()<0 or table.isRowHidden(table.currentRow()):raise ValueError('Сначала выбери видимую строку')
        return table.item(table.currentRow(),0).data(Qt.UserRole)
    def select_strategy(self):
        try:self.call('failover',id=self.selected(self.presets))
        except ValueError as e:self.error(str(e))
    def connect_vpn(self):
        try:self.call('vpn',id=self.selected(self.vpns))
        except ValueError as e:self.error(str(e))
    def ping_vpn(self):
        try:self.call('ping_vpn',id=self.selected(self.vpns))
        except ValueError as e:self.error(str(e))
    def delete_vpn(self):
        try:self.call('delete_vpn',id=self.selected(self.vpns))
        except ValueError as e:self.error(str(e))
    def add_link(self):
        value=self.link.text().strip()
        if value.startswith('https://'):self.fetch_subscription(value)
        elif value.startswith(('vless://','vmess://','trojan://','ss://','hysteria2://')) and '\n' not in value:self.call('import',text=value)
        else:self.error('Нужна HTTPS-подписка или ссылка vless:// / vmess:// / trojan:// / ss:// / hysteria2://')
    def fetch_subscription(self,url):
        class HTTPSOnly(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,req,fp,code,msg,headers,newurl):
                if not newurl.startswith('https://'):raise ValueError('Подписка перенаправляет на HTTP')
                return super().redirect_request(req,fp,code,msg,headers,newurl)
        def fetch():
            with urllib.request.build_opener(HTTPSOnly()).open(url,timeout=20) as r:data=r.read(1_000_001)
            if len(data)>1_000_000:raise ValueError('Подписка слишком большая')
            return data.decode()
        self.task(fetch,lambda text:self.call('import',text=text),lambda _:self.error('Не удалось загрузить подписку. Проверь ссылку и подключение.'))
    def closeEvent(self,event):
        if self.tray.isSystemTrayAvailable():event.ignore();self.hide()
        elif self.tasks:event.ignore()
    def quit_ui(self):
        if self.inflight:self.error('Дождись операции или отмени подбор.');return
        self.timer.stop()
        for t in self.tasks:t.wait(5500)
        if any(t.isRunning() for t in self.tasks):self.timer.start(5000);return
        QApplication.quit()


def main():
    app=QApplication(sys.argv);app.setApplicationName('zhub');app.setDesktopFileName('zapret-hub');app.setStyleSheet(STYLE);window=Window();window.show()
    if '--screenshot' in sys.argv:
        def capture():
            if window.tasks:QTimer.singleShot(100,capture);return
            window.timer.stop();window.grab().save(sys.argv[sys.argv.index('--screenshot')+1]);app.quit()
        QTimer.singleShot(1000,capture)
    sys.exit(app.exec())
if __name__=='__main__':main()
